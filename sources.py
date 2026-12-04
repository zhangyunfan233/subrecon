"""数据源层：crt.sh 证书透明日志 / AlienVault OTX 被动 DNS / 本地文件 / 演示数据。

为什么用被动源：
    CT 日志和被动 DNS 记录的是"别人已经查到过的结果"，工具本身不与目标交互，
    隐蔽性好、不容易触发告警，也是 SRC 信息收集的标准第一步。
"""

from __future__ import annotations

import json
import re
import urllib.parse
import urllib.request
from pathlib import Path

CRT_SH_URL = "https://crt.sh/?q={query}&output=json"
OTX_URL = "https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns"

# 演示数据故意包含：正常子域、重复项、通配符、非法字符、不属于根域的外域。
DEMO_RAW = [
    "www.example.com",
    "api.example.com",
    "api.example.com",
    "*.example.com",
    "admin.example.com",
    "mail.example.com",
    "dev.example.com",
    "test.example.com",
    "vpn.example.com",
    "git.example.com",
    "cdn.example.com",
    "blog.example.com",
    "shop.example.com",
    "old.example.com",
    "backup.example.com",
    "staging.example.com",
    "example.com",
    "some_invalid_name",
    "x.example.com.evil.com",
    "analytics.example.com",
    "status.example.com",
    "docs.example.com",
    "ci.example.com",
    "registry.example.com",
    "jenkins.example.com",
    "www.example.com",
]

_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def normalize_domain(value: str) -> str:
    """把用户输入的 URL / 带通配符的域名归一成根域名。"""
    d = value.strip().lower().rstrip(".")
    if "://" in d:
        d = urllib.parse.urlsplit(d).hostname or d
    while d.startswith("*."):
        d = d[2:]
    return d


def normalize_name(raw: str, root: str) -> str | None:
    """返回合法且属于 root 的子域名；不合法、外域、重复噪声一律返回 None。"""
    name = raw.strip().lower().rstrip(".")
    while name.startswith("*."):
        name = name[2:]
    if not name or ".." in name or " " in name:
        return None
    if len(name) > 253:
        return None
    labels = name.split(".")
    if not all(_LABEL.match(label) for label in labels):
        return None
    if name != root and not name.endswith("." + root):
        return None
    return name


def _get_json(url: str, timeout: float) -> object:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "subrecon/0.1 (passive subdomain enumeration)",
            "Accept": "application/json",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        payload = resp.read().decode("utf-8", errors="replace")
    return json.loads(payload)


def fetch_crt(root: str, timeout: float = 20.0) -> list[str]:
    """crt.sh：解析证书里的 name_value 字段，多行用换行分隔。"""
    query = urllib.parse.quote("%." + root, safe="")
    data = _get_json(CRT_SH_URL.format(query=query), timeout)
    if not isinstance(data, list):
        raise ValueError("crt.sh 返回了非预期的格式")
    names: list[str] = []
    for item in data:
        values = item.get("name_value") if isinstance(item, dict) else None
        if values:
            names.extend(str(values).splitlines())
    return names


def fetch_otx(root: str, timeout: float = 20.0) -> list[str]:
    """AlienVault OTX 被动 DNS：取 passive_dns[].hostname。"""
    url = OTX_URL.format(domain=urllib.parse.quote(root, safe=""))
    data = _get_json(url, timeout)
    if not isinstance(data, dict):
        raise ValueError("OTX 返回了非预期的格式")
    records = data.get("passive_dns") or []
    return [str(r.get("hostname", "")) for r in records if isinstance(r, dict)]


def load_names_from_file(path: str) -> tuple[list[str], str | None]:
    """支持三种格式：字符串列表、{"names": [...]}、OTX 原始 JSON（含 domain 字段）。"""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    domain = None
    names: list[str] = []
    if isinstance(data, dict):
        domain = data.get("domain")
        if "passive_dns" in data:
            names = [str(r.get("hostname", "")) for r in data["passive_dns"] if isinstance(r, dict)]
        elif "names" in data:
            names = [str(x) for x in data["names"]]
    elif isinstance(data, list):
        names = [str(x) for x in data]
    names = [n for n in names if n]
    if not names:
        raise ValueError("数据文件里没有可用的主机名")
    return names, domain


def collect(
    root: str | None = None,
    *,
    demo: bool = False,
    source: str = "auto",
    source_file: str | None = None,
    timeout: float = 20.0,
):
    """收集候选、归一化、去重。返回 (root, names, stats)。"""
    if demo:
        root = root or "example.com"
        raw = list(DEMO_RAW)
        stats = {"source": "demo", "raw": len(raw)}
    elif source_file:
        raw, hint = load_names_from_file(source_file)
        if not root and hint:
            root = normalize_domain(hint)
        if not root:
            raise ValueError("数据文件模式需要 --domain，或文件里包含 domain 字段")
        stats = {"source": "file", "raw": len(raw)}
    else:
        order = [source] if source in ("otx", "crt") else ["otx", "crt"]
        raw = None
        errors: list[str] = []
        chosen = ""
        for name in order:
            try:
                raw = fetch_otx(root, timeout) if name == "otx" else fetch_crt(root, timeout)
                chosen = name
                break
            except Exception as exc:  # 逐个源降级，最后统一报错
                errors.append("%s: %s" % (name, exc))
        if raw is None:
            raise RuntimeError("所有数据源都失败 -> " + " | ".join(errors))
        stats = {"source": chosen, "raw": len(raw)}

    seen: set[str] = set()
    names: list[str] = []
    dropped = 0
    for item in raw:
        name = normalize_name(item, root)
        if name is None or name in seen:
            dropped += 1
            continue
        seen.add(name)
        names.append(name)

    names.sort()
    stats["unique"] = len(names)
    stats["dropped"] = dropped
    stats["domain"] = root
    return root, names, stats
