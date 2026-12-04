"""指纹识别：favicon hash + header / body / title 规则匹配。

favicon hash 用的是 Shodan 风格的算法（favicon 内容做 base64 后算 MurmurHash3），
纯 Python 实现，不依赖 mmh3 库，也不依赖网络查询。
"""

from __future__ import annotations

import base64
import re
import ssl
import struct
import urllib.request
from concurrent.futures import ThreadPoolExecutor

# ---------------------------------------------------------------- MurmurHash3

def mmh3_32(data: bytes, seed: int = 0) -> int:
    """MurmurHash3 x86_32，返回无符号 32 位整数。"""
    c1, c2 = 0xCC9E2D51, 0x1B873593
    length = len(data)
    h1 = seed & 0xFFFFFFFF
    rounded = length & 0xFFFFFFFC
    for i in range(0, rounded, 4):
        k1 = (
            (data[i] & 0xFF)
            | ((data[i + 1] & 0xFF) << 8)
            | ((data[i + 2] & 0xFF) << 16)
            | ((data[i + 3] & 0xFF) << 24)
        )
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = (h1 * 5 + 0xE6546B64) & 0xFFFFFFFF

    k1 = 0
    tail = length & 3
    if tail == 3:
        k1 ^= (data[rounded + 2] & 0xFF) << 16
    if tail >= 2:
        k1 ^= (data[rounded + 1] & 0xFF) << 8
    if tail >= 1:
        k1 ^= data[rounded] & 0xFF
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1

    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= h1 >> 16
    return h1


# 只有这些魔数开头的内容才当 favicon 计算。
# 否则 403/404 的 HTML 错误页也会被抓来算 hash，结果全是误导。
_IMAGE_MAGIC = (
    b"\x00\x00\x01\x00",  # ICO
    b"\x89PNG",  # PNG
    b"GIF8",  # GIF
    b"\xff\xd8\xff",  # JPEG
    b"RIFF",  # WebP
    b"<svg",  # SVG
    b"<?xml",  # SVG（带 XML 声明）
)


def favicon_hash(base_url: str, timeout: float = 3.0, max_bytes: int = 1024 * 1024) -> int | None:
    """取 /favicon.ico，按 Shodan 方式算 hash（可能为负的有符号 32 位）。

    返回 None 表示：请求失败、内容为空、或内容不是图片。
    """
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    url = base_url.rstrip("/") + "/favicon.ico"
    try:
        kwargs = {"timeout": timeout}
        if url.startswith("https"):
            kwargs["context"] = context
        req = urllib.request.Request(url, headers={"User-Agent": "subrecon/0.3"})
        with urllib.request.urlopen(req, **kwargs) as resp:
            data = resp.read(max_bytes)
    except Exception:
        return None
    if not data or not data.startswith(_IMAGE_MAGIC):
        return None
    digest = mmh3_32(base64.encodebytes(data))
    return struct.unpack("i", struct.pack("I", digest))[0]


def favicon_hash_many(
    targets: list[tuple[str, str]], threads: int = 16, timeout: float = 3.0
) -> list[int | None]:
    """targets: [(host, scheme), ...]，并发算 favicon hash，保持顺序。"""
    def one(pair: tuple[str, str]) -> int | None:
        host, scheme = pair
        return favicon_hash(scheme + "://" + host + "/", timeout=timeout)

    with ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
        return list(pool.map(one, targets))


# ---------------------------------------------------------------- 规则表

SERVER_RULES = [
    (r"nginx", "Nginx"),
    (r"openresty", "OpenResty"),
    (r"tengine", "Tengine"),
    (r"apache", "Apache"),
    (r"microsoft-iis", "IIS"),
    (r"tomcat", "Tomcat"),
    (r"jetty", "Jetty"),
    (r"gunicorn", "Gunicorn"),
    (r"werkzeug", "Flask"),
    (r"uvicorn", "FastAPI"),
    (r"cloudflare", "Cloudflare"),
]

POWERED_RULES = [
    (r"php", "PHP"),
    (r"asp\.net", "ASP.NET"),
    (r"express", "Express"),
    (r"next\.js", "Next.js"),
    (r"nuxt", "Nuxt"),
]

COOKIE_RULES = [
    (r"phpsessid", "PHP"),
    (r"jsessionid", "Java"),
    (r"asp\.net_sessionid", "ASP.NET"),
    (r"connect\.sid", "Express"),
    (r"laravel_session", "Laravel"),
    (r"ci_session", "CodeIgniter"),
    (r"wordpress", "WordPress"),
]

# (正则, 标签, 证据说明)
BODY_RULES = [
    (r"wp-content|wp-includes", "WordPress"),
    (r"/static/ruoyi|ruoyi-admin", "RuoYi"),
    (r"whitelabel error|spring-boot", "Spring Boot"),
    (r"swagger-ui", "Swagger UI"),
    (r"/actuator", "Spring Actuator"),
    (r"jenkins", "Jenkins"),
    (r"grafana", "Grafana"),
    (r"kibana", "Kibana"),
    (r"phpmyadmin", "phpMyAdmin"),
    (r"apache druid|druid index", "Druid"),
    (r"nacos", "Nacos"),
    (r"zabbix", "Zabbix"),
    (r"gitlab", "GitLab"),
    (r"_next/static", "Next.js"),
    (r"data-v-|vue\.js|__vue__", "Vue"),
    (r"react-dom|__react", "React"),
    (r"jquery", "jQuery"),
]

TITLE_RULES = [
    (r"管理后台|后台管理|admin console", "管理后台"),
    (r"登录|sign in|login", "登录页"),
    (r"dashboard|控制台", "控制台"),
    (r"swagger", "Swagger UI"),
]


def _match(rules: list[tuple[str, str]], text: str, source: str) -> list[dict]:
    if not text:
        return []
    found = []
    for pattern, label in rules:
        if re.search(pattern, text, re.I):
            found.append({"label": label, "source": source, "evidence": pattern})
    return found


def fingerprint(headers: dict, body: str, title: str) -> list[dict]:
    """返回去重后的指纹列表：[{label, source, evidence}, ...]。"""
    headers = headers or {}
    server = headers.get("Server", "") or ""
    powered = headers.get("X-Powered-By", "") or ""
    cookies = " ".join(v for k, v in headers.items() if k.lower() == "set-cookie")

    found = []
    found += _match(SERVER_RULES, server, "Server")
    found += _match(POWERED_RULES, powered, "X-Powered-By")
    found += _match(COOKIE_RULES, cookies, "Set-Cookie")
    found += _match(BODY_RULES, body or "", "Body")
    found += _match(TITLE_RULES, title or "", "Title")

    seen, unique = set(), []
    for item in found:
        if item["label"] not in seen:
            seen.add(item["label"])
            unique.append(item)
    return unique
