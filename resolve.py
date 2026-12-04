"""解析层：DNS 解析 + HTTP 存活探测，均使用标准库，零第三方依赖。"""

from __future__ import annotations

import hashlib
import re
import socket
import ssl
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from html import unescape

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
_WS = re.compile(r"\s+")


def resolve_one(name: str) -> dict:
    """解析一个域名，返回 resolved / nxdomain / error 三种状态之一。"""
    try:
        infos = socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        return {"name": name, "status": "nxdomain", "ips": []}
    except OSError:
        return {"name": name, "status": "error", "ips": []}
    ips = sorted({info[4][0] for info in infos})
    return {"name": name, "status": "resolved", "ips": ips}


def resolve_all(names: list[str], threads: int = 16) -> list[dict]:
    with ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
        return list(pool.map(resolve_one, names))


def probe_one(name: str, timeout: float = 5.0) -> dict:
    """先试 https 再试 http，拿到状态码、页面标题和 Server 头。"""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    for scheme in ("https", "http"):
        url = scheme + "://" + name + "/"
        try:
            kwargs = {"timeout": timeout}
            if scheme == "https":
                kwargs["context"] = context
            req = urllib.request.Request(url, headers={"User-Agent": "subrecon/0.1"})
            with urllib.request.urlopen(req, **kwargs) as resp:
                body = resp.read(65536).decode("utf-8", errors="replace")
                headers = dict(resp.headers.items())
                match = _TITLE_RE.search(body)
                title = unescape(match.group(1)).strip()[:120] if match else ""
                return {
                    "alive": True,
                    "scheme": scheme,
                    "status": resp.status,
                    "title": _WS.sub(" ", title),
                    "server": headers.get("Server", ""),
                    "headers": headers,
                    "body": body[:8192],
                }
        except Exception:
            continue
    return {
        "alive": False,
        "scheme": "",
        "status": 0,
        "title": "",
        "server": "",
        "headers": {},
        "body": "",
    }


def probe_all(names: list[str], threads: int = 16, timeout: float = 5.0) -> list[dict]:
    with ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
        return list(pool.map(lambda n: probe_one(n, timeout), names))


# ---------------------------------------------------------------- demo 模式

_DEMO_TITLES = [
    "Example 管理后台",
    "Example API Gateway",
    "Example 运维平台",
    "Example 文档中心",
    "Example 邮件系统",
    "Example 静态资源",
]

_DEMO_SERVERS = ["nginx/1.24.0", "Apache/2.4.57", "Microsoft-IIS/10.0", "openresty"]

_DEMO_HEADERS = [
    {"Server": "nginx/1.24.0", "X-Powered-By": "PHP/8.1.2"},
    {"Server": "Apache/2.4.57", "X-Powered-By": "PHP/7.4.33"},
    {"Server": "Microsoft-IIS/10.0", "X-Powered-By": "ASP.NET"},
    {"Server": "openresty", "Set-Cookie": "JSESSIONID=8F2A1C7D"},
]

_DEMO_BODIES = [
    '<html><head><title>{title}</title></head><body><div class="wp-content">WordPress</div></body></html>',
    '<html><head><title>{title}</title></head><body><div id="app" class="data-v-1a2b3c"></div></body></html>',
    '<html><head><title>{title}</title></head><body><nav>jenkins</nav></body></html>',
    '<html><head><title>{title}</title></head><body><script src="/static/js/jquery.min.js"></script></body></html>',
    '<html><head><title>{title}</title></head><body><a href="/swagger-ui/index.html">docs</a></body></html>',
]


def _seed(name: str) -> int:
    return int(hashlib.sha1(name.encode("utf-8")).hexdigest()[:8], 16)


def demo_resolve_all(names: list[str]) -> list[dict]:
    """演示模式使用确定性假数据，保证离线可复跑、报告内容稳定。"""
    rows = []
    for name in names:
        seed = _seed(name)
        if seed % 10 < 3:
            rows.append({"name": name, "status": "nxdomain", "ips": []})
            continue
        ip = "10.%d.%d.%d" % ((seed >> 8) % 250 + 1, (seed >> 16) % 250 + 1, seed % 250 + 1)
        rows.append({"name": name, "status": "resolved", "ips": [ip]})
    return rows


def demo_probe_all(resolved: list[dict]) -> list[dict]:
    rows = []
    for item in resolved:
        name = item["name"]
        seed = _seed(name)
        if item["status"] != "resolved" or seed % 10 < 4:
            rows.append(
                {
                    "alive": False,
                    "scheme": "",
                    "status": 0,
                    "title": "",
                    "server": "",
                    "headers": {},
                    "body": "",
                }
            )
            continue
        codes = [200, 200, 301, 403, 401]
        title = _DEMO_TITLES[seed % len(_DEMO_TITLES)]
        headers = dict(_DEMO_HEADERS[seed % len(_DEMO_HEADERS)])
        rows.append(
            {
                "alive": True,
                "scheme": "https" if seed % 2 == 0 else "http",
                "status": codes[seed % len(codes)],
                "title": title,
                "server": headers.get("Server", ""),
                "headers": headers,
                "body": _DEMO_BODIES[seed % len(_DEMO_BODIES)].format(title=title),
            }
        )
    return rows
