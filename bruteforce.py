"""子域爆破模块：字典枚举 + 通配符（泛解析）检测。

注意：爆破属于主动探测，只应对你拥有或明确授权的目标使用。
      未授权目标请只用 sources.py 里的被动源。
"""

from __future__ import annotations

import random
import re
import socket
import string
from concurrent.futures import ThreadPoolExecutor

_WORD_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

DEFAULT_WORDS = """
www api admin mail dev test vpn git cdn blog shop old backup staging
beta alpha demo app web mobile m webmail smtp pop imap ns ns1 ns2 dns
ftp sftp ssh remote gateway proxy vpn1 vpn2 router firewall ids ips
db mysql redis mongodb postgres oracle mssql es elastic kibana grafana
jenkins gitlab github ci cd jira confluence wiki docs help support
status monitor prometheus zabbix nagios alert log logs trace apm
portal oa crm erp hr finance pay payment order user users member
static img image images upload files download media video audio cdn1 cdn2
assets style scripts js css fonts cdn-static res resource
intranet internal private corp office home lab test1 test2 dev1 dev2
uat pre prod production release staging2 sandbox
login sso auth oauth cas ldap ad
search solr es1 nginx apache tomcat jboss weblogic websphere
k8s kube dashboard console manage manager panel
""".split()


def _lookup(name: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, OSError):
        return []
    return sorted({info[4][0] for info in infos})


def detect_wildcard(root: str, samples: int = 4) -> frozenset[str]:
    """随机生成若干个一定不存在的子域去解析。

    如果它们都能解析出 IP，说明存在泛解析（*.root），爆破结果里会全是假阳性。
    返回这些"假"IP 的集合，供 brute() 过滤。
    """
    alphabet = string.ascii_lowercase + string.digits
    hits: list[list[str]] = []
    for _ in range(samples):
        label = "".join(random.choices(alphabet, k=12))
        ips = _lookup(label + "." + root)
        if ips:
            hits.append(ips)
    if len(hits) < 2:
        return frozenset()
    return frozenset(ip for ips in hits for ip in ips)


def brute(
    root: str,
    words: list[str],
    threads: int = 32,
    wildcard_ips: frozenset[str] = frozenset(),
) -> list[dict]:
    """并发爆破，返回命中的子域；泛解析命中的条目标记 wildcard=True。"""
    unique_words = sorted({w.strip().lower() for w in words if w.strip()})
    unique_words = [w for w in unique_words if _WORD_RE.match(w)]

    def probe(word: str) -> dict | None:
        name = word + "." + root
        ips = _lookup(name)
        if not ips:
            return None
        is_wild = bool(wildcard_ips) and set(ips).issubset(wildcard_ips)
        return {"name": name, "ips": ips, "wildcard": is_wild}

    with ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
        results = pool.map(probe, unique_words)
    return [r for r in results if r is not None]
