"""bruteforce 模块的离线单元测试（不联网，用 mock 替换 DNS 查询）。

运行：python tests/test_bruteforce.py
"""

import os
import sys
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import bruteforce  # noqa: E402

TABLE = {
    "www.test.com": ["1.1.1.1"],
    "admin.test.com": ["2.2.2.2"],
    "wild.test.com": ["9.9.9.9"],  # 泛解析脏数据
}


def fake_lookup(name):
    return TABLE.get(name, [])


def wild_lookup(name):
    """模拟泛解析：任何子域都解析到同一个 IP。"""
    return ["9.9.9.9"] if name.endswith(".test.com") else []


def test_brute_filters_wildcard():
    with mock.patch.object(bruteforce, "_lookup", fake_lookup):
        found = bruteforce.brute(
            "test.com", ["www", "admin", "nope", "wild"], threads=4,
            wildcard_ips=frozenset({"9.9.9.9"}),
        )
    names = {r["name"] for r in found}
    assert names == {"www.test.com", "admin.test.com", "wild.test.com"}, names
    wild = [r for r in found if r["wildcard"]]
    assert len(wild) == 1 and wild[0]["name"] == "wild.test.com"
    print("PASS test_brute_filters_wildcard")


def test_detect_wildcard():
    with mock.patch.object(bruteforce, "_lookup", wild_lookup):
        ips = bruteforce.detect_wildcard("test.com", samples=4)
    assert ips == frozenset({"9.9.9.9"}), ips
    print("PASS test_detect_wildcard")


def test_no_wildcard():
    with mock.patch.object(bruteforce, "_lookup", lambda name: []):
        ips = bruteforce.detect_wildcard("test.com", samples=4)
    assert ips == frozenset(), ips
    print("PASS test_no_wildcard")


if __name__ == "__main__":
    test_brute_filters_wildcard()
    test_detect_wildcard()
    test_no_wildcard()
    print("ALL PASS")
