"""favicon hash 的离线测试：MurmurHash3 向量 + 本地 HTTP 端到端。

运行：python tests/test_favicon.py
"""

import functools
import os
import shutil
import sys
import threading
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import fingerprint  # noqa: E402

TMP_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_favicon_tmp")


def _prepare_dir():
    """沙箱里系统临时目录不可写，改在项目内建临时目录。"""
    shutil.rmtree(TMP_DIR, ignore_errors=True)
    os.makedirs(TMP_DIR, exist_ok=True)
    return TMP_DIR


def test_mmh3_vectors():
    # MurmurHash3 x86_32 的公开测试向量
    assert fingerprint.mmh3_32(b"") == 0
    assert fingerprint.mmh3_32(b"hello") == 613153351
    assert fingerprint.mmh3_32(b"abc") == 3017643002
    print("PASS test_mmh3_vectors")


def _serve(directory):
    handler = functools.partial(SimpleHTTPRequestHandler, directory=directory)
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def test_favicon_hash_real_http():
    from PIL import Image

    directory = _prepare_dir()
    Image.new("RGB", (16, 16), (200, 30, 30)).save(os.path.join(directory, "favicon.ico"))
    server = _serve(directory)
    try:
        url = "http://127.0.0.1:%d/" % server.server_address[1]
        value = fingerprint.favicon_hash(url)
        assert isinstance(value, int), value
        assert fingerprint.favicon_hash(url) == value
        print("PASS test_favicon_hash_real_http", value)
    finally:
        server.shutdown()


def test_favicon_rejects_html():
    directory = _prepare_dir()
    with open(os.path.join(directory, "favicon.ico"), "w", encoding="utf-8") as fh:
        fh.write("<html><body>403 Forbidden</body></html>")
    server = _serve(directory)
    try:
        url = "http://127.0.0.1:%d/" % server.server_address[1]
        assert fingerprint.favicon_hash(url) is None
        print("PASS test_favicon_rejects_html")
    finally:
        server.shutdown()
        shutil.rmtree(TMP_DIR, ignore_errors=True)


if __name__ == "__main__":
    test_mmh3_vectors()
    test_favicon_hash_real_http()
    test_favicon_rejects_html()
    print("ALL PASS")
