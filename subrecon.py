#!/usr/bin/env python3
"""subrecon v0.2 — 被动子域枚举与资产测绘。

用法：
    python subrecon.py --demo                          # 离线演示，不联网
    python subrecon.py iana.org                        # 自动选源（OTX -> crt.sh）
    python subrecon.py iana.org --source otx           # 指定 OTX 被动 DNS
    python subrecon.py iana.org --source-file data/iana_seed.json --no-probe
    python subrecon.py iana.org --no-probe --threads 32
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import bruteforce
import fingerprint
import report
import resolve
import sources


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="subrecon",
        description="被动子域枚举 + 资产测绘报告（OTX / crt.sh / 本地文件）",
    )
    parser.add_argument("domain", nargs="?", help="根域名，例如 iana.org")
    parser.add_argument("--demo", action="store_true", help="使用内置演示数据，不联网")
    parser.add_argument(
        "--source",
        choices=["auto", "otx", "crt"],
        default="auto",
        help="数据源：auto 依次尝试 otx、crt（默认 auto）",
    )
    parser.add_argument("--source-file", help="从本地 JSON 文件导入主机名，不联网")
    parser.add_argument("--out", default="out", help="输出目录（默认 ./out）")
    parser.add_argument("--no-probe", action="store_true", help="跳过 HTTP 存活探测")
    parser.add_argument("--brute", action="store_true", help="启用字典爆破（主动探测，仅限授权目标）")
    parser.add_argument("--wordlist", help="自定义字典文件，每行一个子域前缀")
    parser.add_argument("--no-favicon", action="store_true", help="跳过 favicon hash 计算")
    parser.add_argument("--threads", type=int, default=16, help="并发数（默认 16）")
    parser.add_argument("--timeout", type=float, default=5.0, help="网络超时秒数")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    if not args.demo and not args.source_file and not args.domain:
        print("[!] 需要根域名，或 --demo，或 --source-file。", file=sys.stderr)
        return 2

    root = sources.normalize_domain(args.domain) if args.domain else None
    source = "file" if args.source_file else args.source

    if args.demo:
        label = "内置演示数据"
    elif args.source_file:
        label = "本地文件 %s" % args.source_file
    else:
        label = {
            "otx": "AlienVault OTX 被动 DNS",
            "crt": "crt.sh 证书透明日志",
            "auto": "自动选源（OTX -> crt.sh）",
        }[source]
    print("[*] 数据源：%s" % label)

    try:
        root, names, stats = sources.collect(
            root,
            demo=args.demo,
            source=source,
            source_file=args.source_file,
            timeout=max(20.0, args.timeout * 4),
        )
    except Exception as exc:
        print("[!] 收集失败：%s" % exc, file=sys.stderr)
        if source != "file" and not args.demo:
            print("[!] 可以用 --source-file 离线导入，或 --demo 先验证流程。", file=sys.stderr)
        return 1

    print("[*] 根域名：%s" % root)
    print("[+] 候选 %d 条，归一化去重后 %d 条（丢弃 %d 条）" % (
        stats["raw"], stats["unique"], stats["dropped"]))

    if not names:
        print("[!] 没有收集到有效子域名，检查域名拼写或换数据源。", file=sys.stderr)
        return 1

    if args.brute:
        if args.demo:
            print("[!] --demo 模式没有真实 DNS，已跳过爆破。")
        else:
            wildcard = bruteforce.detect_wildcard(root)
            if wildcard:
                print("[!] 检测到泛解析，命中结果会按 IP 过滤（噪声 IP %d 个）" % len(wildcard))
            words = bruteforce.DEFAULT_WORDS
            if args.wordlist:
                words = [
                    line.strip()
                    for line in Path(args.wordlist)
                    .read_text(encoding="utf-8-sig", errors="replace")
                    .splitlines()
                    if line.strip()
                ]
            found = bruteforce.brute(
                root, words, threads=max(16, args.threads), wildcard_ips=wildcard
            )
            real = [r for r in found if not r["wildcard"]]
            print("[+] 爆破命中 %d 条，泛解析噪声 %d 条" % (len(real), len(found) - len(real)))
            have = set(names)
            for item in real:
                name = sources.normalize_name(item["name"], root)
                if name and name not in have:
                    names.append(name)
                    have.add(name)
            names.sort()

    if args.demo:
        dns_rows = resolve.demo_resolve_all(names)
    else:
        dns_rows = resolve.resolve_all(names, threads=args.threads)

    print("[+] DNS 解析：成功 %d，NXDOMAIN %d，异常 %d" % (
        sum(1 for r in dns_rows if r["status"] == "resolved"),
        sum(1 for r in dns_rows if r["status"] == "nxdomain"),
        sum(1 for r in dns_rows if r["status"] == "error"),
    ))

    if args.no_probe:
        http_rows = [
            {"alive": False, "scheme": "", "status": 0, "title": "", "server": ""}
            for _ in dns_rows
        ]
    elif args.demo:
        http_rows = resolve.demo_probe_all(dns_rows)
    else:
        http_rows = resolve.probe_all(names, threads=args.threads, timeout=args.timeout)

    print("[+] HTTP 存活：%d" % sum(1 for r in http_rows if r["alive"]))

    hit = 0
    for row in http_rows:
        row["favicon_hash"] = None
        if row["alive"]:
            row["fingerprints"] = fingerprint.fingerprint(
                row.get("headers"), row.get("body"), row["title"]
            )
            hit += 1 if row["fingerprints"] else 0
        else:
            row["fingerprints"] = []
    if hit:
        print("[+] 指纹命中：%d 条" % hit)

    alive_rows = [r for r in http_rows if r["alive"]]
    if not args.demo and not args.no_favicon and alive_rows:
        hashes = fingerprint.favicon_hash_many(
            [(r["name"], r["scheme"]) for r in alive_rows],
            threads=args.threads,
            timeout=min(3.0, args.timeout),
        )
        for row, value in zip(alive_rows, hashes):
            row["favicon_hash"] = value
        got = sum(1 for value in hashes if value is not None)
        print("[+] favicon hash：%d / %d 条" % (got, len(alive_rows)))

    rows = report.merge_rows(dns_rows, http_rows)
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    safe = root.replace(".", "_")

    csv_path = out_dir / ("%s_subdomains.csv" % safe)
    html_path = out_dir / ("%s_report.html" % safe)
    json_path = out_dir / ("%s_raw.json" % safe)

    report.write_csv(rows, csv_path)
    report.write_json(rows, stats, json_path)
    report.write_html(root, rows, stats, html_path)

    print("[+] CSV  ：%s" % csv_path)
    print("[+] JSON ：%s" % json_path)
    print("[+] HTML ：%s（浏览器打开即可）" % html_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
