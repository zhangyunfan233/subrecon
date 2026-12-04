"""输出层：CSV 明细 + 单文件 HTML 报告（无外部依赖，双击即可打开）。"""

from __future__ import annotations

import csv
import html
import json
from datetime import datetime
from pathlib import Path

CSV_FIELDS = [
    "name",
    "dns_status",
    "ips",
    "http_alive",
    "scheme",
    "http_status",
    "title",
    "server",
    "fingerprints",
    "favicon_hash",
]


def merge_rows(resolved: list[dict], probed: list[dict]) -> list[dict]:
    rows = []
    for dns, http in zip(resolved, probed):
        rows.append(
            {
                "name": dns["name"],
                "dns_status": dns["status"],
                "ips": ";".join(dns["ips"]),
                "http_alive": http["alive"],
                "scheme": http["scheme"],
                "http_status": http["status"],
                "title": http["title"],
                "server": http["server"],
                "fingerprints": ";".join(f["label"] for f in http.get("fingerprints", [])),
                "favicon_hash": (
                    http["favicon_hash"] if http.get("favicon_hash") is not None else ""
                ),
            }
        )
    return rows


def write_csv(rows: list[dict], path: Path) -> None:
    with path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_FIELDS)
        writer.writeheader()
        writer.writerows(rows)


def _esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def write_html(root: str, rows: list[dict], stats: dict, path: Path) -> None:
    total = len(rows)
    resolved = sum(1 for r in rows if r["dns_status"] == "resolved")
    alive = sum(1 for r in rows if r["http_alive"])
    nxdomain = sum(1 for r in rows if r["dns_status"] == "nxdomain")
    errors = total - resolved - nxdomain
    generated = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    table_rows = []
    for row in rows:
        dns_cls = {"resolved": "ok", "nxdomain": "muted", "error": "warn"}.get(
            row["dns_status"], "muted"
        )
        http_cls = "ok" if row["http_alive"] else "muted"
        http_text = (
            "%s %s" % (row["scheme"], row["http_status"]) if row["http_alive"] else "-"
        )
        table_rows.append(
            "<tr>"
            "<td class='mono'>%s</td>"
            "<td><span class='badge %s'>%s</span></td>"
            "<td class='mono'>%s</td>"
            "<td><span class='badge %s'>%s</span></td>"
            "<td>%s</td>"
            "<td>%s</td>"
            "<td>%s</td>"
            "<td>%s</td>"
            "</tr>"
            % (
                _esc(row["name"]),
                dns_cls,
                _esc(row["dns_status"]),
                _esc(row["ips"] or "-"),
                http_cls,
                _esc(http_text),
                _esc(row["title"] or "-"),
                _esc(row["server"] or "-"),
                _esc(row["fingerprints"] or "-"),
                _esc(row["favicon_hash"] if row["favicon_hash"] != "" else "-"),
            )
        )

    doc = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>subrecon 资产报告 - {root}</title>
<style>
  :root {{ --bg:#0f1419; --panel:#171e26; --line:#2a3542; --text:#d7e0ea;
           --muted:#7b8b9e; --ok:#3fb950; --warn:#d29922; --accent:#58a6ff; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; padding:32px; background:var(--bg); color:var(--text);
          font:14px/1.6 -apple-system,"Segoe UI","Microsoft YaHei",sans-serif; }}
  h1 {{ margin:0 0 4px; font-size:22px; }}
  .sub {{ color:var(--muted); margin-bottom:24px; }}
  .cards {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr));
            gap:12px; margin-bottom:24px; }}
  .card {{ background:var(--panel); border:1px solid var(--line); border-radius:10px;
           padding:14px 16px; }}
  .card .num {{ font-size:26px; font-weight:600; color:var(--accent); }}
  .card .label {{ color:var(--muted); font-size:12px; }}
  table {{ width:100%; border-collapse:collapse; background:var(--panel);
           border:1px solid var(--line); border-radius:10px; overflow:hidden; }}
  th, td {{ padding:9px 12px; text-align:left; border-bottom:1px solid var(--line);
            font-size:13px; }}
  th {{ background:#1d2630; color:var(--muted); font-weight:600; }}
  tr:last-child td {{ border-bottom:none; }}
  .mono {{ font-family:Consolas,"Cascadia Mono",monospace; }}
  .badge {{ padding:1px 8px; border-radius:999px; font-size:12px; }}
  .badge.ok {{ background:rgba(63,185,80,.15); color:var(--ok); }}
  .badge.warn {{ background:rgba(210,153,34,.15); color:var(--warn); }}
  .badge.muted {{ background:rgba(123,139,158,.15); color:var(--muted); }}
  .foot {{ color:var(--muted); font-size:12px; margin-top:18px; }}
</style>
</head>
<body>
  <h1>{root} 资产测绘报告</h1>
  <div class="sub">subrecon v0.1 · 数据源 {source} · 生成时间 {generated}</div>
  <div class="cards">
    <div class="card"><div class="num">{total}</div><div class="label">去重后子域名</div></div>
    <div class="card"><div class="num">{resolved}</div><div class="label">解析成功</div></div>
    <div class="card"><div class="num">{alive}</div><div class="label">HTTP 存活</div></div>
    <div class="card"><div class="num">{nxdomain}</div><div class="label">NXDOMAIN</div></div>
    <div class="card"><div class="num">{errors}</div><div class="label">解析异常</div></div>
  </div>
  <table>
    <thead><tr><th>子域名</th><th>DNS</th><th>IP</th><th>HTTP</th>
    <th>标题</th><th>Server</th><th>指纹</th><th>Favicon</th></tr></thead>
    <tbody>
{table_rows}
    </tbody>
  </table>
  <div class="foot">原始候选 {raw} 条，归一化后 {unique} 条，丢弃 {dropped} 条（重复/非法/外域）。
  本报告仅做被动信息收集，不发起漏洞利用请求。</div>
</body>
</html>
""".format(
        root=_esc(root),
        source=_esc(stats.get("source", "-")),
        generated=_esc(generated),
        total=total,
        resolved=resolved,
        alive=alive,
        nxdomain=nxdomain,
        errors=errors,
        raw=_esc(stats.get("raw", 0)),
        unique=_esc(stats.get("unique", 0)),
        dropped=_esc(stats.get("dropped", 0)),
        table_rows="\n".join(table_rows),
    )
    path.write_text(doc, encoding="utf-8")


def write_json(rows: list[dict], stats: dict, path: Path) -> None:
    path.write_text(
        json.dumps({"stats": stats, "rows": rows}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
