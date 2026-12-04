# subrecon

[![tests](https://github.com/zhangyunfan233/subrecon/actions/workflows/tests.yml/badge.svg)](https://github.com/zhangyunfan233/subrecon/actions/workflows/tests.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)

被动子域枚举 + 资产测绘小工具。输入一个根域名，输出去重后的子域名清单、DNS 解析、HTTP 存活、组件指纹和一份可交互的 HTML 报告。

> **合规提醒**：`--brute` 属于主动探测，只对你自己拥有或明确授权的目标使用。被动模式（OTX / crt.sh / 本地文件）只是查询公开数据，不向目标发包。

## 快速开始

零第三方依赖，Python 3.10+ 即可。

```bash
# 1) 离线演示：不联网，用内置数据跑完整流程
python subrecon.py --demo

# 2) 真实查询：自动选源（先 OTX，失败再 crt.sh）
python subrecon.py iana.org

# 3) 指定数据源
python subrecon.py iana.org --source otx
python subrecon.py iana.org --source crt

# 4) 离线导入：沙箱 / 内网 / crt.sh 挂掉时用
python subrecon.py iana.org --source-file data/iana_seed.json --no-probe

# 5) 字典爆破（主动探测，仅限授权目标）
python subrecon.py example.com --brute
python subrecon.py example.com --brute --wordlist my_words.txt

# 6) 只做 DNS，不探 HTTP；跳过 favicon；调并发
python subrecon.py iana.org --no-probe --no-favicon --threads 32
```

产物默认写到 `./out/`：

| 文件 | 内容 |
| --- | --- |
| `<domain>_subdomains.csv` | 明细：子域、DNS 状态、IP、HTTP 状态、标题、Server、指纹 |
| `<domain>_report.html` | 单文件报告，浏览器直接打开 |
| `<domain>_raw.json` | 原始结构化结果，方便二次处理 |

## 模块

| 文件 | 职责 |
| --- | --- |
| `subrecon.py` | 命令行入口，串起整条流水线 |
| `sources.py` | OTX / crt.sh / 本地文件 / 演示数据，归一化与去重 |
| `bruteforce.py` | 字典爆破 + 通配符（泛解析）检测 |
| `resolve.py` | 并发 DNS 解析、HTTP 探测、演示假数据 |
| `fingerprint.py` | MurmurHash3 favicon hash（含图片魔数校验）+ header/body/title 规则匹配 |
| `report.py` | CSV / JSON / HTML 输出 |

## 几个设计点

- **只用标准库**：favicon hash 的 MurmurHash3 是手写的纯 Python 实现，不依赖 mmh3。
- **泛解析防护**：爆破前先随机生成几个一定不存在的子域解析，若都成功则判定泛解析；命中结果里 IP 落在噪声集合内的标成 `wildcard` 并过滤。
- **`--source-file` 离线入口**：网络受限时仍能验证和复用数据。
- **demo 模式确定性**：用 hash 生成稳定的假数据，同一输入永远得到同一报告，方便演示和回归。
- **失败可见**：每个数据源单独 try，全部失败时报出各源错误，不静默返回空。

## 测试

```bash
python tests/test_bruteforce.py
python tests/test_favicon.py
```

`test_bruteforce.py` 用 mock 替换 DNS 查询，覆盖命中过滤、泛解析检测、无泛解析。
`test_favicon.py` 校验 MurmurHash3 公开测试向量，并用本地 HTTP 服务验证真实取图取 hash、以及拒绝 HTML 错误页。

## 已知限制

- HTTP 探测需要出网；纯 DNS 解析在受限网络里通常仍可用。
- crt.sh 官方接口经常 502 / 超时，所以默认先试 OTX。
- 指纹规则是启发式的，命中不代表组件存在特定版本，只能作为排查线索。
- favicon hash 需要出网，且只对真实图片生效；403/404 返回的 HTML 会被丢弃，`-` 表示没取到。
- favicon hash 可以拿到 Shodan 的 `http.favicon.hash:<值>` 语法里反查同款应用，这是它最有用的地方。

## Roadmap

- [x] 子域爆破模块（字典 + 通配符检测）
- [x] 指纹识别（header/body/title 规则）
- [x] favicon hash 接入真实探测（图片魔数校验 + 并发）
- [ ] 输出 Excel 汇总（openpyxl）
- [ ] 结果快照 diff：第二次跑时标出"新增/消失"的子域
- [ ] 接入更多被动源（rapiddns、hackertarget、dnsdumpster）
