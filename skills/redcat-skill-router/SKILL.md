---
name: redcat-skill-router
description: 按任务信号做确定性两层路由（15 个 technique 路由器 + 1687 条技能索引的 BM25-lite 排名），只读取命中的单一路由器与按需库技能，避免上下文膨胀。用户要求 RedCat 路由、大规模技能检索、专项攻击面（AD/云/数据库/逆向/免杀/提权/横向/C2/无线IoT/Web3/漏洞复现/利用开发）或配合假设驱动台账时使用。
license: MIT (glue scripts from aels/redcat; see NOTICE.md)
metadata:
  author: aels
  source: https://github.com/aels/redcat
---

# RedCat 确定性技能路由（SISRC 适配版）

> 移植自 [aels/redcat](https://github.com/aels/redcat) 的两层显式路由与排名器。SISRC 原有的 `authorized-pentest-router` 是粗粒度中文流程表；本 Skill 提供**信号 → 单一路由器 → 按需库技能**的细粒度确定性路由，用于补足专项攻击面与覆盖盲区。
> **只在明确授权范围内使用。** 授权门与拦截规则以 SISRC 及 `redcat-hypothesis-ledger` 为准。

## 两层路由（不可跳级、不可硬套）

1. **第一层：technique 路由器**。执行 `python3 scripts/route.py --hint "<任务文本>"`，输出 `PRIMARY: techniques/<...>`、可选 `ALT` 与 `LIBRARY CANDIDATES`。**只读取 PRIMARY 指向的一个路由器**（确有已确认的跨域依赖时才读第二个，最多 2 个）。无匹配（退出码 2）是合法结果：改用 `techniques/methodology.md`，grep `library/INDEX.tsv`，把缺口记录到 `library/GAPS.tsv`，**绝不硬套**。
2. **第二层：库技能**。仅在路由或 `route.py` 明确点名时读取 `library/<collection_dir>/SKILL.md`，同时打开 ≤3 个。需要自行检索时只 grep `library/INDEX.tsv`，**禁止整读 `library/INDEX.md`（423 KB）**。

| 信号（EN / 中文） | 只读取 |
|---|---|
| 信息收集 / CDN / DNS / ASN / 子域 / 云存储 / dorking / 测绘 / 情报收集 | `techniques/recon.md` |
| Web / API / GraphQL / WebSocket / WAF / 注入 / 反序列化 | `techniques/web.md` |
| AD / 内网 / 凭据（**仅明确授权的内网任务**） | `techniques/ad.md` |
| AWS / Azure / GCP / K8s / 容器 / 云 | `techniques/cloud.md` |
| 数据库端口 / 连接串 / MySQL / MSSQL / PG / Oracle / Redis / Mongo | `techniques/database.md` |
| APK / IPA / EXE / 固件 / 逆向 | `techniques/reversing.md` |
| EDR / AV 绕过 / OPSEC / 武器化（**仅明确授权的对标验证**） | `techniques/evasion.md` |
| Linux / Windows 提权 | `techniques/privesc.md` |
| 横向移动 / 凭据获取 / 持久化 | `techniques/lateral.md` |
| C2 / 隐蔽信道 / 数据外传 | `techniques/c2-exfil.md` |
| 无线 / IoT / 硬件 / Web3 / 密码学 / AI-LLM / 工控 | `techniques/special.md` |
| 漏洞复现 / fuzz harness / 崩溃特征 / PoC 最小化 | `techniques/fuzzing-vulnrepro.md` |
| 利用开发 / pwn / N-day | `techniques/exploit-dev.md` |
| 报告 / writeup / 交付物 | `techniques/reporting.md` |
| 方法论 / 流程 / 兜底 | `techniques/methodology.md` |

`ad.md` 与 `evasion.md` 上下文占用大，只在明确匹配时进入。

## 与 SISRC 内置 Skill 的映射

| RedCat 路由 | 优先复用的 SISRC 内置 Skill | 说明 |
|---|---|---|
| `recon.md` | `redteam-cyberspace-attack-surface`、`api-recon`、`scopesentry-mcp` | 授权范围、空间搜索与接口盘点以 SISRC 工具为准 |
| `web.md` | `web-app-penetration-testing`、`api-security-testing`、`owasp-top-10-testing` | ZAP / Browser MCP / `playwright-cli` 仍按 SISRC 规则 |
| `ad.md` | `conducting-internal-network-penetration-test` | 未接入 BloodHound 时按 SISRC 现有降级说明 |
| `methodology.md` | `authorized-pentest-router`、`application-security-testing` | SISRC 原生流程表负责常规任务分派 |
| `reporting.md` | `reporter` Agent + `redcat-hypothesis-ledger` 出口门 | 报告正文以 SISRC 交付规范为准 |

**匹配顺序**：先按 SISRC 的授权与操作约束判定可行性，再用本路由补技术纵深；两者冲突时以授权约束优先。

## 排名器与数据

- `scripts/route.py`：中英俄关键词表 + BM25-lite v2（字段权重 name/cluster/category/description、同义词扩展、领域门、score cliff、阈值 `T_MIN=0.12`）；`INDEX.rank.json` 缺失或过期时自动降级到 v1 子串评分，**路由不会因此中断**。
- `scripts/data/`：`domain_tokens.txt`、`synonyms.tsv`、`adjacency.tsv`。
- `library/INDEX.tsv`：1687 条技能索引（含 tier、评分、描述、上游仓库）；`GAPS.tsv` 记录 136 个无合适技能的缺口；`LICENSES.tsv` / `LINKS.tsv` / `MANIFEST.tsv` 保留溯源。
- **默认未导入 1687 个第三方技能正文**：本目录只带索引。命中候选后，若已导入正文则读取 `library/<collection_dir>/SKILL.md`；未导入时按 `library/LINKS.tsv` 的仓库与 pinned commit 自行获取，或运行 `tools/import_redcat_library.py` 按 tier 与许可过滤导入。

## 上下文与执行纪律

- 根目录同时激活的 technique 路由器 **1 个（默认）、最多 2 个**；库技能 ≤3 个，用完即释放。
- 根线程顺序执行选中的 technique；并行子任务（DNS 爆破、逐主机 dorking、端口扫描）作为后台 lane 派发，子 lane 只把产物写到 `case/artifacts/` 或 SISRC 任务工作目录，**只有根线程写台账**。
- RECON / ENUMERATE 并行；EXPLOIT / POST-EXPLOIT / 横向移动**串行、同时最多一条**。
- 放弃假设前必须检索 Web / writeup / PoC / CVE / NVD / 厂商文档并记录；工具缺失走「检查 → 安装 → 等价工具 → 手工/API → 记为限制」回退链，绝不伪造输出。
- 运行时先探测平台（Windows / Linux），按 `techniques/` 中的 Unix→Windows 映射替换命令；HTTP 客户端优先带真实浏览器指纹的 `curl-impersonate` / `curl_cffi`，而非裸 `curl` / `requests`。

## 自测与一致性校验

```text
python3 scripts/smoke.py            # 路由表 + 门禁 + 台账端到端冒烟
python3 scripts/verify_index.py     # 路由表/techniques/索引/排名器一致性
python3 scripts/golden_rank.py      # 排名器 golden + property 测试
```

修改 `library/INDEX.tsv` 后必须重建统计：`python3 scripts/build_rank.py --index library/INDEX.tsv --out library/INDEX.rank.json`，否则一致性校验会因 `index_sha256` 不匹配而失败。

## 来源与许可

见同目录 `NOTICE.md`。索引与脚本来自 aels/redcat；第三方库技能保留各自上游许可，导入前需核查再分发义务。仅限明确授权的安全测试使用。
