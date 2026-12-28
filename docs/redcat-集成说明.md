# RedCat 相对 ARTEX 的增量与 SISRC 集成说明

> 核对时间：2026-12-22。参考上游：`aels/redcat`（commit `d3008151d627438e0bb7f479ad8903949f1c6b21`）；对比基线：ARTEX 开源版与本地 `sisrc-0.0.2`（两者同源：Go 单体后端 + Next.js 前端 + PostgreSQL + norma SDK + 资产图/探索图双图架构）。

## 一、结论先行

RedCat 的标题就是 **「RedCat. Use when ARTEX is failing.」**。它不是另一套自主渗透执行引擎，而是给 AI Agent 套上的**假设驱动方法论 + 机器校验门禁 + 大规模按需技能库**。ARTEX/SISRC 强在双图自主推进、流量录制、拦截审批、人在环路与漏洞复测；RedCat 补的是**「假设级」的思维纪律与出口门禁**，以及**信号级的确定性技术路由**。

因此本次集成采用「机制移植 + SISRC 原生对接」，不替换 SISRC 的双图引擎与报告链路。

## 二、RedCat 处理了哪些 ARTEX 没有的

### 2.1 方法论与状态机（ARTEX 完全缺失）

| 能力 | ARTEX / SISRC 现状 | RedCat 增量 |
|---|---|---|
| **假设驱动 + 反向边状态机** | 事件驱动图变更 → planner 派意图 → worker 执行，失败靠 planner 重派，无显式假设状态 | `IDLE → RECON ⇄ ENUMERATE ⇄ VALIDATE → EXPLOIT → POST-EXPLOIT → REPORT`，新信号/证伪/失败**回退**，不机械前进 |
| **三阶段假设生成** | 意图直接来自态势与事实 | Pass 0 模型首创 ≥3 条（`origin: model`）→ Pass 1 清单补齐（`origin: skill`）→ Pass 2 负空间（系统做了什么技能没描述） |
| **技能是透镜不是边界** | 无技能来源标注，未映射发现无一等公民地位 | `origin` / `deviates_from` / `deviation_note` 记录偏离；无技能映射但证据充分的结论照常成立，禁止因无映射降级 |
| **独立验证协议** | 有「候选漏洞复核」与独立命令复现，但未形式化反误报判据 | 良性孪生（benign twin）→ 差分对照（status/body/latency）→ 观察效应而非代理（唯一 token）；`SURVIVES / DEMOTE / REVISE` |
| **决策门（Decision Gate）** | 无稳定记录点 | 初始 RECON、每次 VALIDATE、EXPLOIT 成败、预算 80%/50%/20%、新攻击面、假设停滞 3 轮，均记录选项/选择/理由 |
| **放弃前强制检索** | 无强制要求 | 搁置/否决假设前必须检索 Web / writeup / PoC / CVE/NVD / 厂商文档并记录搜索结果 |
| **工具缺失回退链** | 依赖环境预装工具或人工配置 | 检查 → 自动安装（无权限装用户目录）→ 等价工具 → 手工/API → 记为证据限制；禁止伪造输出 |
| **执行序列化与 lane 简报** | worker 并发由引擎控制，无利用阶段串行约束 | RECON/ENUMERATE 并行；EXPLOIT/POST-EXPLOIT/横向串行 ≤1；后台 lane 五块简报、超时/停滞 2 poll 收尾 |
| **运行时适配与指纹** | 命令按环境写死；浏览器走 Browser MCP / playwright-cli | Unix↔Windows 命令映射表；HTTP 优先 `curl-impersonate` / `curl_cffi` 真实 Chrome 指纹 |

### 2.2 机器校验门禁（ARTEX 完全没有）

| 能力 | ARTEX / SISRC 现状 | RedCat 增量 |
|---|---|---|
| **授权入口门** | 任务范围、操作约束、intercept 审批门（运行期拦截） | `case_guard.py` 启动硬门：`scope.md` 缺 `status: granted` / `scope_targets` / `depth` / `time_window` 即退出码 2，**禁止一切 ACT**，只允许读文档与路由 |
| **一次性授权 + 歧义策略** | 用户在任务中给约束 | 一次性确认并锁定；`default-ask` / `--default-act` 歧义策略，范围变更需操作者确认并追加 |
| **追加式假设台账** | 探索图存 goal/intent/fact/finding，无假设级证据角色与哈希 | `case/ledger.jsonl` append-only；hypothesis/evidence/verdict 三类记录、SHA-256 产物哈希、路径逃逸防护、全量完整性校验、末行损坏修复、8000 字符黑板折叠 |
| **报告出口门** | 有 `report_finding` 证据校验与 reporter Agent，但无跨发现的机器退出门 | `case_ledger.py verify --report`：`confirmed` 必须有 observation + reproduction + impact 三角色闭环，不允许未关闭 `provisional`，`killed` 须有 refutation；全 skill 来源时给出锚定警告 |
| **会话黑板注入** | 每轮 graph_overview 预取 | `SessionStart` 钩子注入压缩后的 Confirmed / Provisional / Active / Deferred 与完整性错误 |

### 2.3 技能路由与知识库（ARTEX 仅 12 个内置 Skill + 手工路由表）

| 能力 | ARTEX / SISRC 现状 | RedCat 增量 |
|---|---|---|
| **确定性二级路由** | `authorized-pentest-router` 手工中文映射表，LLM 自行判断 | `route.py`：15 个 technique 路由器 + 中英俄关键词表，确定性输出 PRIMARY / ALT / LIBRARY CANDIDATES，无匹配 exit 2（合法结果，不硬套） |
| **排名器** | 无 | BM25-lite v2：字段权重、同义词扩展、领域门与邻接表、score cliff、理想文档归一化、rank.json 新鲜度校验，自动降级 v1 |
| **大规模按需库** | 12 个内置 Skill | 1687 条精选技能索引（112 个上游仓库，279 elite / 811 strong / 476 usable / 121 thin），覆盖 23 个类别；库目录不自动进上下文，仅由路由点名后按需读 |
| **上下文预算** | 全量 Skill 元工具可见 | 同时激活 technique ≤2、库技能 ≤3、INDEX 只 grep 不整读 |
| **一致性自检** | 无 | `verify_index.py` / `golden_rank.py` / `smoke.py` 校验路由表↔techniques↔索引↔排名统计一致 |
| **深度侦察与专项技术** | 常规 Web/API/代码/内网流程 | 505 行侦察协议、攻击面台账（ASL）、组件深度挖掘（固件获取/解密/源码审计）、AD/云/数据库/逆向/免杀/提权/横向/C2/无线 IoT/Web3/AI-LLM/漏洞复现/利用开发路由器 |

### 2.4 明确重叠、无需重复移植的部分

ARTEX/SISRC 已具备且更成熟：**双图架构与锚点覆盖度、worker 间过程级信息交换、planner 多轮共享 todolist、MITM 流量录制与 CA 留痕、拦截审批与操作约束、人在环路 mainagent、MCP/Skill 管理 UI、漏洞复测 retester、任务运行窗口、收敛式结算轮**。

## 三、已集成到 SISRC 的内容（零侵入：只新增，不改任何现有文件）

> 按用户要求：**挖洞逻辑、既有提示词、既有 Skill、README 均保持原样**。所有 RedCat 优点以 5 个独立 Skill 形式沉淀，按需调用；这些 Skill 会被 `seedInstalledSkillVisibility` 自动授权给 `auto` / `pentest` / `worker`，可在 Agent 管理中按需关闭可见性。

### 3.1 五个独立 Skill

| 路径 | 承载的 RedCat 优点 |
|---|---|
| `skills/redcat-hypothesis-ledger/` | 假设驱动状态机与反向边、三阶段假设生成、lens-not-boundary、授权入口门 `case_guard.py`、追加式 SHA-256 台账 `case_ledger.py`、三角色报告出口门 `verify --report`、决策门与预算/停滞、黑板注入、3 个模板 |
| `skills/redcat-verification-protocol/` | 独立验证与反误报协议（良性孪生 / 差分对照 / 效应观察 / `SURVIVES·DEMOTE·REVISE`）、放弃前强制检索、验证清单模板 |
| `skills/redcat-skill-router/` | 确定性二级路由、15 个 technique 路由器、1687 条技能索引与 BM25-lite v2 排名器、上下文预算、一致性自检；约 3 MB，**不含**第三方技能正文 |
| `skills/redcat-recon-deepdive/` | 深度侦察执行模型与回环、ASL 攻击面去重台账（`scripts/asl.py`）、组件深挖（指纹→源码/固件→验证）、非标准系统五类假设生成器 |
| `skills/redcat-runtime-discipline/` | 工具缺失五级回退链、Unix↔Windows 命令映射、Chrome 指纹 HTTP 客户端、后台 lane 五块简报与并行/串行约束、证据卫生与清理台账模板 |

### 3.2 可选工具

- `tools/import_redcat_library.py`：按 tier / 分类 / 许可过滤把第三方技能正文导入 `skills/redcat-skill-router/library/`；默认只预览，仅导入明确宽松许可，生成 `IMPORTED.md` 溯源清单。导入目录不会被 norma `skill.LoadDir` 自动注册为可调用 Skill，仅由路由按需读取。

### 3.3 使用方式（全部可选，不改动 SISRC 主流程）

1. 需要严格证据链时：在任务工作目录创建 `case/scope.md` → `case_guard.py` 通过 → 全程 `case_ledger.py` 追加 → 报告前 `verify --report`；之后仍按 SISRC 原流程 `report_finding` / `update_finding_report`。
2. 需要专项纵深时：`route.py --hint "<任务描述>"` → 只读 PRIMARY 路由器；深度侦察与组件审计用 `redcat-recon-deepdive`；反误报用 `redcat-verification-protocol`；跨平台与并发编排用 `redcat-runtime-discipline`。

## 四、未移植与风险提示

1. **未整包导入 1687 个第三方技能正文**：redcat 的 `library/README.md` 与 `NOTICE.md` 明确提示——部分上游仓库无公开许可，**不自动授予再分发权**。SISRC 为 AGPL-3.0 项目，整包嵌入会带来许可合规风险并使发布包从数十 MB 增至约 162 MB。需要时按 `tools/import_redcat_library.py` 过滤导入并逐项核对。
2. **未改 Go 后端与任何既有文件**：假设台账、路由与纪律全部以「新增独立 Skill + stdlib Python 脚本」形式落地，与 SISRC 的探索图证据链并行作为可选严格模式，不改变现有数据库 schema、提示词种子、挖洞逻辑与报告导出链路，零回归风险。若后续需要把 `verify --report` 做成任务级强制后端门禁，可单独排期。
3. **方法论归属**：Black-cat 方法论、reverse-skill 工程模式与 RedCat 胶水代码的来源见各个 Skill 的 `NOTICE.md`；上游内容保留各自许可。
4. **合规**：所有这些能力仅限明确授权的安全测试；RedCat 的「自动安装工具」「激进利用手法」等条款在 SISRC 中仍受任务操作约束、拦截规则和用户所在地区法律约束，不得据此绕过授权边界。

## 五、验证结果

2026-12-22 在 `sisrc-0.0.2` 本地实测（Python 3 / Go 1.26.11 windows/amd64）：

| 检查 | 结果 |
|---|---|
| `python3 skills/redcat-skill-router/scripts/smoke.py` | `SMOKE PASS`：路由表 + `case_guard` + 台账 provisional→confirmed→`verify --report` + 未映射假设自测 |
| `python3 skills/redcat-skill-router/scripts/verify_index.py` | `PASS`：1687 INDEX 行、15 个 technique 文件、同义词/邻接/rank.json 一致 |
| `python3 skills/redcat-skill-router/scripts/golden_rank.py` | `GOLDEN PASS`：13 个 golden 用例、反例锁定、5 项属性测试 |
| 中文路由样例 `"帮我梳理 example.com 的子域和资产测绘"` | `PRIMARY: techniques/recon.md`、`ALT: techniques/ad.md`、RANKER 2.0.0，给出 2 条库候选 |
| `python3 skills/redcat-hypothesis-ledger/scripts/test_ledger_unmapped.py` | `PASS`：未映射 confirmed 通过出口门、旧记录兼容、全 skill 来源为软警告 |
| `python3 tools/import_redcat_library.py --source <redcat-clone> --dry-run` | 1687 条中按默认 `elite,strong` + 宽松许可匹配 446 条（跳过 tier 597、许可 644），未写入文件 |
| `python3 skills/redcat-recon-deepdive/scripts/asl.py` | `ADDED` → `DUPLICATE` → `MARKED` → `stats`/`list` 正常，重复项仅 1 行、附来源与步骤 |
| 5 个独立 Skill 的 frontmatter | `name` 与目录名一致、`description` 非空 |
| `go build ./...` | `BUILD OK`（未改动任何 Go 源文件与既有提示词） |

> 说明：Windows 下既有的 `internal/server.TestSkillRelPath` 因断言 POSIX 路径分隔符而失败，与本次集成无关（本次未修改 Go 代码）。
> Windows 上 git 检出会把 `INDEX.tsv` 转为 CRLF，导致 `INDEX.rank.json` 的 `index_sha256` 校验失败；本次已将 `INDEX.tsv` 还原为 LF 与上游哈希一致。若日后在 Windows 重新保存/编辑该文件，需运行 `python3 skills/redcat-skill-router/scripts/build_rank.py --index skills/redcat-skill-router/library/INDEX.tsv --out skills/redcat-skill-router/library/INDEX.rank.json` 重建统计。
