# 把 aisrc-go 资产主动检测（assetcheck）集成到 sisrc —— 集成方案

> 状态：方案阶段，未改任何代码。核对时间 2026-12-22。
> 目标：把 aisrc-go `internal/assetcheck` 的三阶段主动检测（子域枚举 → 端口扫描 → 接口扫描）完整移植到 sisrc，暴露 HTTP API + 前端页面。

## 一、现状与缺口

| 能力 | aisrc-go | sisrc 现状 |
|---|---|---|
| 被动发现（FOFA/Hunter/Quake/ZOOMEYE） | `assetfind` | **已有** `cyberspace_discovery.go` + `assetfind` job |
| 轻量 HTTP 探测 | `recheck-web` | **已有** `runAssetFindWebProbes` |
| 子域名枚举（字典 × 根域 DNS 实测，只留公网 IP） | `assetcheck.Enumerate` | **缺** |
| 端口扫描（TCP connect + banner + HTTP + 指纹） | `assetcheck.PortPhase` | **缺**（仅 agent 提示词里提过，无引擎） |
| 接口扫描（页面/JS 路径 + 参数，实测；软404过滤） | `assetcheck.ScanEndpoints` | **缺** |
| 优质资产 / 密钥泄露检测 | `assetcheck.secrets` | **缺** |
| 端口配置 / 台账导入回写 | `port-config` + `AssetfindUpdateFromPorts` | **缺** |

结论：sisrc 的「资产发现」= 被动采集；缺的是「主动实测」引擎。两者数据模型不同（sisrc 用 `assetfind_items`，aisrc-go 用 `asset_set_*`），**不能共用表**。

## 二、移植边界（依赖分析，已核对）

`assetcheck` 仅依赖 4 个 aisrc 内部包 + 标准库，移植可控：

| 依赖 | 用到的符号 | sisrc 替代方案 |
|---|---|---|
| `aisrc/internal/netutil` | `ClassifyScanIP`、`ResolveHostIPs` | 需移植这 2 个函数（`netutil.go:93` + `scan.go:24`），无第三方依赖 |
| `aisrc/internal/useragent` | `Current()` | 改为一个固定 UA 常量或复用 sisrc UA 配置 |
| `aisrc/internal/assetreport` | `EndpointPriority`、`EndpointURL` | 这 2 个是纯函数，直接移植 |
| `aisrc/internal/store` | `AssetSet*` 读写 8 个方法 | **关键改造点**：抽象成接口 `checkStore`，由 sisrc 新表实现（见下） |

 sisrc 已有 `miekg/dns v1.1.72`、`dnsx v1.2.3`，DNS 阶段无需新增依赖；其余阶段全部走标准库 `net` / `net/http`。

## 三、文件清单与落地步骤

### 阶段 1：新建 sisrc 主动检测引擎（可独立编译）

1. 新建 `internal/assetcheck/`（从 aisrc-go 复制并改造，约 5000 行 + 常量表）
   - 直接复制：`limits.go`、`tables.go`、`spec.go`、`job.go`、`candidates.go`、`subdomain.go`（DNS 阶段）、`prober.go`、`ports.go`、`endpoints.go`、`secrets.go`、`secrets_rules.go`、`favicon*.go`、`textutil.go`、`parallel.go`、`timeutil.go`、`scan_export.go`
   - 改造：`run.go`、`pipeline.go`、`mine.go`、`mine_brief.go`、`opensources.go`、`github.go`、`codesearch.go`、`intel.go`、`cyberspace.go`、`proxy.go`、`appstore.go`、`icp.go`、`rdap.go`、`searchengines.go`、`osint.go`、`passivedns.go`、`leads.go`、`llmleads.go`、`matcher.go`、`registry.go`、`recheck.go`、`subjectpending.go`、`wildcard.go`、`adapters.go`（新）
   - 说明：带 LLM / 开源情报 / 云厂商的源文件依赖 aisrc 的 llm、secret 包；若只搬三阶段核心，可**先排除** `llmleads.go`/`codesearch.go`/`github.go` 等情报源，后续按需加。方案按「完整三阶段核心」排期，情报源列为 P2。
2. 新建 `internal/assetcheck/store.go`：定义 `checkStore` 接口（8 个方法），由 sisrc 的 `db.DB` 实现，落库到新表 `asset_check_*`。
3. 新建 `internal/assetcheck/netutil.go`：移植 `ClassifyScanIP`（公网 IP 判定，内网/保留段/回环丢弃）与 `ResolveHostIPs`。
4. 复制 testdata 与单测（`assetcheck_test.go` 等），替换 fixture 路径。

### 阶段 2：数据表（PostgreSQL，追加到 `internal/db/schema.sql`）

新增 4 张表，与现有 `assetfind_items` 分离（避免脏数据混写入被动发现结果）：

- `asset_check_jobs`：job_id、scope/targets、checks、port_mode、状态、阶段、计数、时间预算、进度备注
- `asset_check_subdomains`：job_id、host、ip、来源、解析时间
- `asset_check_ports`：job_id、host、port、state、service、banner、fingerprint、http_status
- `asset_check_endpoints`：job_id、host、port、url、method、params、source、status、signature
- `asset_check_secrets`（可选，P2）：job_id、host、url、category、value、confidence
- 索引：`(job_id, host, port)`、`(job_id, host)`、`(job_id, created_at)`
- 清理策略：按 job 分区清理，重复检测不累积（照 aisrc-go 的 `host = ANY($3)` 语义）

### 阶段 3：HTTP API（Go 1.22+ ServeMux，照 sisrc 现有风格）

注册文件 `internal/server/assetcheck.go`（用 `mux.HandleFunc("GET /api/...", ...)`，与 `assetfind.go` 一致）：

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/port-config` | 读端口预设/自定义端口串/过滤打印机端口开关 |
| PUT | `/api/port-config` | 写端口配置 |
| GET | `/api/asset-checks/{jid}` | 查任务进度与结果（阶段/计数/备注/条目） |
| POST | `/api/assetfind/jobs/{jid}/check` | 从被动发现 job 选中的条目启动检测 |
| POST | `/api/assetfind/jobs/{jid}/check-all` | 全量启动检测 |
| POST | `/api/assetfind/jobs/{jid}/scan-ip-ranges` | IP 段探活 + 端口扫描 |
| POST | `/api/asset-checks` | 直接按 targets 启动（不依赖 assetfind job） |
| DELETE | `/api/asset-checks/{jid}` | 停止/删除任务 |

进度查询与 aisrc-go 一致：**以数据库为权威来源**（进程重启后进度不丢），内存只放运行中的 job 句柄（MAX_JOBS=20，超出淘汰最旧）。

### 阶段 4：前端页面（Next.js）

- 新建 `web/src/app/(main)/function/assetcheck/page.tsx`：主动检测工作台
  - 目标输入（域名/IP/CIDR/台账 IP:端口）、检查项勾选（子域/端口/服务/指纹/接口/优质资产）、端口预设选择
  - 进度面板：阶段、计数、实时备注（轮询 `GET /api/asset-checks/{jid}`）
  - 结果列表：子域表 / 端口表 / 接口表 / 密钥表，支持筛选与导出
- 新建 `web/src/lib/assetcheck-api.ts`：API 封装（照 `assetfind-api.ts`）
- 在 `assetfind/page.tsx` 的结果条目上加「主动检测」按钮，调用 `/api/assetfind/jobs/{jid}/check`
- 导航菜单加「资产主动检测」入口

### 阶段 5：接线与验证

- `internal/server/server.go`：注册上面 8 个路由（或独立 `registerAssetCheckRoutes`）
- `cmd/sisrc/main.go`：无需改（server.New 内部注册）
- 验证：
  1. `go test ./internal/assetcheck/...`（移植单测 + 逐项对拍 fixture：web 38 / top100 100 / top1000 1005 / rce 48 / lite 20）
  2. `go build ./cmd/sisrc` 通过
  3. 起服务，用本地靶机（如 127.0.0.1 起几个监听端口）实测三阶段：DNS 解析 → 端口开放判定 → 接口发现
  4. 前端页面手动走一遍：启动 → 进度 → 结果 → 导出
  5. 重启服务后查询旧 job，确认进度/结果未丢

## 四、关键实现约束（照抄，否则结果漂移）

1. **分阶段独立时间预算**：子域 45s、端口 150s（全量 300s）、接口 `min(900, 120+6×入口数)`。一个总预算会让慢站点的端口阶段挤掉接口阶段。
2. **Python 语义对齐**：`str.isdigit()` 只认 ASCII；`s[:n]` 按字符（rune）截断；`dict.fromkeys` 去重保序；RE2 无前后瞻，命中后手工复核前后字节。
3. **公网 IP 判定**：只留能解析出公网 IP 的子域，内网/保留段/回环一律丢弃（`ClassifyScanIP`）。
4. **开放端口判据**：`HIT_STATUS` 里有明确服务证据才算开放，不能只凭 TCP connect 成功。
5. **软 404 过滤**：接口扫描时与兜底页签名一致的按软 404 丢弃。
6. **常量表不手抄**：端口表 1005 条、接口路径 424 条、指纹 39 条，用脚本从 aisrc-go 的 `tables.go` 直接搬运，配单测对拍数量。
7. **回写时机**：扫描收尾时把连通性与 HTTP 状态回写，放在检测任务收尾阶段（不能放独立协程，重启会丢）。

## 五、工作量与风险

| 项 | 估算 | 风险 |
|---|---|---|
| 引擎移植（核心三阶段 + 端口/接口表） | 大（~4000 行） | 中：store 接口适配、常量表对拍 |
| 情报源（LLM/GitHub/代码搜索等） | 中（~1000 行） | 高：依赖 aisrc 的 llm/secret 包，**建议 P2 再做** |
| 数据表 + store 实现 | 中 | 低 |
| HTTP API | 小 | 低 |
| 前端页面 | 中 | 低 |

主要风险点：
- `store` 接口适配（8 个方法）是唯一结构性改动，其余基本可直接搬。
- 情报源依赖 aisrc 独有的 LLM/secret 体系，硬搬会破坏 sisrc 架构 → 建议一期只做三阶段核心。

## 六、建议排期

1. **一期（本次方案范围）**：三阶段核心引擎 + 4 张表 + HTTP API + 前端页面
2. **二期（P2）**：情报源（LLM 线索 / GitHub / 代码搜索 / 云厂商 / ICP / RDAP）+ 密钥泄露检测
3. **三期**：把主动检测结果导入 sisrc 资产库（`insert_assets` 链路打通），让 agent 任务可直接消费

## 七、需要你确认的取舍

1. 一期是否同意「只搬三阶段核心，情报源放二期」？（强烈建议是，否则依赖链会拉长且破坏 sisrc 架构）
2. 新表用 `asset_check_*` 独立命名空间，不复用 `assetfind_items` —— 确认？
3. 前端是新建独立页面 `/function/assetcheck`，还是在现有 `assetfind` 页面加 Tab？（方案按独立页面写）
