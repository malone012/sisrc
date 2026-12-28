# assetcheck 主动检测移植 —— 落地记录

> 完成时间：2026-12-22。状态：一期三阶段核心已移植并通过验证。

## 一、实际落地内容

### 引擎 `internal/assetcheck/`（18 个文件）
- 从 aisrc-go 复制 12 个核心文件（4829 行）：`run.go`（三阶段编排）、`endpoints.go`（接口扫描）、`ports.go`/`probe.go`（端口探测）、`targets.go`（目标/IP判定）、`spec.go`（端口预设）、`secrets*.go`（密钥检测）、`job.go`（进度/视图）、`limits.go`/`tables.go`（常量表）、`scan_export.go`
- 新增 4 个适配文件：
  - `store.go` —— Store 接口（把 aisrc-go 的 `*store.DB` 抽象为接口）
  - `netutil.go` —— 移植 `ClassifyScanIP`（公网 IP 判定）+ `ResolveHostIPs`（带缓存 DNS，环境变量改为 `SISRC_DNS_CHECK`）
  - `assetreport.go` —— 移植 `EndpointURL` / `EndpointPriority` 两个纯函数
  - `useragent.go` —— 移植 UA 字典轮换（读 settings 表，键名沿用）
- 移植 2 个纯逻辑测试：`assetcheck_test.go`（21 项）、`probe_sig_test.go`（2 项）

### 数据表 `internal/db/schema.sql`（追加 4 张）
- `asset_check_jobs`（任务元数据，含 summary JSONB，支持重启回看）
- `asset_check_subdomains` / `asset_check_ports` / `asset_check_endpoints`（三类实测结果）

### HTTP API `internal/server/`
- `assetcheck.go` —— 7 个路由：port-config 读/写、asset-checks 启动/查询/删除、assetfind job 检测/ IP 段扫描
- `assetcheck_store.go` —— Store 接口的 PostgreSQL 实现，job 创建/收尾落库

### 前端 `web/src/`
- `lib/assetcheck-api.ts` —— API 封装
- `app/(main)/function/assetcheck/page.tsx` —— 主动检测工作台（目标输入、检测项勾选、端口预设、实时进度、三 Tab 结果表）
- `navigation/sidebar/sidebar-items.ts` —— 新增「资产主动检测」导航项
- `function/assetfind/page.tsx` —— 结果区加「主动检测 →」入口

## 二、验证结果

| 项 | 结果 |
|---|---|
| `go build ./...` | 通过 |
| `go vet ./internal/assetcheck/ ./internal/server/` | 通过 |
| `go test ./internal/assetcheck/` | 23/23 通过（端口解析、常量表计数、JS 路径提取、密钥扫描、软404签名等语义对拍） |
| `npx tsc --noEmit` | 通过 |
| 前端静态构建 `next build --webpack` | 通过（37/37 静态页） |
| API `GET /api/port-config` | 返回端口预设（web 37 个 / top100 97 个，与原版一致） |
| API `POST /api/asset-checks` + `GET` | 端到端跑通，任务完成、DNS 失败目标被正确过滤 |
| job 元数据落库 | `asset_check_jobs` 记录 status/total/done 正确 |

## 三、与原方案的差异（已修正）

1. 方案里列的 `pipeline.go`/`github.go`/`mine.go` 等其实是 **test fixture 生成器**，不是核心引擎；真正的核心只有 12 个文件 4829 行。
2. 新增了 job 元数据持久化（`SaveJobStart`/`SaveJobFinish`）与 GET 的 DB 回退，兑现「重启后历史任务可查」承诺。
3. `Job.View()` 增加 `endpoint_rows` 字段，前端接口 Tab 才能显示结果。
4. store 采用「工厂模式」：引擎生成 jid 后调用工厂拿到绑定 jid 的 store，解决"落库时不知 jid"问题。

## 四、未做（二期）
- 情报源：LLM 线索 / GitHub / 代码搜索 / 云厂商 / ICP / RDAP（依赖 aisrc 独有 llm/secret 体系）
- 检测结果打通到 agent 资产库（`insert_assets` 链路）
- 主动检测结果与 assetfind job 的双向回写增强

## 五、部署注意
- 前端产物需从 `web/out` 同步到 `internal/server/webui/dist` 后，用 `-tags embedui` 重新编译才会内嵌新页面。
- 数据库表在 sisrc 服务启动时由 schema.sql 自动创建，无需手工执行。
