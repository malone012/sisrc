# 情报源采集（二期）落地记录

> 完成时间：2026-12-22。状态：二期情报源已移植并通过端到端验证。

## 一、移植内容

### 情报源包 `internal/assetintel/`（21 个文件）
从 aisrc-go `internal/assetfind` 移植零依赖的情报源采集器：
- **调度器**：`passive.go`（`CollectPassive` 统一入口，多源并发 + 去重 + 告警）
- **采集器**：`github.go`（GitHub 代码/仓库/Gist）、`codesearch.go`（GitLab/Gitee）、`searchengines.go`（Bing/Baidu/360/DDG/PublicWWW）、`intel.go`（urlscan/CommonCrawl/URLhaus 等）、`opensources.go`（Wayback/RapidDNS/OTX/Anubis）、`cyberspace.go`（FOFA/Quake/Shodan/Hunter/ZoomEye/Censys/Netlas/0.0.0.0）、`passivedns.go`、`rdap.go`、`icp.go`、`appstore.go`
- **基础设施**：`httpclient.go`、`prober.go`、`matcher.go`、`favicon.go`、`items.go`、`kinds.go`、`leads.go`、`limits.go`、`textutil.go`、`tune.go`、`timeutil.go`、`parallel.go`、`proxy.go`

### 适配改造
- 包名 `assetfind` → `assetintel`
- 环境变量前缀 `AISRC_` → `SISRC_`
- `prober.go` 的 netutil 依赖改为引用 `internal/assetcheck` 的 `ResolveHostIPs`/`ClassifyScanIP`
- `tune.go` 的 `progressCounter.flush` 去掉 Job/Mutate 依赖（情报源采集不需要 Job 进度写回）
- 未移植 LLM 线索（`llmleads.go`/`pipeline.go` 的 LLM 增强部分），保持包轻量

### HTTP API `internal/server/assetintel.go`
- `POST /api/asset-intel/collect` —— 启动采集（后台 goroutine，内存 registry，保留最近 20 个任务）
- `GET /api/asset-intel/jobs/{jid}` —— 查询进度与结果
- `DELETE /api/asset-intel/jobs/{jid}` —— 清除任务
- 支持前端按源勾选 + API key 透传；`search` 开关同时控制 `EnableSearchMulti`

### 前端 `web/src/`
- `lib/assetintel-api.ts` —— API 封装
- `app/(main)/function/assetintel/page.tsx` —— 情报源采集工作台（根域名输入、7 类源勾选、API key 折叠配置、实时进度、来源分布、结果清单表）
- 导航菜单新增「情报源采集」

## 二、验证结果

| 项 | 结果 |
|---|---|
| `go build ./...` / `go vet` | 通过 |
| `npx tsc --noEmit` | 通过 |
| 前端静态构建 | 通过（38/38 静态页） |
| API 端到端（example.com，仅勾选 CT） | 成功：采集到 4 个去重资产（Cert Spotter + 360 搜索），warning 正确记录 DuckDuckGo 失败 |

## 三、说明
- 情报源结果是瞬时查询，存内存不落库；可通过结果清单手动导入资产发现（当前版本提供结果查看，导入动作留待后续）。
- 测绘源（FOFA/Quake 等）和 GitHub 需在前端填 API key/token；未配置时对应源会告警但不阻断其他源。
- `mergePassiveExtras` 是原版行为：即使只勾部分源，某些 extra 家族仍会按内部开关执行；前端开关已映射到对应 `EnableXxx` 字段。
