# 参考 aisrc-go 优化 sisrc —— 对比清单与落地方案

> 状态：方案阶段，未改任何代码。核对时间 2026-12-22。
> 结论先行：sisrc 并非缺机制，而是**部分机制是 aisrc-go 的旧口径**；优化重点是「参数与语义对齐」+「补齐工程化工具链」，不是整包移植。

## 一、两个项目的实际关系（核对结论）

| 维度 | aisrc-go-1.7.1 | sisrc-0.0.2 | 判断 |
|---|---|---|---|
| 定位 | 功能极广的 AISRC Go 移植（移动端/Frida/隧道/资产发现/漏洞定级等 40+ 模块） | 独立维护的 LLM 多 agent 渗透系统（agent/流量录制/代理VPN/人在环路/MCP/自更新） | 定位不同，功能不可照搬 |
| 前端 | 纯静态单文件（app.js 899KB），无 Node 构建 | Next.js + `out` 静态产物 | 保持各自现状 |
| 熔断 | `internal/llm/breaker.go`：30s/2m/5m 阶梯、主模型豁免、半开探针、软失败窗口、Snapshot | `internal/llmpool/health.go`：1m/5m/30m 阶梯、有持久化/策略覆盖，**无**主模型豁免/半开探针/软窗口 | **可对齐（P1）** |
| 结算轮 | `internal/engine/settle.go`：手写 2 轮白名单、拒答不算「无发现」、只写回 | `internal/agent/wrapup.go`：per-run + 任务超时两套、后台可配、走 norma SDK settlement，**更成熟** | sisrc 更强，仅补语义细节（P1） |
| 证据检索 | `evidence_search` 纯读工具，按需找回 evidence_id | 有 `internal/evidence/` + `node_detail`/`list_findings` 按需取证，**无独立检索工具** | 可补（P2） |
| 静默看护 | `StartEgressWatch`：任务 running 却 5 分钟无出站即告警，阈值动态可读 | planner 有心跳巡检，但**无**「无出站流量」看护 | 可补（P1） |
| 迁移 | 编号迁移 0001..0049 + EnsureSchema 记录 applied + 序列自愈 | `schema.sql` go:embed 每次启动幂等 Exec + 数据回填 | 各有优劣，台账可补（P2） |
| 引导令牌 | EnsureBootstrapToken 一次性令牌 | `reset-password.sh` 设密码 | 机制不同，不建议改 |
| Makefile | 有 build/run/probe/vet/fmt | **无** | **可补（P0）** |
| watch-parent | 有 `--watch-parent` + 跨平台 parent_*.go + 脚本传参 | **无** | **可补（P0）** |
| 设备依赖检查 | 启动脚本检查 adb/frida/tshark 等 | 脚本已有健康检查/日志分离，无设备探测 | 可补（P0） |

## 二、P0 · 工程化工具链（低成本，零业务风险）

### 1. 新增 Makefile
- 文件：`sisrc-0.0.2/Makefile`（新建）
- 目标：`build`（`go build -o bin/sisrc ./cmd/sisrc`）、`run`、`test`（`go test ./...`）、`vet`、`fmt`、`release`（复用现有 package.ps1）
- 直接照 aisrc-go 的 Makefile 结构改路径即可，无需改任何 Go 代码。

### 2. `--watch-parent` 防孤儿进程
- 文件：`cmd/sisrc/main.go`（加 flag + 在 signal ctx 后调用 `watchParentExit`）、新建 `cmd/sisrc/parent_windows.go` 与 `parent_other.go`（可直接拷 aisrc-go 同名文件，改包名）
- 脚本：`bin/run-sisrc.cmd`、`bin/run-sisrc.sh` 的启动命令加 `--watch-parent`
- 效果：启动窗口关闭/Ctrl+C 后服务进程自动退出，不留孤儿监听端口。

### 3. 启动前设备工具依赖检查
- 文件：`bin/run-sisrc.cmd` / `bin/run-sisrc.sh`，在健康检查段后加一段 `for` 循环探测 adb / idevice_id / frida / frida-ps / tshark / pymobiledevice3
- 只打印提示，不阻断启动（与 aisrc-go 一致）。

**验证**：`make build && make test` 通过；`run-sisrc.cmd` 启动后关窗，确认端口释放。

## 三、P1 · 稳定性机制（中成本，需回归测试）

### 4. 熔断口径对齐 `internal/llmpool/health.go`
- 阶梯 `1m/5m/30m` → `30s/2m/5m`（aisrc-go 的实测结论：网关 429 恢复常在几十秒到几分钟，30 分钟锁死是假死）。
- 新增「主模型豁免」：active/default profile 失败只记账、不冷却（需 pool 层传入 isDefault 标记）。
- 新增半开探针 TTL（15s）：一次探针失败不立刻重新计时，避免死模型每轮吃超时。
- 软失败窗口：超过 3 分钟无失败则清零计数。
- 同步更新 `internal/llmpool/health_policy_test.go` 的期望值。

### 5. 结算轮语义补强（不改 SDK）
- sisrc 的 wrapup 已成熟，**不要替换**为 aisrc-go 的手写 settle。
- 仅在判定层补一条：模型拒答 / 空回复（`c.Finished` 但未写回任何事实）时，记录为「结算轮失败」而非「确认无发现」，避免把失败伪装成结论。
- 文件：定位 norma settlement 结束回调处（待确认具体挂载点），加一条 stall 判定 + 活动日志记录。

### 6. 任务静默看护（新增）
- 新建 `internal/agent/egresswatch.go`，逻辑照 aisrc-go `internal/engine/egresswatch.go`：
  巡检 running 任务 → 取 `MAX(evidence.created_at)` 与 `MAX(activity.created_at)` → 超过阈值（默认 5 分钟）且距上次告警超过 repeat（30 分钟）则写一条活动告警；阈值每轮动态读设置。
- 在 `cmd/sisrc/main.go` 启动队列后拉起 goroutine，`ctx.Done()` 退出。
- 需确认 sisrc 的 evidence/activity 表时间列（已见 `db/evidence`、`db/activity_page_test.go`，映射时对照实际列名）。

**验证**：`go test ./internal/llmpool/... ./internal/agent/...`；用一个 mock 死模型验证熔断 30s 后放行探针；构造静默任务验证告警只发一次。

## 四、P2 · 规范与增强（按需，收益长期）

7. `evidence_search` 纯读工具：在 `internal/agent/tools.go` 注册一个按关键词检索已落库证据、返回 evidence_id 的工具，供结算轮找回忘记的 id；与现有 `node_detail`/`list_findings` 共用取证链路。
8. 迁移台账：把 `schema.sql` 逐步拆成编号迁移 + applied 记录表，便于审计升级（改动大，建议单独排期）。
9. 路由 probe：新增 `tools/probe_routes.py`，对运行中的服务逐条实测 GET 路由，作为发布前回归。

## 五、明确「不建议移植」的部分

- aisrc-go 的移动端 / Frida / 隧道 / WebShell / 资产发现等功能模块 —— 两个项目定位不同，硬搬会破坏 sisrc 架构。
- aisrc-go 的一次性引导令牌 —— sisrc 用 `reset-password.sh`，机制不同，改了反而增加迁移成本。
- aisrc-go 的手写 settle —— sisrc 的 wrapup 更成熟（两套提示词 + 后台可配 + 按 reason 选词）。

## 六、建议执行顺序

1. P0 三项一起做（纯脚本 + 新文件，半小时级，可立即见效）
2. P1 第 4 项（熔断）——单项改动集中、测试完备，风险最低
3. P1 第 6 项（静默看护）——独立新文件，不动现有逻辑
4. P1 第 5 项（结算语义）——需先确认 SDK 回调挂载点
5. P2 按实际需求排期
