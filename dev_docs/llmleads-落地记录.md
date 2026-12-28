# LLM 线索增强移植落地记录

> 完成时间：2026-12-22。状态：已移植并通过端到端验证。

## 一、核心决策

没有整套搬 aisrc 的 llm/llmhub 包（4890 + 1272 行），而是**用 sisrc 已有的 norma `llm.Provider` 桥接**：
- aisrc 的 `llm.Complete(ctx, Profile, system, messages, tools, opts)` → norma 的 `provider.Complete(ctx, llm.CompletionRequest)`
- Profile 由 server 层通过 `providerForProfile(id)` 提供（复用 sisrc 的 profile 配置、API key、recorder、熔断）
- 这样完全不引入 aisrc 的 LLM 体系，也不破坏 sisrc 架构

## 二、落地内容

### `internal/assetintel/`
- `fuse.go`（新）：从 aisrc `llmhub/fuse.go` 复制的共识算法（NormalizeTokens/Intersect/Majority/Agreement/BuildConsensus），纯标准库
- `llmleads.go`（新）：用 norma Provider 重写
  - 保留原版提示词（`llmSystem`）、JSON 解析（含二次重试提示）、`Leads` 结构
  - `LeadProvider{Label, Provider, Model}` 由 server 注入
  - `LLMLeadsFan` 多模型并发投票 → 共识合并（domains 用 BuildConsensus，apps/accounts/mp/brands 用 MajorityPreserve）
  - 无 provider 时优雅降级（warn 提示，不阻断）
- `llmleads_test.go`（新）：7 个纯函数测试

### `internal/server/assetintel.go`
- `intelCollectIn` 增加 `name` / `use_llm` 字段
- `intelJob` 增加 `LlmUsed` / `AIStats`，view 暴露 `llm_used` / `ai_stats`
- collect goroutine：先跑 `CollectPassive`，再在 `use_llm` 时调用 `LLMLeadsFan`，把 AI domains 转成 `PassiveHit{Source:"ai_leads"}` 合并去重
- `assetIntelProviders()`：从 `db.ListProfiles()` + `providerForProfile()` 构造模型列表

### 前端
- `lib/assetintel-api.ts`：`use_llm` / `name` 参数，`AIStats` 类型
- `function/assetintel/page.tsx`：机构名称输入、「用模型补充线索」开关、AI 统计卡片（模型数/模式/线索数）

## 三、验证结果

| 项 | 结果 |
|---|---|
| `go build ./...` / `go vet` | 通过 |
| `go test ./internal/assetintel/` | 7/7 通过（JSON 解析、共识、多数票、降级等） |
| `tsc --noEmit` | 通过 |
| 前端静态构建 | 通过 |
| API 端到端（use_llm=true，example.com） | `llm_used:true`、AI 真实调用返回 1 个域名、去重合并正确、warnings 空 |

## 四、说明
- AI 线索标记来源 `ai_leads`，与其他情报源统一展示；结果仍需 DNS/首页核实（与原版语义一致）。
- 未移植 `llmhub.Memory`（跨轮记忆），因为情报源采集是一次性查询，无跨轮上下文。
- 多模型交叉验证：配置多个 profile 时，`LLMLeadsFan` 自动并发投票并按共识采纳，前端显示「N 模型交叉验证」。
