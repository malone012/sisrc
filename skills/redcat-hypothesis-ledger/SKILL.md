---
name: redcat-hypothesis-ledger
description: 在已授权的 SISRC 任务中启用 RedCat 假设驱动与双门禁方法：授权范围入口门、追加式假设/证据/结论台账、三角色证据出口门、独立证伪协议与决策门。用户要求严格证据链、假设驱动、授权范围锁定、验证模式或报告门禁时使用；不替代 SISRC 的探索图、流量录制与拦截审批。
license: MIT (glue scripts from aels/redcat; see NOTICE.md)
metadata:
  author: aels
  source: https://github.com/aels/redcat
---

# RedCat 假设驱动台账（SISRC 适配版）

> 本 Skill 移植自 [aels/redcat](https://github.com/aels/redcat) 的核心方法论与门禁脚本，补齐 ARTEX / SISRC 原生流程中缺失的**假设级状态机与机器校验门禁**。
> **只在明确授权的目标上使用。** SISRC 原有的任务范围、操作约束、拦截审批、流量录制与漏洞复测继续生效，本 Skill 不绕过它们。

## 何时启用

- 用户显式要求「假设驱动」「严格验证 / 反误报」「验证模式」「三角色证据链」「报告门禁」「范围锁定」；
- 复杂、高价值、易误报的目标，需要把「观察 → 假设 → 证伪/证实」逐条留痕并在出报告前做机器校验；
- 与 `redcat-skill-router` 配合，对非标准攻击面做确定性技术路由。

常规 Web/API 评估仍可直接使用 SISRC 内置流程，无需强制建立独立台账。

## 与 SISRC 的边界（不要重复记账）

| 层级 | 归属 | 规则 |
|---|---|---|
| 资产真值 | SISRC 资产图 | `insert_assets` / `list_assets`，不变 |
| 任务推进与血缘 | SISRC 探索图 | `record_fact` / `add_intent` / `report_finding` / `prove_goal`，不变 |
| 流量与命令留痕 | SISRC 流量代理 + activity | `traffic_*` / `get_worker_trace`，不变 |
| 授权与拦截 | SISRC 操作约束 + intercept | 最高优先级，不变 |
| **假设、证据角色、结论、决策门** | **本 Skill 的 `case/ledger.jsonl`** | **追加式 JSONL + SHA-256 产物哈希，仅由主线程经 `case_ledger.py` 写入** |

台账是**补充的严格证据视图**，不是第二套资产图。不得把台账结论与 SISRC 探索图结论矛盾地并存：确认漏洞仍须按 SISRC 规则调用 `report_finding`；台账 `verify --report` 通过只是报告前的必要条件之一，不是充分条件。

## 启动契约（顺序执行，不可跳过）

1. **锁定范围**：在任务工作目录创建 `case/scope.md`（见 `templates/scope.md`），至少填 `status: granted`、`scope_targets`、`depth`、`time_window`；建议一并填 `auth_basis`、`scope_exclusions`、`egress_policy`、`cleanup_policy`、`blue_team_notified`、`gate_mode`。
2. **入口门**：`python3 scripts/case_guard.py case/`。退出码 2 表示**禁止对目标采取任何行动**，只允许读文档与路由；退出码 0 才允许 ACT。
3. **执行**：按假设生成与状态机推进，每个假设、证据、结论都经 `scripts/case_ledger.py` 追加；原始响应/日志/截图写到 `case/artifacts/`，台账只存相对路径与 SHA-256。
4. **出口门**：出报告前 `python3 scripts/case_ledger.py verify --report case/`；任何 `confirmed` 缺少 observation / reproduction / impact 三角色，或仍有未关闭的 `provisional`，都会被拒绝出报告。

> 授权一次性确认，会话内不反复询问；范围变更必须经操作者确认并追加到 `case/scope.md`。`status` 非 `granted` 时严禁执行。歧义默认 `gate_mode: ask`（先问一次并记录决策门）；只有用户显式选择 `act` 才可在锁定范围内直接按假设推进，明确禁止项两种模式都不可越界。

## 台账命令（全部经脚本，禁止直接编辑 ledger.jsonl）

```text
python3 scripts/case_ledger.py hypothesis <case> --id H1 --claim "<假设>" --scope "<范围>" --disprove-if "<证伪条件>" [--origin model|skill|skill-modified]
python3 scripts/case_ledger.py evidence   <case> --id E1 --hypothesis H1 --role observation|reproduction|impact|refutation --effect supports|refutes|context --summary "<摘要>" --artifact artifacts/<相对路径>
python3 scripts/case_ledger.py verdict    <case> --id V1 --hypothesis H1 --status confirmed|provisional|killed|inconclusive|deferred --evidence E1 E2 ... --reason "<理由>"
python3 scripts/case_ledger.py verify     <case> [--report] [--repair-tail]
python3 scripts/case_ledger.py render     <case>
python3 scripts/case_ledger.py context    <case> [--plain]
```

- `confirmed` 必须引用 observation + reproduction + impact 三类证据；`provisional` 至少 observation + reproduction；`killed` 必须有 refutation 角色或 `effect=refutes`。
- 每次追加都会校验全量历史、重算产物 SHA-256、生成 `case/evidence-validation.md`，并返回黑板增量。
- 黑板超过 8000 字符自动折叠 deferred 与历史证据；不可静默截断。`context --plain` 可输出纯文本状态供注入会话。
- 路径逃逸、哈希不匹配、空行或损坏 JSON 会立即报错；仅末行语法损坏可用 `verify --repair-tail` 修复（自动备份）。

## 假设驱动纪律（RedCat 方法层）

### 状态机与反向边

`IDLE → RECON ⇄ ENUMERATE ⇄ VALIDATE → EXPLOIT → POST-EXPLOIT → REPORT`。
新信号、证伪、工具失败或新目标出现时**回退**到 RECON / ENUMERATE，而不是机械前进。进入 VALIDATE 时声明：「我现在处于验证模式：在独立证据证明之前，假定这是误报。」

### 假设生成三阶段（ENUMERATE）

1. **Pass 0 — 首创**：读取任何技能清单之前，先从第一手观察提出 ≥3 条假设，标记 `--origin model`。
2. **Pass 1 — 清单补齐**：用 `redcat-skill-router` 与 SISRC 内置 Skill 补齐覆盖盲区，标记 `--origin skill`。
3. **Pass 2 — 负空间**：追问「这个系统做了什么没有任何技能描述？」，记录未被技能覆盖的假设。

**技能是透镜，不是边界。** 目标行为与技能冲突时相信目标，用 `--deviates-from <skill路径> --deviation-note "<原因>"` 记录偏离；无技能映射但证据充分的发现是一等公民结果。禁止因「没有对应技能」而降级或放弃发现。

### 独立验证与放弃前检索

良性孪生 → 差分对照 → 效应观察、`SURVIVES / DEMOTE / REVISE` 判定，以及放弃/搁置假设前的强制检索要求，见独立 Skill `redcat-verification-protocol`（含 `templates/verification-checklist.md`）。本 Skill 负责把验证结果与证据角色落入台账并通过 `verify --report` 门禁。

### 决策门（Decision Gate）

在以下节点记录「选项 / 选择 / 理由」：初始 RECON 完成、每次 VALIDATE 结论、EXPLOIT 成败、预算 80%/50%/20%、发现新攻击面、Active 假设停滞 3 轮。可以写入 `case/decisions.md` 或在 `reason` 中注明。

### 工具缺失回退链与执行约束

1. 检查工具是否存在；2. 缺失则按平台包管理器安装（无管理员权限装到用户目录），**不直接跳过**；3. 安装失败改用等价工具；4. 仍无则改手工 / API 方式；5. 全部不可行则把限制作为证据记录，**绝不伪造命令输出**。
- RECON / ENUMERATE 可并行；EXPLOIT / POST-EXPLOIT / 横向移动**串行、同一时刻最多一条**。
- 中间产物与后端 lane 输出只写入 `case/artifacts/` 或 SISRC 任务工作目录，不写 `/tmp`；只有主线程写台账。
- 首个可清理产物出现时即保存清理清单，出报告前逐项确认；敏感数据交付前脱敏，以台账中的哈希引用证据而非复制原始凭据。

## 报告模板

`templates/finding-report.md`、`templates/engagement-report.md` 仅在 REPORT 阶段读取；与 SISRC 的 `update_finding_report` / 报告导出流程配合使用，报告正文仍以 SISRC 交付规范为准。

## 来源与许可

见同目录 `NOTICE.md`。脚本为 aels/redcat 的 MIT 许可胶水代码，保留原作者声明；使用时须自行遵守 SISRC 的授权范围与合规要求。
