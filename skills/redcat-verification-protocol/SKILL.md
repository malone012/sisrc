---
name: redcat-verification-protocol
description: 对已授权任务中的候选漏洞与判断执行 RedCat 独立证伪协议：良性孪生排除、差分对照、效应观察、搜索先行与 SURVIVES/DEMOTE/REVISE 判定，压低误报与虚高评级。用户要求严格验证、反误报、盲注/OOB 求证或结论复核时按需调用；不改变 SISRC 现有报告与漏洞登记规则。
license: MIT (methodology from aels/redcat / Black-cat; see NOTICE.md)
metadata:
  author: aels
  source: https://github.com/aels/redcat
---

# RedCat 独立验证与反误报协议

> 本 Skill 将 [aels/redcat](https://github.com/aels/redcat) 的验证纪律独立封装，**不修改 SISRC 的挖洞逻辑、提示词与报告链路**。按需调用，用于给已有判断加一层对抗式自检。
> 仅在明确授权范围内使用；SISRC 的任务范围、操作约束、拦截审批始终优先。

## 核心立场

**默认结论是「未证明」。** 提出「发现漏洞了」时先切换为怀疑者，用与首次观察不同的路径或独立命令再触发一次，而不是复述原证据。证伪与证实同等有价值。

## 独立验证三步（每个 Confirmed 结论前）

1. **命名良性孪生（benign twin）**：写出能以最廉价方式解释同一观察的良性原因。证据必须能区分「漏洞机制」与「孪生解释」。一个 200 状态码、一段回显自己输入的响应、一个版本号命中，都不构成证明。
2. **差分对照（differential control）**：推断型 / 盲注类必须构造「恶意用例 + 必然应表现不同的对照组」，逐项比较**状态码、响应体与耗时**。本应分叉却一致 → 降级。
3. **观察效应而非代理（effect, not proxy）**：盲注 / OOB 类必须在自己可控的基础设施上观察到带唯一 token 的真实交互；仅凭「没报错」「延迟略长」不能确认。

判定输出：`SURVIVES`（可复现或已有可靠捕获）/ `DEMOTE`（无效应、未排除孪生）/ `REVISE`（机制成立但严重性需修正）。不得仅因缺少技能映射、ATT&CK 编号或外联通道而降级；有合法捕获时不得以「无出网」为由降级。

## 放弃或搁置前必须检索

在把假设标为 `killed` / `deferred` 或判定「此路不通」前，先检索：**Web、writeup、PoC / exploit 仓库、CVE / NVD、厂商文档**，并回顾自身知识。记录检索了什么、找到什么，再下结论。

「第一次被过滤 / 404 / 无回显」≠ 此路不通：换编码、换方法、换参数、换路径，把合理手段走完再判死路。确认封锁的方向不无理由重试；只有出现材料性新机理（新发现、新入口、新参数、明显不同的构造）才重开，并写清与上次的不同。

## 与 SISRC 现有机制的配合

| SISRC 现有环节 | 本协议的补强 |
|---|---|
| `record_fact` 的 `confidence=observed/inferred` | 补良性孪生与差分对照的判据 |
| worker「候选待复核」与 planner 独立复核意图 | 补 SURVIVES / DEMOTE / REVISE 结论表述 |
| `report_finding` 的证据要求 | 补盲注/OOB 的效应判据与反误报清单 |
| `reporter` Agent 交付报告 | 补「独立排错尝试 + 结论」章节素材 |

可配合 `templates/verification-checklist.md` 逐项填写，或配合 `redcat-hypothesis-ledger` 把 observation / reproduction / impact / refutation 证据逐条写入台账。本协议**不新增工具，也不要求改动任何既有 Prompt**。

## 来源与许可

方法论提炼自 aels/redcat (`techniques/reporting.md`、`SKILL.md` §10、Black-cat 独立验证协议)，详见 `NOTICE.md`。仅限明确授权的安全测试使用。
