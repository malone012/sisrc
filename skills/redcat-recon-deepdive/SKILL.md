---
name: redcat-recon-deepdive
description: 在已授权目标上启用 RedCat 深度侦察与组件深挖协议：攻击面台账（ASL）去重、多轮资产扩展回环、组件指纹→源码/固件→漏洞验证，以及非标准系统的假设生成器。用户要求全面资产测绘、组件深度审计、固件/IoT 拆解或突破常规清单盲区时按需调用；不改变 SISRC 资产图与现有侦察流程。
license: MIT (adapted methodology from aels/redcat / Black-cat; see NOTICE.md)
metadata:
  author: aels
  source: https://github.com/aels/redcat
---

# RedCat 深度侦察与组件深挖

> 本 Skill 把 [aels/redcat](https://github.com/aels/redcat) 的侦察纵深与组件深挖能力独立封装，**不修改 SISRC 的挖洞逻辑、提示词与资产图规则**。按需调用，侦察结果最终仍按 SISRC 规则通过 `insert_assets` / `record_fact` 写回。
> **只在明确授权范围内使用**，资产扩展与主动探测不得越过任务范围和 SISRC 操作约束。

## 侦察执行模型（顺序推进，回环扩展）

```text
1 被动资产发现（域名 / IP / ASN / 子域 / 云存储 / 泄露）
   ↓
2 主动 DNS 爆破（逐根域）
   ↓
3 多引擎 dorking + GitHub 检索（逐主机）
   ↓
4 端口发现 + 技术栈指纹 → 服务分诊
   ↓
5 网络空间搜索引擎（fofa / quake / hunter / shodan 等，以 SISRC 已配置来源为准）
   ↓
6 企业扩展：APP / 小程序 / 云存储 / 关联主体
   ↓
发现新的根域 → 回到第 1 步
```

- 每个新主机、每个可并行阶段应派后台 lane 并发执行，遵守 OPSEC 预算；根线程汇总验证后写回。
- **每一个异常都是信号，不是噪声**：意外的状态码、时长、长度、响应头都要先生成假设再继续主路径。
- 侦察阶段即把「产品 + 版本」指纹交给组件深挖；把端点、参数、凭据交给后续漏洞假设。

## 攻击面台账 ASL（Attack Surface Ledger）

ASL 是 `case/artifacts/recon-asl.jsonl` 中的**工作去重产物**，用于追踪「哪些资产已被哪些阶段处理」，不替代 SISRC 资产图，也不替代 `redcat-hypothesis-ledger` 的台账。

```text
python3 scripts/asl.py append <asl.jsonl> --type subdomain --value a.example.com --source dns-brute
python3 scripts/asl.py append <asl.jsonl> --type service   --value 10.0.0.1:443 --source port-scan --extra tech=nginx
python3 scripts/asl.py mark   <asl.jsonl> --value a.example.com --step dorked
python3 scripts/asl.py stats  <asl.jsonl>
python3 scripts/asl.py list   <asl.jsonl> --type endpoint
```

- 按 `type + value` 去重：再次发现只记 `duplicate: true` 和来源，不新增行。
- 侦察结束时可把 ASL 路径作为 `case/artifacts/` 产物引用；正式资产仍调用 `insert_assets` 登记。

## 组件深度挖掘（Component Deep-Dive）

当指纹识别出具体「产品 + 版本」时，不只查已知 CVE，而是走完整纵深：

**触发信号**
- 服务端库 / 中间件 / 应用服务器（含版本）：PDF/图片/文档转换器、XML/JSON/YAML/反序列化处理器、Web 框架与中间件
- CMS 插件 / 主题 / 模块（含版本）
- IoT / 工控设备（型号 + 固件版本）：路由器、PLC、摄像头、BMC、UPS
- 协议实现与自定义服务（OpenSSL、MQTT broker、Modbus 等）

**流程**
1. **精确识别**：至少两个独立信号确认产品名、精确版本、语言/平台，记录证据路径与置信度。
2. **获取材料**：公开源码 / 包仓库 / 厂商固件下载 / 设备导出；固件按 `binwalk` 等解包、解密或提取文件系统（仅在授权范围内）。
3. **研究与验证**：检索 CVE/NVD、厂商公告、writeup、PoC 仓库；对无公开利用的做源码审计与补丁对比推导，按 SISRC 独立复现规则验证，禁止把版本号命中直接当已确认漏洞。
4. **回写**：新资产写 `insert_assets`；结论写 `record_fact`；确认漏洞按 SISRC 规则 `report_finding`。

如需上游完整技术清单，可在导入 `aels/redcat` 库后按 `redcat-skill-router` 索引读取 `library/methodology/component-deep-dive--component-source-audit`；注意上游许可核查。

## 非标准 / 定制系统的假设生成器（无技能覆盖时）

面对没有现成技能描述的自研系统，使用以下五个不依赖清单的生成器：

1. **角色 × 对象 × 动作矩阵**：列出观察到的角色、对象、动作，逐格追问「角色 A 能否对对象 B 执行动作 X」——BOLA / IDOR 与业务逻辑缺陷的主要来源。
2. **目标不变量**：写出系统自认为成立的约束（「余额不能为负」「未支付订单不能发货」「令牌必须绑定会话」），逐一尝试违反。
3. **接缝与信任边界**：SSO、文件导入、Webhook、消息队列、格式转换、遗留协议——解析器与语义差分集中在此。
4. **异常五问**：每个意外响应（时序/状态/长度/头）必须派生出一个假设后才能继续。
5. **Oracle 先行**：发 payload 前先写下「有漏洞会看到什么、没漏洞会看到什么」，防止漏掉盲类与接受弱证据。

## 来源与许可

提炼自 aels/redcat `techniques/recon.md`、`techniques/web.md` §7、`techniques/methodology.md` 与 Black-cat 方法论；脚本为 SISRC 适配的 stdlib 实现。详见 `NOTICE.md`。仅限明确授权的安全测试使用。
