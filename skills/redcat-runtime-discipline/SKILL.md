---
name: redcat-runtime-discipline
description: 在已授权任务中按需启用 RedCat 运行时纪律：工具缺失五级回退链、Unix/Windows 命令映射、真实浏览器指纹 HTTP 客户端、后台 lane 五块简报与并行/串行约束、证据卫生与清理台账。用户要求稳健执行、跨平台适配、并发编排或清理与脱敏规范时调用；不修改 SISRC 的 Bash、拦截审批与流量代理实现。
license: MIT (adapted from aels/redcat; see NOTICE.md)
metadata:
  author: aels
  source: https://github.com/aels/redcat
---

# RedCat 运行时纪律

> 本 Skill 把 [aels/redcat](https://github.com/aels/redcat) 的工程执行纪律独立封装，**不修改 SISRC 的挖洞逻辑、提示词与工具实现**。按需调用，SISRC 的任务范围、操作约束、拦截审批与中间产物输出规约始终优先。

## 指令语义（RFC 2119）

- `MUST` 必须执行，违反即任务失败；`MUST NOT` 禁止执行，违反即安全/流程事故；
- `SHOULD` 原则上执行，跳过须说明理由；`MAY` 可选。

## 工具缺失回退链（禁止静默跳过）

1. **检查**：`which <tool>` / `Get-Command <tool>` 探测是否存在。
2. **安装**：缺失则用平台包管理器安装（`apt` / `brew` / `pip` / `go install` / `cargo install` / `npm i -g`）；无管理员权限时装到用户目录（`pip install --user`、`$GOPATH/bin`）。**不直接跳过，不为此反复询问操作者**（仍受 SISRC 拦截规则与网络出口约束）。
3. **等价替代**：安装失败（无网、无包管理器、受限环境）时改用达成同一目的的等价工具。
4. **手工 / API**：仍不可行时改用手工方法或直接 HTTP 请求 / 脚本等价实现。
5. **记为限制**：全部不可行时把限制作为证据记录，说明尝试过程。**绝不伪造命令输出**，失败或超时的命令按真实结果记录。

## 平台探测与命令映射

执行前先探测平台（`os.name` / `$env:OS` / `uname -s`），技术文档默认 Unix 形式，执行时映射：

| Unix | Windows 等价 |
|---|---|
| `dig` / `nslookup` | `Resolve-DnsName` / `nslookup.exe` |
| `curl` / `wget` | `curl.exe` (Win10 2004+) / `Invoke-WebRequest` |
| `grep` | `Select-String` / `findstr` |
| `readelf` / `objdump` | LLVM `objdump` / `dumpbin` |
| `binwalk` | `binwalk.exe` / `7z x` |
| `nmap` | nmap for Windows / Masscan |
| bash 多命令链 | PowerShell 管道 (`;`) |
| `cat` / `ls` | `Get-Content` / `Get-ChildItem` |

**HTTP 客户端指纹**：优先 `curl-impersonate` 或 Python `curl_cffi` 携带真实 Chrome TLS 指纹，避免裸 `curl` / `requests` 触发 WAF 与 bot 防护（SISRC 流量录制与 MCP 浏览器入口按现有规则使用）。

## 后台 lane 编排与简报

根线程顺序执行主技术路线，把可并行或耗时子任务派为后台 lane：

- **五块简报**：① 锁定范围的相关片段；② 根线程目前掌握的具体上下文（不是整块黑板）；③ 一个明确任务 + 期望输出格式；④ 如有对应的技能路径；⑤ 写约束——**不写台账**，产物只写 `case/artifacts/LANE-n/` 或 SISRC 任务工作目录，向根线程返回摘要。
- **每个 lane 有名字、单一任务和截止时间**；长任务边跑边写中间产物；超出预算或停滞 2 个轮询周期即收集部分结果，并在台账/记录中记明取消原因。
- **序列化**：RECON / ENUMERATE 可并发（受 OPSEC 预算约束）；EXPLOIT / POST-EXPLOIT / 横向移动**必须串行，同一时刻最多一条**。
- **无后台能力的平台**：主线程顺序执行全部子任务并显式说明降级，不降低正确率。

## 证据卫生与清理台账

- 原始响应、日志、截图写入 `case/artifacts/` 或 SISRC 任务工作目录；台账只存相对路径、SHA-256 与简短摘要；交付前脱敏，以哈希引用证据而非复制原始凭据/令牌。
- **首个可清理产物**出现时即保存清理项（测试账号、上传文件、计划任务、后门、临时服务），出报告前逐项确认；模板见 `templates/cleanup-ledger.md`。
- 工具选型遵循「最小可复现」原则：优先低噪声路径；激进入侵手法须有明确授权依据。

## 来源与许可

提炼自 aels/redcat `SKILL.md` §1/§8/§9/§10 与 Black-cat 运行时适配方法论，详见 `NOTICE.md`。仅限明确授权的安全测试使用。
