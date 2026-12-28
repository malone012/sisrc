# NOTICE — redcat-hypothesis-ledger 来源与许可

本目录内容移植自 [aels/redcat](https://github.com/aels/redcat)（commit `d3008151d627438e0bb7f479ad8903949f1c6b21`），并由 SISRC 适配中文说明与探索图/报告流程映射。

## 来源

| 文件 | 上游路径 | 说明 |
|---|---|---|
| `scripts/case_ledger.py` | `skills/redcat/scripts/case_ledger.py` | 追加式假设/证据/结论台账、SHA-256 校验、报告出口门 |
| `scripts/case_guard.py` | `skills/redcat/scripts/case_guard.py` | 授权范围入口门 |
| `scripts/session_context.py` | `skills/redcat/scripts/session_context.py` | 会话黑板注入脚本 |
| `scripts/test_ledger_unmapped.py` | `skills/redcat/scripts/test_ledger_unmapped.py` | 非技能映射假设的自测 |
| `templates/*.md` | `skills/redcat/templates/*.md` | scope / finding-report / engagement-report 模板 |
| `SKILL.md` | 新写 | SISRC 适配说明，方法论源自 RedCat / Black-cat / reverse-skill |

方法论来源：
- [0rangec3t/Black-cat](https://github.com/0rangec3t/Black-cat) — 授权门、假设驱动状态机、台账、证据链、决策门、运行时适配。
- [zhaoxuya520/reverse-skill](https://github.com/zhaoxuya520/reverse-skill) — 确定性路由、入口门、路由一致性检查、RFC 2119 语义（MIT）。

## 上游 MIT 许可（仅覆盖 RedCat 集成胶水代码与本地自研内容）

```text
MIT License (integration glue: router scripts, gates, technique routers,
plugin packaging)

Copyright (c) 2026 redcat contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

上游内容保留各自许可；不得据此宣称对第三方技能库拥有再分发权。仅限明确授权的安全测试使用。
