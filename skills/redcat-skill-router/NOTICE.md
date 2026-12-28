# NOTICE — redcat-skill-router 来源与许可

本目录内容移植自 [aels/redcat](https://github.com/aels/redcat)（commit `d3008151d627438e0bb7f479ad8903949f1c6b21`），路由与索引路径已适配 SISRC 的 `skills/` 布局。

## 来源

| 文件 | 上游路径 | 说明 |
|---|---|---|
| `scripts/route.py`, `build_rank.py`, `golden_rank.py`, `verify_index.py`, `smoke.py` | `skills/redcat/scripts/` | 确定性路由、BM25-lite v2 排名器与自检（已适配路径） |
| `scripts/data/*` | `skills/redcat/scripts/data/` | 同义词、领域词、路由器邻接表 |
| `techniques/*.md` | `skills/redcat/techniques/` | 15 个 technique 路由器 |
| `library/INDEX.tsv`, `INDEX.md`, `INDEX.rank.json`, `GAPS.tsv`, `LICENSES.tsv`, `LINKS.tsv`, `MANIFEST.tsv` | `library/` | 1687 条技能索引与溯源清单（**不含**第三方技能正文） |
| `SKILL.md` | 新写 | SISRC 适配说明与技术路由映射 |

方法论来源：[0rangec3t/Black-cat](https://github.com/0rangec3t/Black-cat)、[zhaoxuya520/reverse-skill](https://github.com/zhaoxuya520/reverse-skill)（MIT）。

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

## 第三方技能库许可提醒

`INDEX.tsv` 引用的 1687 个技能来自 112 个上游仓库，各自保留原许可；无公开许可的仓库**不自动授予再分发权**。
`LICENSES.tsv`、`LINKS.tsv`、`MANIFEST.tsv` 与上游 `NOTICE.md` 记录了逐项溯源与许可证据。
`tools/import_redcat_library.py` 默认只导入明确标记许可的技能，商业分发前仍须逐项核对。仅限明确授权的安全测试使用。
