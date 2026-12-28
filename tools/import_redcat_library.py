#!/usr/bin/env python3
"""可选导入 aels/redcat 的第三方技能正文到 SISRC 路由库。

默认只做预览（--dry-run），加 --apply 才复制。默认仅导入 elite/strong 且
LICENSES.tsv 中标记宽松许可的技能；无公开许可的上游内容不会自动导入。
导入目录位于 skills/redcat-skill-router/library/<category>/<collection-dir>/，
不会被 norma skill.LoadDir 自动注册为可调用 Skill，仅供 route.py 命中后按需读取。

用法：
  python3 tools/import_redcat_library.py --source <redcat-clone> --dry-run
  python3 tools/import_redcat_library.py --source <redcat-clone> --apply --tier elite
  python3 tools/import_redcat_library.py --source <redcat-clone> --apply --license all
"""
from __future__ import annotations

import argparse
import csv
import os
import shutil
import sys
from pathlib import Path

PERMISSIVE = {
    "mit", "apache-2.0", "apache 2.0", "bsd-2-clause", "bsd-3-clause",
    "0bsd", "unlicense", "cc-by-3.0", "cc-by-4.0", "cc-by-sa-3.0",
    "cc-by-sa-4.0", "isc",
}
INDEX_COLS = ("INDEX.tsv", "INDEX.md", "INDEX.rank.json", "GAPS.tsv",
              "LICENSES.tsv", "LINKS.tsv", "MANIFEST.tsv")


def load_licenses(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if not path.is_file():
        return out
    with path.open(encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f, delimiter="\t"):
            out[row["repo"]] = row.get("detected_license", "").strip()
    return out


def load_rows(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f, delimiter="\t"))


def main(argv=None) -> int:
    here = Path(__file__).resolve().parent
    sisrc_root = here.parent
    default_dest = sisrc_root / "skills" / "redcat-skill-router" / "library"
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--source", required=True,
                    help="redcat 仓库根目录或其 library 目录")
    ap.add_argument("--dest", default=str(default_dest))
    ap.add_argument("--tier", default="elite,strong",
                    help="逗号分隔的质量档位：elite,strong,usable,thin（默认 elite,strong）")
    ap.add_argument("--categories", default="", help="逗号分隔的分类过滤（可选）")
    ap.add_argument("--license", choices=["permissive", "all"], default="permissive",
                    help="permissive=仅明确宽松许可；all=允许无许可/其它许可（需自行核对义务）")
    ap.add_argument("--dry-run", action="store_true",
                    help="仅预览（默认行为；与 --apply 同时给出时仍以 --apply 为准）")
    ap.add_argument("--apply", action="store_true", help="实际复制（默认只预览）")
    a = ap.parse_args(argv)

    src = Path(a.source).expanduser().resolve()
    src_lib = src / "library" if (src / "library" / "INDEX.tsv").is_file() else src
    idx = src_lib / "INDEX.tsv"
    if not idx.is_file():
        print(f"ERROR: 未找到 {idx}", file=sys.stderr)
        return 1

    tiers = {x.strip().lower() for x in a.tier.split(",") if x.strip()}
    cats = {x.strip().lower() for x in a.categories.split(",") if x.strip()}
    licenses = load_licenses(src_lib / "LICENSES.tsv")
    dest = Path(a.dest).expanduser().resolve()

    selected, skipped = [], {"tier": 0, "category": 0, "license": 0, "missing": 0}
    seen: set[str] = set()
    for row in load_rows(idx):
        cdir = row["collection_dir"]
        if cdir in seen:
            continue
        seen.add(cdir)
        if row["tier"].lower() not in tiers:
            skipped["tier"] += 1
            continue
        if cats and row["category"].lower() not in cats:
            skipped["category"] += 1
            continue
        lic = licenses.get(row["repo"], "")
        if a.license == "permissive" and lic.lower() not in PERMISSIVE:
            skipped["license"] += 1
            continue
        skill_dir = src_lib / cdir
        if not skill_dir.is_dir() or not any(
            p.name.lower() == "skill.md" for p in skill_dir.iterdir()
        ):
            skipped["missing"] += 1
            continue
        selected.append((row, lic))

    print(f"INDEX: {len(seen)} 条；匹配: {len(selected)}；跳过: {skipped}")
    if not a.apply:
        print("预览模式，未写入任何文件。加 --apply 执行复制。")
        for row, lic in selected[:15]:
            print(f"  [{row['tier']:6}] {row['collection_dir']}  ({lic or '未知许可'})")
        if len(selected) > 15:
            print(f"  ... 其余 {len(selected) - 15} 条")
        return 0

    dest.mkdir(parents=True, exist_ok=True)
    copied = 0
    for row, lic in selected:
        target = dest / row["collection_dir"]
        if target.exists():
            continue
        shutil.copytree(src_lib / row["collection_dir"], target)
        copied += 1
    for name in INDEX_COLS:
        s = src_lib / name
        if s.is_file() and not (dest / name).exists():
            shutil.copy2(s, dest / name)

    manifest = dest / "IMPORTED.md"
    lines = ["# 已导入的 RedCat 库技能", "",
             "> 来源：aels/redcat。各技能保留上游许可；商业分发前请核对 LICENSES.tsv / LINKS.tsv。",
             "", "| 分类 | 目录 | 档位 | 分数 | 上游仓库 | 许可 |", "|---|---|---|---:|---|---|"]
    for row, lic in selected:
        lines.append(f"| {row['category']} | `{row['collection_dir']}` | {row['tier']} | "
                     f"{row['total']} | {row['repo']} | {lic or '未知'} |")
    manifest.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"完成：复制 {copied} 个技能目录到 {dest}，清单见 IMPORTED.md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
