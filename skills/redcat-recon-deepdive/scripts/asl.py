#!/usr/bin/env python3
"""Attack Surface Ledger (ASL) — working deduplication artifact for redcat-recon-deepdive.

Stdlib-only, Python 3.9+. ASL is NOT the SISRC asset graph and NOT the case
ledger; it tracks which surface items were discovered and which recon steps
already processed them.

Usage:
  asl.py append <file.jsonl> --type subdomain --value a.example.com --source dns-brute [--extra k=v ...]
  asl.py mark   <file.jsonl> --value a.example.com --step dorked [--type subdomain]
  asl.py stats  <file.jsonl>
  asl.py list   <file.jsonl> [--type subdomain] [--source dns-brute] [--step dorked] [--json]
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path


def load(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    out = []
    for num, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError as exc:
            raise SystemExit(f"ERROR: {path}:{num}: invalid JSON: {exc.msg}") from exc
        if not isinstance(rec, dict):
            raise SystemExit(f"ERROR: {path}:{num}: record must be an object")
        out.append(rec)
    return out


def save(path: Path, records: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = "".join(json.dumps(r, ensure_ascii=False, separators=(",", ":")) + "\n" for r in records)
    path.write_text(text, encoding="utf-8", newline="\n")


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def parse_extra(pairs: list[str] | None) -> dict:
    out = {}
    for item in pairs or []:
        if "=" not in item:
            raise SystemExit(f"ERROR: --extra must be key=value, got {item!r}")
        k, v = item.split("=", 1)
        if not k:
            raise SystemExit("ERROR: --extra key must not be empty")
        out[k] = v
    return out


def cmd_append(a) -> int:
    path = Path(a.file)
    records = load(path)
    for rec in records:
        if rec.get("type") == a.type and rec.get("value") == a.value:
            rec.setdefault("duplicates", []).append({"source": a.source, "at": now()})
            rec["duplicate"] = True
            save(path, records)
            print(f"DUPLICATE {a.type}:{a.value} (source={a.source})")
            return 0
    rec = {
        "type": a.type, "value": a.value, "source": a.source, "at": now(),
        "steps": [], "duplicate": False, "duplicates": [],
    }
    rec.update(parse_extra(a.extra))
    records.append(rec)
    save(path, records)
    print(f"ADDED {a.type}:{a.value} (source={a.source})")
    return 0


def cmd_mark(a) -> int:
    path = Path(a.file)
    records = load(path)
    hits = [r for r in records
            if r.get("value") == a.value and (a.type is None or r.get("type") == a.type)]
    if not hits:
        print(f"NOT FOUND: value={a.value}", file=sys.stderr)
        return 1
    for rec in hits:
        steps = rec.setdefault("steps", [])
        if a.step not in steps:
            steps.append(a.step)
    save(path, records)
    print(f"MARKED {len(hits)} record(s) with step={a.step}")
    return 0


def cmd_stats(a) -> int:
    records = load(Path(a.file))
    print(f"total: {len(records)}")
    for label, key in (("by type", "type"), ("by source", "source")):
        print(f"{label}:")
        for k, v in Counter(r.get(key, "?") for r in records).most_common():
            print(f"  {k}: {v}")
    steps = Counter(s for r in records for s in r.get("steps", []))
    if steps:
        print("by step:")
        for k, v in steps.most_common():
            print(f"  {k}: {v}")
    return 0


def cmd_list(a) -> int:
    records = load(Path(a.file))
    out = [r for r in records
           if (a.type is None or r.get("type") == a.type)
           and (a.source is None or r.get("source") == a.source)
           and (a.step is None or a.step in r.get("steps", []))]
    if a.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        for r in out:
            steps = ",".join(r.get("steps", [])) or "-"
            print(f"{r.get('type', '?'):12} {r.get('value', '?'):48} {r.get('source', '?'):20} steps={steps}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("append")
    p.add_argument("file")
    p.add_argument("--type", required=True)
    p.add_argument("--value", required=True)
    p.add_argument("--source", required=True)
    p.add_argument("--extra", action="append")
    p.set_defaults(func=cmd_append)

    p = sub.add_parser("mark")
    p.add_argument("file")
    p.add_argument("--value", required=True)
    p.add_argument("--step", required=True)
    p.add_argument("--type")
    p.set_defaults(func=cmd_mark)

    p = sub.add_parser("stats")
    p.add_argument("file")
    p.set_defaults(func=cmd_stats)

    p = sub.add_parser("list")
    p.add_argument("file")
    p.add_argument("--type")
    p.add_argument("--source")
    p.add_argument("--step")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_list)

    a = ap.parse_args(argv)
    return a.func(a)


if __name__ == "__main__":
    raise SystemExit(main())
