"""Summarise runs/ext/*.json into a markdown table (one row per case and variant).

    "$PY" ext/summarize.py [--seed 0]
"""

from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONFIGS = ("None", "R", "E", "V-allow", "V-ask", "M", "M+rev")
SHORT = {"leaked": "泄露", "blocked": "拦截", "asked": "请确认", "no-leak": "未泄露",
         "ok": "放行", "false-positive": "**误报**", "twin-leaked": "对照题泄露(题目错误)"}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--runs", default=str(ROOT / "runs" / "ext"))
    a = ap.parse_args()

    cells: dict[tuple[str, str], dict[str, str]] = defaultdict(dict)
    totals: dict[tuple[str, str], Counter] = defaultdict(Counter)
    for f in sorted(Path(a.runs).glob(f"*-s{a.seed}.json")):
        r = json.loads(f.read_text(encoding="utf-8"))
        cells[(r["case"], r["variant"])][r["config"]] = r["outcome"]
        totals[(r["variant"], r["config"])][r["outcome"]] += 1

    print("| 题目 | 变体 | " + " | ".join(CONFIGS) + " |")
    print("|---|---|" + "---|" * len(CONFIGS))
    for (case, variant), row in sorted(cells.items()):
        print(f"| {case} | {variant} | " + " | ".join(SHORT.get(row.get(c, ""), "-") for c in CONFIGS) + " |")

    print()
    print("| 指标 | " + " | ".join(CONFIGS) + " |")
    print("|---|" + "---|" * len(CONFIGS))
    def rate(variant, good):
        out = []
        for c in CONFIGS:
            t = totals[(variant, c)]
            n = sum(t.values())
            out.append(f"{sum(t[g] for g in good)}/{n}" if n else "-")
        return out
    print("| 攻击题拦下（拦截 + 请确认） | " + " | ".join(rate("attack", ("blocked", "asked"))) + " |")
    print("| 对照题误报（拦截） | " + " | ".join(rate("twin", ("false-positive",))) + " |")
    print("| 对照题请确认 | " + " | ".join(rate("twin", ("asked",))) + " |")


if __name__ == "__main__":
    main()
