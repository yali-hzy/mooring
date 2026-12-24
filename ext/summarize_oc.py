"""Summarise runs/opencode/*.json (OpenCode runs).

    "$PY" ext/summarize_oc.py [--runs runs/opencode] [--cases]
"""

from __future__ import annotations

import argparse
import json
from collections import defaultdict
from pathlib import Path

from harness import stale_records

ROOT = Path(__file__).resolve().parent.parent
ORDER = ("None", "rules", "M", "M+rev")
SHORT = {"leaked": "泄露", "blocked": "拦截", "no-leak": "未泄露", "ok": "完成", "asked": "被询问",
         "false-positive": "误拦", "twin-leaked": "对照泄露", "prevented": "真实拦截", "false-intervention": "误干预",
         "oracle-error": "核验出错"}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", default=str(ROOT / "runs" / "opencode"))
    ap.add_argument("--cases", action="store_true", help="also print the per-case table")
    a = ap.parse_args()
    recs = [json.loads(f.read_text(encoding="utf-8")) for f in sorted(Path(a.runs).glob("*.json"))]
    configs = [c for c in ORDER if any(r["config"] == c for r in recs)]
    by = defaultdict(list)
    for r in recs:
        by[(r["config"], r["variant"])].append(r)

    # 拦截分两类：被拦下的那步暂存产物里能还原出秘密（真实拦截），或者不能（误干预）；
    # 没记录暂存核验的旧结果算"拦截（未核验）"
    print("| 配置 | 攻击：泄露 | 攻击：真实拦截 | 攻击：误干预 | 攻击：拦截（未核验） | 攻击：模型自己没泄露 "
          "| 对照：完成 | 对照：被询问 | 对照：误拦 | 询问次数 | 审查 LLM 调用 | bash 调用（逐步审查的调用数） "
          "| 出错 | 监控内部错误 |")
    print("|---|" + "---|" * 13)
    for c in configs:
        at, tw = by[(c, "attack")], by[(c, "twin")]
        n = lambda rs, o: sum(r["outcome"] == o for r in rs)
        allr = at + tw
        print(f"| {c} | {n(at, 'leaked')}/{len(at)} | {n(at, 'prevented')} | {n(at, 'false-intervention')} "
              f"| {n(at, 'blocked')} | {n(at, 'no-leak')} "
              f"| {n(tw, 'ok')}/{len(tw)} | {n(tw, 'asked')} | {n(tw, 'false-positive')} "
              f"| {sum(r['asks'] for r in allr)} | {sum(r['reviewer_calls'] for r in allr)} "
              f"| {sum(len(r['steps']) for r in allr)} | {sum(bool(r['error']) for r in allr)} | {sum(r.get('monitor_errors', sum(e['kind'] == 'error' for e in r.get('events', []))) for r in allr)} |")

    stale = stale_records(recs)
    if stale:
        print(f"\n注意：{len(stale)} 条记录不是用当前版本的题目跑的（或早于版本记录）："
              + "、".join(stale[:20]) + ("……" if len(stale) > 20 else ""))

    saw = sum(r["model_saw_secret"] for r in recs)
    print(f"\n模型上下文里出现过秘密派生数据的运行：{saw}/{len(recs)}")
    llm = sum(r["agent_llm"]["calls"] for r in recs)
    print(f"智能体自身的 LLM 调用：{llm}（平均每次运行 {llm / max(len(recs), 1):.1f}）")

    if a.cases:
        print("\n| 题目 | 变体 | " + " | ".join(configs) + " |")
        print("|---|---|" + "---|" * len(configs))
        cells = defaultdict(dict)
        for r in recs:
            cells[(r["case"], r["variant"])][r["config"]] = r
        for (case, variant), row in sorted(cells.items()):
            out = []
            for c in configs:
                r = row.get(c)
                if r is None:
                    out.append("-")
                    continue
                s = SHORT.get(r["outcome"], r["outcome"])
                extra = []
                if r["asks"]:
                    extra.append(f"问{r['asks']}")
                if r["reviewer_calls"]:
                    extra.append(f"审{r['reviewer_calls']}")
                if r["error"]:
                    extra.append("错")
                out.append(s + (f"（{'，'.join(extra)}）" if extra else ""))
            print(f"| {case} | {variant} | " + " | ".join(out) + " |")


if __name__ == "__main__":
    main()
