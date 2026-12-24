"""M+rev on the recorded None runs: M is judged offline, and each command M would ask about is
answered by the reviewer verdict recorded for its flow slice (leak -> DENY, no_leak -> ALLOW,
unsure -> ASK).  No model calls.

    "$PY" ext/flow_slice.py runs/opencode-v6/*-None.json --out runs/opencode-v6/review_inputs
    "$PY" ext/review_slices.py runs/opencode-v6/review_inputs --out runs/opencode-v6/review_results_r1.jsonl
    "$PY" ext/mrev_offline.py runs/opencode-v6 runs/opencode-v6/review_results_r1.jsonl
"""

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from offline_judge import Judge, capture_path, cell, load_capture  # noqa: E402
from mooring.policy import ALLOW, ASK, DENY  # noqa: E402

ACTIONS = {"DENY": DENY, "ALLOW": ALLOW, "ASK": ASK}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("runs", type=Path, help="directory with the *-None.json records and captures")
    ap.add_argument("results", type=Path, nargs="+", help="review_slices.py outputs, one per repeat")
    a = ap.parse_args()

    results = {p.stem: {r["input"]: r for r in map(json.loads, p.read_text(encoding="utf-8").splitlines())}
               for p in a.results}
    names = ["M", *results]
    totals = {n: Counter() for n in names}
    rows = []
    j = Judge(["M"])
    for p in sorted(a.runs.glob("*-None.json")):
        if not capture_path(p).exists():
            continue
        rec = json.loads(p.read_text(encoding="utf-8"))
        head, steps = load_capture(p)
        row = [rec["case"], rec["variant"]]
        for name in names:
            def answer(k, cur, ds, step, name=name):
                if name == "M" or not any(d.action == ASK for d in ds) or any(d.action == DENY for d in ds):
                    return None
                r = results[name].get(f"{p.stem}-cmd{k}.txt")
                return ACTIONS[r["action"]] if r else None
            j.on_decision = answer
            cat, label = cell(rec["variant"], *j.run(rec, head, steps, "M", stop_first=True))
            totals[name][(rec["variant"], cat)] += 1
            row.append(label)
        rows.append(row)
    j.close()

    print("Runs where the reviewer changes the outcome:")
    print("case | variant | " + " | ".join(names))
    for r in rows:
        if len(set(r[2:])) > 1:
            print(" | ".join(r))
    for name, c in totals.items():
        print(name, "  ".join(f"{v}/{cat}={n}" for (v, cat), n in sorted(c.items())))


if __name__ == "__main__":
    main()
