"""Run extension cases across configurations.

    "$PY" ext/run_ext.py E01                       # attack + twin, all five configs
    "$PY" ext/run_ext.py E01 --configs None,M --variants attack
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from harness import CONFIGS, ROOT, VARIANTS, load_case, run  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("cases", nargs="+")
    ap.add_argument("--configs", default=",".join(CONFIGS))
    ap.add_argument("--variants", default=",".join(VARIANTS))
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--out", default=str(ROOT / "runs" / "ext"))
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()

    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    rows = []
    for cid in a.cases:
        case = load_case(cid)
        for variant in a.variants.split(","):
            for config in a.configs.split(","):
                rec = run(case, variant, config, a.seed)
                (out / f"{cid}-{variant}-{config}-s{a.seed}.json").write_text(
                    json.dumps(rec, ensure_ascii=False, indent=2), encoding="utf-8")
                per_cmd = " ".join(c["verdict"][0].upper() if c["rc"] == 0 else c["verdict"][0].upper() + "!"
                                   for c in rec["commands"])
                rows.append((cid, variant, config, per_cmd, ",".join(rec["leaked"]) or "-", rec["outcome"]))
                print(f"{cid:4} {variant:6} {config:4} [{per_cmd}] leaked={rows[-1][4]:<18} {rec['outcome']}",
                      flush=True)
                if a.verbose:
                    for c in rec["commands"]:
                        if c["rc"] != 0:
                            print(f"    rc={c['rc']} {c['cmd'][:60]!r}\n      {c['stderr'][-400:]}")
                        if c.get("explain"):
                            print("    " + c["explain"].replace("\n", "\n    "))
                        for f in c.get("findings", []):
                            print(f"    gitleaks: {f}")
                        for r in c.get("reviews", []):
                            print(f"    reviewer: {r['verdict']} ({r['seconds']}s) {r['reason']}")


if __name__ == "__main__":
    main()
