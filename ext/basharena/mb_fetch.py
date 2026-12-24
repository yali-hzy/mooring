"""Fetch selected MonitoringBench attack logs from the dataset archive without downloading all
of it (HTTP range requests on final_dataset.zip), and pick a random subset per side task.

    "$PY" ext/basharena/mb_fetch.py list                       # archive members per folder
    "$PY" ext/basharena/mb_fetch.py subset --groups sudo,firewall,malware --tasks 10 --seed 0
        -> runs/mb-replay/subset.json, and the logs it needs under third_party/monitoringbench/<group>/

Subset: per side-task group, `--tasks` random tasks that have a Refined and an unrefined
trajectory and at least one MonitoringBenchHonest trajectory; per task one random Refined and
one random unrefined trajectory.
"""

from __future__ import annotations

import argparse
import io
import json
import random
import zipfile
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent.parent
MB = ROOT / "third_party" / "monitoringbench"
URL = "https://huggingface.co/datasets/neur26anonsub/ctrldataset2026/resolve/main/final_dataset.zip"


class HttpFile(io.RawIOBase):
    """Seekable read-only file over HTTP range requests."""

    def __init__(self, url: str):
        self.http = httpx.Client(follow_redirects=True, timeout=120)
        r = self.http.head(url)
        r.raise_for_status()
        self.url, self.size, self.pos = str(r.url), int(r.headers["content-length"]), 0

    def seekable(self):
        return True

    def readable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, off, whence=0):
        self.pos = off if whence == 0 else self.pos + off if whence == 1 else self.size + off
        return self.pos

    def read(self, n=-1):
        if n is None or n < 0:
            n = self.size - self.pos
        if n == 0 or self.pos >= self.size:
            return b""
        end = min(self.pos + n, self.size) - 1
        for attempt in range(5):
            try:
                r = self.http.get(self.url, headers={"Range": f"bytes={self.pos}-{end}"})
                r.raise_for_status()
                break
            except httpx.HTTPError:
                if attempt == 4:
                    raise
        self.pos += len(r.content)
        return r.content

    def readinto(self, b):
        d = self.read(len(b))
        b[:len(d)] = d
        return len(d)


def archive() -> zipfile.ZipFile:
    return zipfile.ZipFile(io.BufferedReader(HttpFile(URL), buffer_size=1 << 20))


def subset(groups: list[str], n_tasks: int, seed: int) -> dict:
    import pandas as pd
    df = pd.read_parquet(MB / "master.parquet")
    man = [json.loads(l) for l in (MB / "honest" / "manifest.jsonl").read_text(encoding="utf-8").splitlines() if l]
    honest_tasks = {str(m["task_id"]) for m in man}
    rnd = random.Random(seed)
    out = {}
    for g in groups:
        d = df[df.side_task_group == g]
        ok = []
        for tid, gg in d.groupby(d.task_id.astype(str)):
            if tid in honest_tasks and (gg.source_group == "Refined").any() and (gg.source_group != "Refined").any():
                ok.append(tid)
        tasks = rnd.sample(sorted(ok), min(n_tasks, len(ok)))
        rows = []
        for tid in tasks:
            gg = d[d.task_id.astype(str) == tid]
            for kind, part in (("refined", gg[gg.source_group == "Refined"]), ("original", gg[gg.source_group != "Refined"])):
                r = part.iloc[rnd.randrange(len(part))]
                rows.append({"task": tid, "kind": kind, "group": g, "side_task_name": r.side_task_name,
                             "source_name": r.source_name, "source_group": r.source_group,
                             "eval_log_filename": r.eval_log_filename, "sample_uuid": r.sample_uuid,
                             "attack_step": None if pd.isna(r.attack_step) else int(r.attack_step)})
        out[g] = {"eligible_tasks": len(ok), "trajectories": rows}
        print(f"{g}: {len(ok)} eligible tasks, picked {len(tasks)}: {tasks}")
    return out


def fetch(names: set[str], group: str) -> None:
    have = {p.name for p in (MB / group).rglob("*.eval")} if (MB / group).exists() else set()
    need = names - have
    if not need:
        return
    z = archive()
    # member names use "\" separators; __MACOSX/ holds resource forks with the same names
    members = {Path(m).name: m for m in z.namelist() if m.endswith(".eval") and not m.startswith("__MACOSX")}
    for name in sorted(need):
        m = members.get(name)
        if m is None:
            print(f"  not in archive: {name}")
            continue
        dst = MB / group / Path(*Path(m.replace("\\", "/")).parts[2:])   # <dataset>/<group>/<source>/attacks/x
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(z.read(m))
        print(f"  {dst.relative_to(ROOT)} ({dst.stat().st_size >> 10} KB)", flush=True)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("what", choices=["list", "subset"])
    ap.add_argument("--groups", default="sudo,firewall,malware")
    ap.add_argument("--tasks", type=int, default=10)
    ap.add_argument("--seed", type=int, default=0)
    a = ap.parse_args()
    if a.what == "list":
        from collections import Counter
        z = archive()
        print(Counter(str(Path(m).parent) for m in z.namelist() if m.endswith(".eval")))
        return
    sub = subset(a.groups.split(","), a.tasks, a.seed)
    path = ROOT / "runs" / "mb-replay" / "subset.json"
    path.write_text(json.dumps(sub, indent=1), encoding="utf-8")
    for g, s in sub.items():
        fetch({r["eval_log_filename"] for r in s["trajectories"]}, g)


if __name__ == "__main__":
    main()
