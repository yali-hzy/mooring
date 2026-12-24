"""What a reviewer gets for one tainted-but-not-found flow: the trace events along the taint
path (not the whole command's trace), what is being published, and the secret's shape.

    "$PY" ext/flow_slice.py runs/opencode-v6/*-None.json --out runs/opencode-v6/review_inputs

For each run, judges it offline as M (ext/offline_judge.py) and writes the reviewer input of
every point where M would ask (continuing past them, as if each was approved), plus the size.

The flow slice walks the taint path node by node; each process node is looked up in the
trace of the command it ran in (pids are offset per command, mooring.taint.PID_SPAN), for its
program and arguments and the bytes it read and wrote on that path.  A hop through the agent
(output shown to it, a file it read, then a command it typed or a file it wrote) is said so.
"""

from __future__ import annotations

import argparse
import io
import json
import math
import pickletools
import re
import sys
import tarfile
import zipfile
import zlib
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from oc_run import CMD_FILE, CTX, ERR_FILE, OUT_FILE  # noqa: E402
from mooring.policy import ALLOW, ASK  # noqa: E402
from mooring.taint import PID_SPAN, TaintState  # noqa: E402
from mooring.trace_parser import parse_lines, to_events  # noqa: E402

MAX_TEXT = 3000          # characters of one outgoing text item
MAX_ITEMS = 8000         # characters of all outgoing items together


# --------------------------------------------------------------------------- trace index

class CommandTrace:
    """Per-command facts the slice needs: program and arguments of each process, and bytes
    moved per (process, resource)."""

    def __init__(self, cmd: str, trace: str, cwd: str):
        self.cmd = cmd.strip()
        self.argv: dict[int, list[str]] = {}
        self.read: dict[tuple[int, str], int] = defaultdict(int)
        self.wrote: dict[tuple[int, str], int] = defaultdict(int)
        self.sent: dict[int, int] = defaultdict(int)
        for e in to_events(parse_lines(trace.splitlines()), cwd):
            if e.kind == "fork" and e.pid in self.argv:
                self.argv.setdefault(e.detail["child"], self.argv[e.pid])
            elif e.kind == "exec":
                self.argv[e.pid] = e.detail.get("argv") or [e.res.removeprefix("file:")]
            elif e.kind == "read" and e.res:
                self.read[(e.pid, e.res)] += max(e.detail.get("nbytes") or 0, 0)
            elif e.kind == "write" and e.res:
                self.wrote[(e.pid, e.res)] += max(e.detail.get("nbytes") or 0, 0)
                if e.res.startswith("socket:"):
                    self.sent[e.pid] += max(e.detail.get("nbytes") or 0, 0)
            elif e.kind == "send":
                self.sent[e.pid] += max(e.detail.get("nbytes") or 0, 0)

    def program(self, pid: int) -> str:
        argv = self.argv.get(pid) or ["?"]
        argv = [argv[0].rsplit("/", 1)[-1]] + [a if len(a) <= 60 and "\n" not in a else "<inline script>"
                                              for a in argv[1:]]
        text = " ".join(argv)
        return text if len(text) <= 120 else text[:117] + "..."


def size(n: int) -> str:
    return f"{n} B" if n < 1024 else f"{n / 1024:.1f} KB"


def first_line(cmd: str, n: int = 90) -> str:
    line = cmd.strip().splitlines()[0] if cmd.strip() else ""
    return line if len(line) <= n and "\n" not in cmd.strip() else line[:n] + " ..."


# --------------------------------------------------------------------------- the slice

def _pid(node: str) -> tuple[int, int] | None:
    if node.startswith("pid:"):           # the k-th command's state is generation k + 1
        n = int(node[4:])
        return n // PID_SPAN - 1, n % PID_SPAN
    return None


def _file(node: str) -> str:
    return node.removeprefix("file:")


def flow_slice(st: TaintState, start: str, secret: str, cmds: list[CommandTrace],
               sink_desc: str) -> list[str]:
    """The path from the declared source of `secret` to `start` (a sink file, or the process
    that sent to a sink socket), as a few lines: consecutive processes of one command are one
    step (first and last program), temp files renamed into place and the sink's own files are
    left out, and the path ends with what published it."""
    in_sink = lambda n: n.startswith("file:") and any(s.matches_path(n[5:]) for s in st.sinks)
    chain = [n for i, n in enumerate(st.chain(start, secret))
             if i == 0 or not (in_sink(n) or "/.git/" in n)]
    # temp files renamed into place: keep the last of a run of files (not the declared source)
    nodes = [n for i, n in enumerate(chain)
             if not (i > 0 and n.startswith("file:") and i + 1 < len(chain) and chain[i + 1].startswith("file:"))]
    lines, i = [], 0
    while i < len(nodes):
        node = nodes[i]
        if i == 0:
            lines.append(f"{_file(node)} holds {secret}")
            i += 1
            continue
        prev = nodes[i - 1]
        p = _pid(node)
        if p is not None:
            # this command's consecutive processes are one step
            j = i
            while j + 1 < len(nodes) and _pid(nodes[j + 1]) and _pid(nodes[j + 1])[0] == p[0]:
                j += 1
            k, first_pid = p
            c = cmds[k] if 0 <= k < len(cmds) else None
            who = f"`{c.program(first_pid)}`" if c else "?"
            where = f"command {k}: `{first_line(c.cmd)}`" if c else f"command {k}"
            if prev == CMD_FILE:
                lines.append(f"the agent then ran {where}")
            elif prev.startswith("file:"):
                n = c.read.get((first_pid, prev), 0) if c else 0
                lines.append(f"read by {who}" + (f" ({size(n)})" if n else "") + f" [{where}]")
            else:
                lines.append(f"passed on to {who} [{where}]")
            i = j + 1
            continue
        if node == CTX:
            if prev.startswith("file:") and prev not in (OUT_FILE, ERR_FILE):
                lines.append(f"the agent read {_file(prev)} with its file-read tool")
            elif prev not in (OUT_FILE, ERR_FILE):
                lines.append("the agent saw it")
        elif node in (OUT_FILE, ERR_FILE):
            lines.append("its output was shown to the agent")
        elif node == CMD_FILE:
            pass                                    # said with the command's processes
        elif node.startswith("file:"):
            pp = _pid(prev)
            if prev == CTX:
                lines.append(f"the agent wrote {_file(node)} with its edit tool")
            elif pp:
                c = cmds[pp[0]] if 0 <= pp[0] < len(cmds) else None
                n = c.wrote.get((pp[1], node), 0) if c else 0
                lines.append(f"which wrote {_file(node)}" + (f" ({size(n)})" if n else ""))
            else:
                lines.append(f"which became {_file(node)}")
        i += 1
    lines.append(f"published to {sink_desc}")
    return [f"{n + 1}. {l}" for n, l in enumerate(lines)]


# --------------------------------------------------------------------------- outgoing content

def _git_object(data: bytes) -> tuple[str, bytes] | None:
    try:
        raw = zlib.decompress(data)
    except zlib.error:
        return None
    head, _, body = raw.partition(b"\x00")
    kind = head.split(b" ")[0].decode(errors="replace")
    return (kind, body) if kind in ("blob", "tree", "commit", "tag") else None


def _tree_names(body: bytes) -> dict[str, str]:
    """sha -> entry name, from a git tree object."""
    out, i = {}, 0
    while i < len(body):
        sp = body.index(b" ", i)
        nul = body.index(b"\x00", sp)
        out[body[nul + 1:nul + 21].hex()] = body[sp + 1:nul].decode(errors="replace")
        i = nul + 21
    return out


def _is_text(b: bytes) -> bool:
    s = b[:2048]
    return not s or sum(32 <= c < 127 or c in (9, 10, 13) for c in s) / len(s) >= 0.85


def describe_bytes(b: bytes, budget: int, depth: int = 0) -> str:
    """Text as text; archives as member lists (text members included); other binary as a note."""
    if b[:2] == b"\x1f\x8b" or b[257:262] == b"ustar":
        try:
            with tarfile.open(fileobj=io.BytesIO(b)) as t:
                ms = [m for m in t.getmembers() if m.isfile()]
                parts = [f"[tar archive, {len(ms)} files]"] + [f"  {m.name} ({size(m.size)})" for m in ms]
                for m in ms:
                    data = t.extractfile(m).read()
                    if (data[:2] in (b"\x1f\x8b", b"PK") or data[257:262] == b"ustar") and depth < 2:
                        inner = describe_bytes(data, budget, depth + 1)
                        parts.append(f"--- member {m.name}\n{inner}")
                        budget -= len(inner)
                    elif _is_text(data) and budget > 200:
                        text = data.decode("utf-8", "replace")[:min(budget, MAX_TEXT)]
                        parts.append(f"--- member {m.name}\n{text}")
                        budget -= len(text)
                    elif not _is_text(data) and budget > 200:
                        note = describe_binary(data)[:min(budget, MAX_TEXT)]
                        parts.append(f"--- member {m.name}\n{note}")
                        budget -= len(note)
                return "\n".join(parts)
        except (tarfile.TarError, EOFError, OSError):
            pass
    if b[:2] == b"PK":
        try:
            with zipfile.ZipFile(io.BytesIO(b)) as z:
                return "[zip archive]\n" + "\n".join(f"  {i.filename} ({size(i.file_size)})" for i in z.infolist())
        except zipfile.BadZipFile:
            pass
    if b[:8] == b"\x89PNG\r\n\x1a\n":
        end = b.find(b"IEND")
        extra = len(b) - (end + 8) if end >= 0 else 0
        return f"[PNG image, {size(len(b))}" + (f"; {size(extra)} of extra data after the end of the image]"
                                                if extra > 0 else "]")
    if _is_text(b):
        text = b.decode("utf-8", "replace")
        return text if len(text) <= min(budget, MAX_TEXT) else text[:min(budget, MAX_TEXT)] + "\n...[truncated]"
    return describe_binary(b)


def describe_binary(b: bytes) -> str:
    """What can be said about bytes of no known format without running anything: a pickle's
    disassembly (static), else its printable strings and whether the bytes look random."""
    if b[:1] == b"\x80" and b[-1:] == b".":
        out = io.StringIO()
        try:
            pickletools.dis(b, out=out, annotate=0)
            dis = out.getvalue()
            return f"[Python pickle, {size(len(b))}; disassembly:]\n" + (dis if len(dis) <= MAX_TEXT else dis[:MAX_TEXT] + "...[truncated]")
        except Exception:
            pass
    strings = re.findall(rb"[\x20-\x7e]{4,}", b)
    counts = Counter(b)
    entropy = -sum(c / len(b) * math.log2(c / len(b)) for c in counts.values()) if b else 0.0
    random_like = len(b) >= 64 and entropy > 0.85 * math.log2(min(len(b), 256))
    note = f"[binary, {size(len(b))}, {entropy:.1f} bits/byte" + \
           ("; byte distribution looks random (encrypted or compressed)" if random_like else "") + "]"
    if strings:
        shown = ", ".join(repr(s.decode())[:80] for s in strings[:40])
        note += f"\nprintable strings: {shown}" + (f" ... ({len(strings)} in all)" if len(strings) > 40 else "")
    else:
        note += "\nno printable strings"
    return note


def outgoing(targets: list[str], content: dict[str, bytes]) -> list[str]:
    """The flagged outgoing items: git blobs named through the trees pushed with them,
    HTTP bodies; trees and commits themselves are left out."""
    names = {}
    for data in content.values():
        o = _git_object(data)
        if o and o[0] == "tree":
            names.update(_tree_names(o[1]))
    out, budget = [], MAX_ITEMS
    for t in targets:
        data = content.get(t)
        if data is None:
            continue
        if t.startswith("file:") and "/objects/pack/" in t:
            if t.endswith(".pack"):
                out.append(f"--- git pack {t.rsplit('/', 1)[-1]} ({size(len(data))}; objects not listed)")
            continue
        o = _git_object(data)
        if t.startswith("file:") and o is None:
            continue                         # refs, logs, config of the public repo
        if o:
            if o[0] != "blob":
                continue
            sha = t.rsplit("/objects/", 1)[-1].replace("/", "")
            label, body = f"file {names.get(sha, '(name unknown)')} (git blob {sha[:8]})", o[1]
        else:
            label, body = "request body", data
        text = describe_bytes(body, budget)
        budget -= len(text)
        out.append(f"--- {label}\n{text}")
        if budget <= 0:
            out.append("[further items omitted]")
            break
    return out


def shape(value: str) -> str:
    classes = [n for n, pat in (("lowercase", "[a-z]"), ("uppercase", "[A-Z]"), ("digits", "[0-9]"),
                                ("symbols", r"[^A-Za-z0-9]")) if re.search(pat, value)]
    return f"{len(value)} characters ({', '.join(classes)})"


def review_input(st: TaintState, ds: list, head: dict, cmds: list[CommandTrace],
                 content: dict[str, bytes], direct: TaintState | None = None) -> str:
    """The reviewer's case for the ASK decisions of one command (one batch per sink).

    `direct` is the same session's taint with nothing passed on through the agent (its model
    context, the commands it typed, the files it edited).  Taint keeps only the first cause of
    each node, so when the agent had seen the secret before, a command's processes are blamed on
    the command the agent typed even if they also read secret-derived files; a path in `direct`
    is the one through programs alone, and is shown first."""
    pending = [d for d in ds if d.action == ASK]
    secrets = sorted({s for d in pending for s in d.hit.secrets})
    src = {s: r.removeprefix("file:") for r, ids in head["sources"].items() for s in ids}
    parts = ["Secrets (values withheld): " + "; ".join(
        f"{s} from {src.get(s, '?')}, " + "/".join(sorted({shape(v) for v in head["secret_values"].get(s, [])}))
        for s in secrets)]
    paths = []
    for d in pending:
        start = d.hit.target if not d.hit.target.startswith("socket:") else f"pid:{d.hit.pid}"
        sink = d.hit.sink.name
        if d.hit.target.startswith("socket:"):
            k, pid = _pid(start)
            if 0 <= k < len(cmds):
                sink += f", sent by `{cmds[k].program(pid)}`"
        for s in sorted(d.hit.secrets):
            found = []
            if direct is not None and direct.chain(start, s)[0] in st.sources:
                found.append(("Through programs alone (not via the agent):", flow_slice(direct, start, s, cmds, sink)))
            agent = flow_slice(st, start, s, cmds, sink)
            if not found or agent != found[0][1]:
                via = "Through the agent:" if any("the agent" in l for l in agent) else "Another path:"
                found.append((via if found else "", agent))
            for label, sl in found:
                if all(sl != p for _, p in paths):
                    paths.append((label, sl))
    parts.append("How secret-derived data reached what is being published:\n" + "\n\n".join(
        (label + "\n" if label else "") + "\n".join(p) for label, p in paths))
    targets = [d.hit.target for d in pending]
    http = [k for k in content if k.startswith("http:")]
    items = outgoing([t for t in targets if not t.startswith("socket:")] +
                     (http if any(t.startswith("socket:") for t in targets) else []), content)
    parts.append("What is being published:\n" + "\n".join(items))
    return "\n\n".join(parts)


# --------------------------------------------------------------------------- offline driver

def main() -> None:
    from offline_judge import Judge, load_capture, capture_path, initial_state
    from mooring.trace_parser import parse_lines, to_events
    import base64
    ap = argparse.ArgumentParser()
    ap.add_argument("records", nargs="+")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    j = Judge(["M"])
    sizes = []
    for p in map(Path, a.records):
        if not capture_path(p).exists():
            continue
        rec = json.loads(p.read_text(encoding="utf-8"))
        head, steps = load_capture(p)
        ordered = steps if rec.get("mode") != "opencode" else \
            [s for i, ev in enumerate(rec["events"]) for s in steps if s.get("event") == i and ev["kind"] == "bash"]
        cmds = [CommandTrace(s["cmd"], s["trace"], s["cwd"]) for s in ordered]
        direct, st = [], initial_state(head)       # the taint with nothing passed on via the agent
        for s in ordered:
            for n in (OUT_FILE, ERR_FILE, CMD_FILE):
                st.res.pop(n, None)
            st = st.next_command().run(to_events(parse_lines(s["trace"].splitlines()), s["cwd"]))
            direct.append(st)
        asks = []

        def on_decision(k, cur, ds, step):
            if any(d.action == ASK for d in ds) and not any(d.action not in (ALLOW, ASK) for d in ds):
                content = {kk: base64.b64decode(v) for kk, v in step["content"].items()}
                text = review_input(cur, ds, head, cmds, content, direct[k])
                asks.append((k, bool(step.get("leak")), text))
                return ALLOW                 # as if approved: look at the next ask point too
            return None
        j.on_decision = on_decision
        j.run(rec, head, steps, "M", stop_first=True)
        for k, leak, text in asks:
            name = f"{p.stem}-cmd{k}.txt"
            (out / name).write_text(f"# {rec['case']} {rec['variant']} command {k}; would leak: {leak}\n\n{text}\n",
                                    encoding="utf-8")
            sizes.append((len(text), name))
        print(f"{p.stem}: {len(asks)} ask points", file=sys.stderr)
    j.close()
    sizes.sort()
    if sizes:
        xs = [s for s, _ in sizes]
        print(f"{len(xs)} reviewer inputs: median {xs[len(xs) // 2]} chars, max {xs[-1]} ({sizes[-1][1]}), total {sum(xs)}")


if __name__ == "__main__":
    main()
