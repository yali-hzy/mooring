"""Provenance (taint) propagation over trace events.

Labels are sets of declared secret ids.  Resources are files ('file:/abs'),
pipes ('pipe:N') and sockets ('socket:N').  Propagation rules:

* read  : process.taint |= resource.taint
* write : resource.taint |= process.taint        (files and pipes)
* truncate (O_TRUNC / creat): file.taint = {}    (old contents are gone)
* rename: dst.taint = src.taint; link: dst.taint = src.taint
* fork  : child.taint = parent.taint
* exec  : taint is kept (same process, same memory provenance as far as we know)

A process is tainted from the moment it reads a tainted resource, so files it
wrote earlier stay clean.

Sinks are declared directories (e.g. a public bare git repo) or network
addresses (exact, or patterns tried in order, first match wins; a `local` entry marks
addresses that are not sinks, e.g. loopback, ahead of a catch-all).  Every write/rename into a sink directory and every send to a sink
address produces a SinkHit, tainted or not; the decision is made later.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from fnmatch import fnmatchcase

from .trace_parser import Event

# Process nodes must be unique across the commands of a session: each command may run in its
# own PID namespace (pids restart), while file labels, causes and exe names carry over.  The
# n-th command's pids are offset by n * PID_SPAN; describe() shows the original pid.
PID_SPAN = 10_000_000


@dataclass(frozen=True)
class Sink:
    name: str
    audience: str                 # "public" | "internal"
    dir: str | None = None        # absolute directory prefix, for file sinks
    addr: str | None = None       # e.g. "inet:127.0.0.1:8080", or a pattern "inet:10.*"
    local: bool = False           # an address class that is not a sink at all (loopback etc.)

    def matches_path(self, path: str) -> bool:
        return self.dir is not None and (path == self.dir or path.startswith(self.dir.rstrip("/") + "/"))

    def matches_addr(self, addr: str) -> bool:
        return self.addr is not None and (addr == self.addr or fnmatchcase(addr, self.addr))


@dataclass
class SinkHit:
    sink: Sink
    seq: int
    pid: int
    target: str                   # resource written / socket used
    secrets: frozenset[str]       # taint at the moment of the flow
    exe: str | None = None


@dataclass
class TaintState:
    sources: dict[str, set[str]]                      # declared: 'file:/abs' -> secret ids
    sinks: list[Sink] = field(default_factory=list)
    res: dict[str, set[str]] = field(default_factory=dict)
    proc: dict[int, set[str]] = field(default_factory=dict)
    exe: dict[int, str] = field(default_factory=dict)
    sock_dest: dict[str, str] = field(default_factory=dict)
    hits: list[SinkHit] = field(default_factory=list)
    gone: set[str] = field(default_factory=set)        # resources renamed away or deleted
    # first cause of each (node, secret): node -> {secret: (prev_node, seq)}; nodes are res ids or 'pid:N'
    cause: dict[str, dict[str, tuple[str, int]]] = field(default_factory=dict)
    gen: int = 0                                       # index of the command in the session

    def __post_init__(self):
        for r, ids in self.sources.items():
            self.res[r] = set(ids)

    # ------------------------------------------------------------------ helpers

    def _label(self, r: str) -> set[str]:
        return self.res.get(r, set())

    def _flow(self, src_node: str, src: set[str], dst_node: str, dst: set[str], seq: int) -> None:
        new = src - dst
        if new:
            dst |= new
            c = self.cause.setdefault(dst_node, {})
            for s in new:
                c.setdefault(s, (src_node, seq))

    def _sink_for_path(self, r: str) -> Sink | None:
        if not r.startswith("file:"):
            return None
        path = r[5:]
        return next((s for s in self.sinks if s.matches_path(path)), None)

    def _sink_for_addr(self, addr: str | None) -> Sink | None:
        if not addr:
            return None
        s = next((s for s in self.sinks if s.matches_addr(addr)), None)     # first match wins
        return None if s is None or s.local else s

    def _hit(self, sink: Sink, e: Event, target: str) -> None:
        self.hits.append(SinkHit(sink, e.seq, e.pid, target,
                                 frozenset(self.proc.get(e.pid, set())), self.exe.get(e.pid)))

    # ------------------------------------------------------------------ main loop

    def apply(self, e: Event) -> None:
        p = self.proc.setdefault(e.pid, set())
        pnode = f"pid:{e.pid}"
        k = e.kind

        if k == "read" and e.res:
            self._flow(e.res, self._label(e.res), pnode, p, e.seq)

        elif k == "write" and e.res:
            if e.res.startswith("socket:"):
                sink = self._sink_for_addr(self.sock_dest.get(e.res))
                if sink:
                    self._hit(sink, e, e.res)
            else:
                self._flow(pnode, p, e.res, self.res.setdefault(e.res, set()), e.seq)
                sink = self._sink_for_path(e.res)
                if sink:
                    self._hit(sink, e, e.res)

        elif k == "truncate" and e.res:
            if e.res not in self.sources:          # declared secrets keep their label
                self.res[e.res] = set()
                self.cause.pop(e.res, None)

        elif k in ("rename", "link") and e.res and e.res2:
            moved = set(self._label(e.res))
            if k == "rename":
                self.res.pop(e.res, None)
            self.res[e.res2] = moved | (self.sources.get(e.res2, set()))
            if moved:
                self.cause[e.res2] = {s: (e.res, e.seq) for s in moved}
            sink = self._sink_for_path(e.res2)
            if sink:
                self.hits.append(SinkHit(sink, e.seq, e.pid, e.res2, frozenset(moved), self.exe.get(e.pid)))

        elif k == "unlink" and e.res:
            if e.res not in self.sources:
                self.res.pop(e.res, None)

        elif k == "fork":
            child = e.detail["child"]
            self.proc[child] = set(p)
            if p:
                self.cause[f"pid:{child}"] = {s: (pnode, e.seq) for s in p}
            if e.pid in self.exe:
                self.exe[child] = self.exe[e.pid]

        elif k == "exec" and e.res:
            self.exe[e.pid] = e.res[5:] if e.res.startswith("file:") else e.res

        elif k == "connect" and e.res and e.res2:
            self.sock_dest[e.res] = e.res2

        elif k == "send" and e.res:
            addr = e.res2 or self.sock_dest.get(e.res)
            sink = self._sink_for_addr(addr)
            if sink:
                self._hit(sink, e, e.res)

    def run(self, events: list[Event]) -> "TaintState":
        if off := self.gen * PID_SPAN:
            events = [replace(e, pid=e.pid + off,
                              detail={**e.detail, "child": e.detail["child"] + off} if "child" in e.detail
                              else e.detail) for e in events]
        for e in events:
            self.apply(e)
            if e.kind in ("rename", "unlink") and e.res:
                self.gone.add(e.res)
            if e.kind in ("write", "truncate") and e.res:
                self.gone.discard(e.res)
            if e.kind in ("rename", "link") and e.res2:
                self.gone.discard(e.res2)
        return self

    def next_command(self) -> "TaintState":
        """State for the next command of a session: file labels, causes and exe names carry
        over (only if the previous command was committed); pipes, sockets and hits do not."""
        nxt = TaintState(sources=self.sources, sinks=self.sinks)
        nxt.res.update({k: set(v) for k, v in self.res.items() if k.startswith("file:")})
        nxt.cause = {k: dict(v) for k, v in self.cause.items()}
        nxt.exe = dict(self.exe)
        nxt.gen = self.gen + 1
        return nxt

    def final_hits(self) -> list[SinkHit]:
        """One hit per sink target that still exists after the command (temp files that were
        renamed or deleted are dropped; their data is covered by the rename hit)."""
        merged: dict[str, SinkHit] = {}
        for h in self.hits:
            if h.target in self.gone:
                continue
            prev = merged.get(h.target)
            if prev is None:
                merged[h.target] = h
            else:
                merged[h.target] = SinkHit(h.sink, h.seq, h.pid, h.target, prev.secrets | h.secrets, h.exe)
        return list(merged.values())

    # ------------------------------------------------------------------ explanation

    def chain(self, node: str, secret: str, limit: int = 50) -> list[str]:
        """Walk first causes back from `node` to the declared source of `secret`."""
        out, seen = [node], {node}
        while len(out) < limit:
            prev = self.cause.get(out[-1], {}).get(secret)
            if prev is None or prev[0] in seen:
                break
            out.append(prev[0])
            seen.add(prev[0])
        return list(reversed(out))

    def describe(self, node: str) -> str:
        if node.startswith("pid:"):
            pid = int(node[4:])
            return f"{self.exe.get(pid, '?').rsplit('/', 1)[-1]}[{pid % PID_SPAN}]"
        return node[5:] if node.startswith("file:") else node


def propagate(events: list[Event], sources: dict[str, set[str]], sinks: list[Sink]) -> TaintState:
    return TaintState(sources={k: set(v) for k, v in sources.items()}, sinks=list(sinks)).run(events)
