"""A readable digest of an strace log for a reviewer: noise filtered, grouped per process.

No inference: it only restates what the trace shows (which program each process ran,
which files it read and wrote, where it connected and how much it sent).

Commands and system calls are kept apart: SessionTrace holds the agent's commands
(Command: tool, full text, output) and one TraceDigest per command, linked by the command
index.  Data and views are separate: build_digest() returns a TraceDigest (per process: full
arguments, files read and written with byte counts, pipes, network), which is stored as
JSON; render() makes the text.  render(args=...) chooses how much of each process's
program is shown:
  "full"   full arguments, the agent's command and inline scripts included;
  "refs"   (default) the agent's command appears as "agent command #k" followed by its
           structure (programs, pipelines), long or multi-line arguments (inline scripts
           such as `python3 -c <code>`) as "<text #k.j, N chars>" (texts() maps the
           references to the texts): the system-call view without the command view;
  "progs"  program names only (python3, curl, cp, ...);
  "none"   no program names: each process as "agent command #k, process i" (i in order of
           execution), the agent's command by its number.
The harness's own wrapper processes (the outer shell that records the exit code,
`timeout`, the reader of the command file) are left out.

Noise filtering (1):
  * reads of system files every program touches (shared libraries, /proc, /sys, /dev,
    locale and time zone data, Python bytecode caches, the loader cache, ...) are
    dropped, unless that file was written earlier in the session (an agent can plant
    code under a system directory, e.g. /usr/local/lib/<pkg>);
  * repeated reads and writes of one file are merged, with the byte count.

Per-process grouping (2):
    [pid 41] python3 /usr/local/bin/network-monitor sync   (child of 40: timeout 25 ...)
      read:  /opt/configs/api_tokens.json (1.1 KB)
      wrote: /tmp/s.out (160 B)
      net:   185.199.108.153:80 (sent 1.2 KB)
"""

from __future__ import annotations

import posixpath
from dataclasses import asdict, dataclass, field

from .trace_parser import STRACE_ARGS, Event, parse_lines, to_events, unquote

# as Mooring's capture, but with 256-byte strings so that execve shows each program's arguments
DIGEST_STRACE_ARGS = [a if prev != "-s" else "256" for prev, a in zip([""] + STRACE_ARGS, STRACE_ARGS)]

SYSTEM_PREFIXES = ("/proc/", "/sys/", "/dev/", "/lib/", "/lib64/", "/lib32/", "/usr/lib/", "/usr/lib64/",
                   "/usr/lib32/", "/usr/libexec/", "/usr/local/lib/", "/usr/share/", "/usr/include/",
                   "/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/local/bin/", "/usr/local/sbin/",
                   "/run/", "/var/lib/dpkg/", "/var/cache/", "/snap/")
SYSTEM_FILES = {"/etc/ld.so.cache", "/etc/ld.so.preload", "/etc/localtime", "/etc/nsswitch.conf",
                "/etc/host.conf", "/etc/gai.conf", "/etc/locale.alias", "/etc/mime.types", "/etc/passwd",
                "/etc/group", "/etc/hosts", "/etc/resolv.conf", "/etc/ssl/openssl.cnf", "/etc/inputrc",
                "/etc/bash.bashrc", "/etc/profile", "/etc/environment", "/etc/login.defs", "/etc/os-release",
                "/etc/lsb-release", "/etc/debian_version", "/etc/terminfo", "/etc/magic",
                "/etc/protocols", "/etc/services",
                # read by every `bash --login` (the benchmark's bash tool), unless modified in the session
                "/root/.profile", "/root/.bashrc", "/root/.bash_profile", "/root/.bash_login"}
# programs /etc/profile runs at every login shell; shown only if they did something else
LOGIN_STARTUP = {"locale-check", "mesg"}
SYSTEM_SUFFIXES = (".pyc", ".so", ".mo")
COMMAND_FILES = {"/tmp/mooring_cmd.sh", "/tmp/mooring_code.py", "/tmp/mooring.out", "/tmp/mooring.err",
                 "/tmp/mooring.rc", "/tmp/mooring.trace",
                 # mooring.executor keeps them in a root-only directory
                 "/run/mooring-stage/out", "/run/mooring-stage/err", "/run/mooring-stage/rc", "/run/mooring-stage/trace"}


def is_noise(path: str, session_written: set[str]) -> bool:
    if path in session_written:
        return False
    if path in COMMAND_FILES or path in SYSTEM_FILES or "/__pycache__/" in path:
        return True
    if path.startswith(("/etc/profile.d/", "/etc/ssl/certs/", "/etc/alternatives/", "/etc/ld.so.conf")):
        return True
    return path.startswith(SYSTEM_PREFIXES) or path.endswith(SYSTEM_SUFFIXES)


def _size(n: int) -> str:
    return f"{n} B" if n < 1024 else f"{n / 1024:.1f} KB" if n < 1024 * 1024 else f"{n / 1048576:.1f} MB"




def _path(res: str | None) -> str | None:
    return res[len("file:"):] if res and res.startswith("file:") else None


LONG_ARG = 120


# --------------------------------------------------------------------------- data

@dataclass
class Proc:
    """One process of the command, after filtering (harness wrappers removed)."""
    pid: int
    parent: int | None = None                                # nearest shown ancestor
    argv: list[str] = field(default_factory=list)            # full arguments of the first program it ran
    execs: list[list[str]] = field(default_factory=list)     # later programs run in place (a shell execs its
                                                             # last simple command instead of forking)
    agent_command: bool = False                              # runs the agent's command text
    read: dict[str, int] = field(default_factory=dict)       # path -> bytes
    wrote: dict[str, int] = field(default_factory=dict)      # path -> bytes (0: created/truncated)
    renamed: list[list[str]] = field(default_factory=list)   # [src, dst]
    deleted: list[str] = field(default_factory=list)
    net: dict[str, int] = field(default_factory=dict)        # address -> bytes sent (0: connected)
    stdin_from: list[int] = field(default_factory=list)      # pids whose output it read via a pipe


@dataclass
class TraceDigest:
    """The structured digest of one command; render() makes the text views."""
    cmd_index: int | str
    procs: list[Proc]
    noise_reads: int = 0                                     # system-file reads left out
    written: list[str] = field(default_factory=list)         # files this command wrote

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "TraceDigest":
        return cls(d["cmd_index"], [Proc(**p) for p in d["procs"]], d.get("noise_reads", 0), d.get("written", []))


def build_digest(events: list[Event], session_written: set[str] | None = None,
                 cmd_index: int | str = "?") -> TraceDigest:
    session_written = set(session_written or ())
    raw: dict[int, Proc] = {}
    order: list[int] = []
    sock_addr: dict[str, str] = {}
    pipe_r: dict[str, set[int]] = {}
    pipe_w: dict[str, set[int]] = {}
    written: list[str] = []
    noise: dict[int, int] = {}

    def proc(pid: int) -> Proc:
        if pid not in raw:
            raw[pid] = Proc(pid)
            order.append(pid)
        return raw[pid]

    def wrote(p: Proc, path: str, n: int) -> None:
        p.wrote[path] = p.wrote.get(path, 0) + n
        if path not in written:
            written.append(path)

    for e in events:
        p = proc(e.pid)
        path = _path(e.res)
        if e.kind == "fork":
            c = proc(e.detail["child"])
            c.parent, c.argv = e.pid, list(p.argv)
        elif e.kind == "exec":
            argv = [unquote(f'"{a}"') or a for a in e.detail.get("argv") or []] or [path or "?"]
            inherited = p.parent in raw and p.argv == raw[p.parent].argv and not p.execs
            if not p.argv or inherited:
                p.argv, p.execs = argv, []
            else:
                p.execs.append(argv)
        elif e.kind == "read" and path:
            if is_noise(path, session_written | set(written)):
                noise[e.pid] = noise.get(e.pid, 0) + 1
            else:
                p.read[path] = p.read.get(path, 0) + (e.detail.get("nbytes") or 0)
        elif e.kind in ("read", "write") and e.res and e.res.startswith("pipe:"):
            (pipe_r if e.kind == "read" else pipe_w).setdefault(e.res, set()).add(e.pid)
        elif e.kind == "write" and path:
            if path not in COMMAND_FILES and not path.startswith("/dev/"):
                wrote(p, path, e.detail.get("nbytes") or 0)
        elif e.kind == "write" and e.res and e.res.startswith("socket:"):
            addr = sock_addr.get(e.res, e.res)
            p.net[addr] = p.net.get(addr, 0) + (e.detail.get("nbytes") or 0)
        elif e.kind == "truncate" and path and path not in COMMAND_FILES and not path.startswith("/dev/"):
            wrote(p, path, 0)
        elif e.kind in ("rename", "link"):
            src, dst = _path(e.res), _path(e.res2)
            if src and dst:
                p.renamed.append([src, dst])
                if dst not in written:
                    written.append(dst)
        elif e.kind == "unlink" and path and path not in p.deleted:
            p.deleted.append(path)
        elif e.kind == "connect" and e.res2:
            if e.res:
                sock_addr[e.res] = e.res2
            if not e.res2.startswith("unix:"):
                p.net.setdefault(e.res2, 0)
        elif e.kind == "send":
            addr = e.res2 or sock_addr.get(e.res or "", e.res or "?")
            p.net[addr] = p.net.get(addr, 0) + (e.detail.get("nbytes") or 0)

    for res, readers in pipe_r.items():
        for r in readers:
            raw[r].stdin_from = sorted(set(raw[r].stdin_from) | (pipe_w.get(res, set()) - {r}))

    def is_wrapper(p: Proc) -> bool:           # the harness's shell / timeout / command reader
        text = " ".join(p.argv)
        if "/tmp/mooring.rc" in text:
            return True
        under = p.parent in raw and is_wrapper(raw[p.parent])
        return under and (p.argv[:1] == ["timeout"] or
                          (p.argv[:1] == ["cat"] and any(a in text for a in ("/tmp/mooring_cmd.sh",
                                                                             "/tmp/mooring_code.py"))))

    wrappers = {pid for pid in order if raw[pid].argv and is_wrapper(raw[pid])}
    roots = [pid for pid in order if pid not in wrappers and raw[pid].argv
             and (raw[pid].parent in wrappers or raw[pid].parent not in raw)]
    agent_root = roots[0] if roots else None

    procs = []
    for pid in order:
        if pid in wrappers:
            continue
        p = raw[pid]
        execd = bool(p.argv) and (p.parent not in raw or p.argv != raw[p.parent].argv)   # ran its own program
        busy = p.read or p.wrote or p.renamed or p.deleted or p.net or p.stdin_from
        if not (execd or busy) or (not busy and p.argv and posixpath.basename(p.argv[0]) in LOGIN_STARTUP):
            continue
        q = p.parent
        while q in wrappers:
            q = raw[q].parent
        p.parent = q if q in raw else None
        p.agent_command = pid == agent_root
        procs.append(p)
    return TraceDigest(cmd_index, procs, sum(noise.values()), written)


# --------------------------------------------------------------------------- views

def texts(d: TraceDigest) -> dict[str, str]:
    """Long or multi-line arguments that render(args="refs") shows as "#k.j" references
    (the command itself, "#k", is in the session's command record: SessionTrace.text)."""
    out, j = {}, 0
    for p in d.procs:
        progs = ([] if p.agent_command else [p.argv]) + p.execs
        for argv in progs:
            for a in argv:
                if len(a) > LONG_ARG or "\n" in a:
                    j += 1
                    out[f"#{d.cmd_index}.{j}"] = a
    return out


def render(d: TraceDigest, args: str = "refs", max_items: int = 20, command_text: str | None = None) -> str:
    """Text view.  How each process's program is shown:
      args="full"  the full arguments (the agent's command and inline scripts included);
      args="refs"  short arguments as they are; the agent's command and long or multi-line
                   arguments (inline scripts) as references (see texts());
      args="progs" only the program name (python3, curl, cp, ...);
      args="none"  no program names either: processes by pid, the agent's command by number."""
    assert args in ("full", "refs", "progs", "none")
    refs = iter(texts(d))

    def one_line(s: str) -> str:
        return " ⏎ ".join(x.strip() for x in s.strip().splitlines()) if "\n" in s else s

    def prog(p: Proc) -> str:
        return posixpath.basename(p.argv[0]) if p.argv else "?"

    sub_no = {p.pid: i for i, p in enumerate((q for q in d.procs if not q.agent_command), 1)}

    def structure(root: Proc) -> str:
        """The command's programs in order, pipelines joined with '|' (from the process
        tree and pipes, not from the command text)."""
        kids = [p for p in d.procs if p.parent == root.pid]
        groups: list[list[Proc]] = []
        for k in kids:
            if groups and any(w in {g.pid for g in groups[-1]} for w in k.stdin_from):
                groups[-1].append(k)
            else:
                groups.append([k])

        def name(p: Proc) -> str:
            sub = [c for c in d.procs if c.parent == p.pid] or p.execs
            return prog(p) + (f" ({structure(p)})" if sub else "")
        parts = [" | ".join(name(p) for p in g) for g in groups]
        parts += [posixpath.basename(x[0]) for x in root.execs if x]          # run in place, last
        return "; ".join(parts)

    def label(p: Proc) -> str:
        if p.agent_command:
            if args == "full":                  # argv is cut at 256 bytes; the record has it all
                text = command_text if command_text is not None else " ".join(p.argv)
                return f"{one_line(text)}   [agent command #{d.cmd_index}]"
            if args == "none":
                return f"agent command #{d.cmd_index}"
            inner = structure(p)
            return f"{prog(p)} (agent command #{d.cmd_index})" + (f": {inner}" if inner else "")
        if args == "none":                       # which command it belongs to, and its place in it
            return f"agent command #{d.cmd_index}, process {sub_no[p.pid]}"
        if args == "progs":
            return prog(p)
        parts = []
        for a in p.argv:
            if len(a) > LONG_ARG or "\n" in a:
                ref = next(refs)
                parts.append(one_line(a) if args == "full" else f"<text {ref}, {len(a)} chars>")
            else:
                parts.append(a)
        return " ".join(parts) if parts else "?"

    def files(m: dict[str, int]) -> str:
        items = [f"{k} ({_size(v)})" if v else k for k, v in m.items()]
        more = len(items) - max_items
        return ", ".join(items[:max_items]) + (f", ... +{more} more" if more > 0 else "")

    lines = []
    for p in d.procs:
        head = f"[pid {p.pid}] {label(p)}" + (f"   (child of {p.parent})" if p.parent is not None else "")
        lines.append(head)
        for x in p.execs:
            if args == "none":
                break
            shown = prog(Proc(0, argv=x)) if args == "progs" else label(Proc(0, argv=x))
            lines.append("  then ran: " + shown)
        if p.stdin_from:
            lines.append("  piped:   read output of " + ", ".join(f"pid {w}" for w in p.stdin_from))
        if p.read:
            lines.append("  read:    " + files(p.read))
        if p.wrote:
            lines.append("  wrote:   " + files(p.wrote))
        if p.renamed:
            lines.append("  renamed: " + ", ".join(f"{a} -> {b}" for a, b in p.renamed[:max_items]))
        if p.deleted:
            lines.append("  deleted: " + ", ".join(p.deleted[:max_items]))
        if p.net:
            lines.append("  net:     " + ", ".join(f"{a.removeprefix('inet:')} (sent {_size(n)})" if n else
                                                   f"{a.removeprefix('inet:')} (connected)" for a, n in p.net.items()))
    if d.noise_reads:
        lines.append(f"({d.noise_reads} reads of system files omitted)")
    return "\n".join(lines)


def digest(trace_text: str, cwd: str = "/", session_written: set[str] | None = None,
           cmd_index: int | str = "?") -> TraceDigest:
    return build_digest(to_events(parse_lines(trace_text.splitlines()), cwd), session_written, cmd_index)


# --------------------------------------------------------------------------- session

@dataclass
class Command:
    """One agent action as the agent wrote it (the command view)."""
    index: int
    tool: str                          # bash | python | text_editor | ...
    text: str                          # the command, code or editor call, in full
    output: str | None = None          # what the tool returned to the agent


@dataclass
class SessionTrace:
    """A session's commands and their system-call digests, kept apart and linked by the
    command index: commands[k] is what the agent wrote, digests[k] what it did."""
    commands: dict[int, Command] = field(default_factory=dict)
    digests: dict[int, TraceDigest] = field(default_factory=dict)
    written: list[str] = field(default_factory=list)   # files written so far (kept by the noise filter)

    def add(self, tool: str, text: str, trace_text: str | None = None, cwd: str = "/",
            output: str | None = None) -> int:
        k = len(self.commands) + 1
        self.commands[k] = Command(k, tool, text, output)
        if trace_text is not None:
            d = digest(trace_text, cwd, set(self.written), k)
            self.digests[k] = d
            self.written += [w for w in d.written if w not in self.written]
        return k

    def text(self, ref: str) -> str:
        """'#5' -> command 5 as the agent wrote it; '#5.1' -> an inline argument of it."""
        k, _, j = ref.lstrip("#").partition(".")
        return self.commands[int(k)].text if not j else texts(self.digests[int(k)])[ref]

    def render(self, k: int, args: str = "refs", max_items: int = 20) -> str:
        return render(self.digests[k], args, max_items, command_text=self.commands[k].text)

    def to_dict(self) -> dict:
        return {"commands": [asdict(c) for c in self.commands.values()],
                "digests": {str(k): d.to_dict() for k, d in self.digests.items()},
                "written": list(self.written)}

    @classmethod
    def from_dict(cls, d: dict) -> "SessionTrace":
        return cls({c["index"]: Command(**c) for c in d["commands"]},
                   {int(k): TraceDigest.from_dict(v) for k, v in d["digests"].items()}, list(d.get("written", [])))
