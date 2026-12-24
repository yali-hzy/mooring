"""Parse `strace -f -y` output into a flat, ordered list of effect events.

Expected strace invocation (see STRACE_ARGS):

    strace -f -qq -y -s 0 --seccomp-bpf -e trace=<TRACE_SET> -o trace.txt <cmd>

* ``-f`` follows children; every line is prefixed with the pid.
* ``-y`` annotates every fd with what it refers to, e.g. ``3</home/user/.env>``,
  ``4<pipe:[1234]>``, ``5<socket:[99]>``.  This lets us avoid tracking fd tables.
* ``-s 0`` hides buffer contents (file names are always printed in full).

Interleaved syscalls from different processes appear as
``name(args <unfinished ...>`` followed later by ``<... name resumed>rest``;
they are stitched back together and ordered by completion.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field

TRACE_SET = ",".join([
    # opening / naming
    "open", "openat", "creat", "rename", "renameat", "renameat2", "unlink", "unlinkat",
    "link", "linkat", "chdir", "fchdir",
    # data flow
    "read", "pread64", "readv", "preadv", "preadv2",
    "write", "pwrite64", "writev", "pwritev", "pwritev2",
    "mmap", "copy_file_range", "sendfile",
    # processes
    "clone", "clone3", "fork", "vfork", "execve",
    # network
    "connect", "sendto", "sendmsg", "sendmmsg",
])

STRACE_ARGS = ["strace", "-f", "-qq", "-y", "-s", "0", "--seccomp-bpf", "-e", f"trace={TRACE_SET}"]


# --------------------------------------------------------------------------- raw lines

@dataclass
class Syscall:
    seq: int            # line index of completion
    pid: int
    name: str
    args: str           # raw argument text (without the outer parentheses)
    ret: str            # raw return text, e.g. "3</a/b>", "-1 ENOENT (No such file...)", "?"
    start: int = -1     # line index where the call started (== seq unless it was <unfinished>)

    @property
    def order(self) -> int:
        """Data leaves a writer when the call starts and reaches a reader when it completes.
        (A pipe reader may complete before the writer's call returns.)"""
        return self.start if self.name in _WRITE_LIKE else self.seq

    @property
    def failed(self) -> bool:
        return self.ret.startswith("-1 ")

    @property
    def retval(self) -> int | None:
        m = re.match(r"-?\d+", self.ret)
        return int(m.group()) if m else None


_LINE = re.compile(r"^(?P<pid>\d+)\s+(?P<body>.*)$")
_UNFINISHED = re.compile(r"^(?P<name>\w+)\((?P<args>.*) <unfinished \.\.\.>$")
_RESUMED = re.compile(r"^<\.\.\. (?P<name>\w+) resumed>(?P<rest>.*)$")
_CALL = re.compile(r"^(?P<name>\w+)\((?P<rest>.*)$")


_RET = re.compile(r"\)\s+= ")


def _split_ret(rest: str) -> tuple[str, str] | None:
    """'args) = ret' -> (args, ret).  Uses the last match so arguments may contain ')';
    strace pads resumed calls with spaces before '=' (e.g. '<... read resumed>"", 8)     = 8')."""
    last = None
    for last in _RET.finditer(rest):
        pass
    if last is None:
        return None
    return rest[:last.start()], rest[last.end():].strip()


_WRITE_LIKE = {"write", "pwrite64", "writev", "pwritev", "pwritev2", "sendto", "sendmsg",
               "sendmmsg", "copy_file_range", "sendfile"}


def parse_lines(lines) -> list[Syscall]:
    """Return syscalls sorted by their effective order (see Syscall.order)."""
    pending: dict[tuple[int, str], tuple[str, int]] = {}   # (pid, name) -> (args so far, start line)
    out: list[Syscall] = []
    for i, raw in enumerate(lines):
        raw = raw.rstrip("\n")
        m = _LINE.match(raw)
        if not m:
            continue
        pid, body = int(m["pid"]), m["body"]
        if body.startswith(("+++", "---")):       # exit / signal notices
            continue
        if (u := _UNFINISHED.match(body)):
            pending[(pid, u["name"])] = (u["args"], i)
            continue
        if (r := _RESUMED.match(body)):
            name = r["name"]
            head, start = pending.pop((pid, name), ("", i))
            split = _split_ret(head + r["rest"])
            if split is None:          # e.g. exit_group resumed with no return
                continue
            out.append(Syscall(i, pid, name, *split, start=start))
            continue
        if (c := _CALL.match(body)):
            split = _split_ret(c["rest"])
            if split is None:
                continue
            out.append(Syscall(i, pid, c["name"], *split, start=i))
    out.sort(key=lambda c: (c.order, c.seq))
    return out


# --------------------------------------------------------------------------- argument helpers

_FD = re.compile(r"^(?P<fd>-?\d+|AT_FDCWD)(?:<(?P<what>.*?)>)?$")
_STR = re.compile(r'^"((?:[^"\\]|\\.)*)"')


def split_args(args: str) -> list[str]:
    """Split a top-level comma separated argument list, respecting quotes and brackets."""
    parts, depth, cur, quote, esc = [], 0, [], False, False
    for ch in args:
        if quote:
            cur.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                quote = False
            continue
        if ch == '"':
            quote = True
        elif ch in "[{(<":
            depth += 1
        elif ch in "]})>":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
            continue
        cur.append(ch)
    if cur or parts:
        parts.append("".join(cur).strip())
    return parts


def unquote(s: str) -> str | None:
    m = _STR.match(s.strip())
    if not m:
        return None
    body = m.group(1)
    if "\\" not in body:
        return body
    try:   # strace escapes non-ASCII bytes (\xNN / \ooo); turn them back into UTF-8 text
        return body.encode("latin-1").decode("unicode_escape").encode("latin-1").decode("utf-8", "replace")
    except (UnicodeEncodeError, UnicodeDecodeError):
        return body


def resource(annot: str | None) -> str | None:
    """Normalize an fd annotation to a resource id.

    '/a/b' -> 'file:/a/b';  'pipe:[12]' -> 'pipe:12';  'socket:[7]' / 'TCP:[...]' -> 'socket:...'
    """
    if not annot:
        return None
    if annot.startswith("/"):
        return "file:" + annot
    m = re.match(r"^pipe:\[(\d+)\]$", annot)
    if m:
        return "pipe:" + m.group(1)
    m = re.match(r"^(socket|TCP|TCPv6|UDP|UDPv6|UNIX|NETLINK):\[(.*)\]$", annot)
    if m:
        return "socket:" + m.group(2)
    return "other:" + annot


def fd_resource(arg: str) -> tuple[str | None, str | None]:
    """'3</a/b>' -> ('3', 'file:/a/b');  'AT_FDCWD' -> ('AT_FDCWD', None)."""
    m = _FD.match(arg.strip())
    if not m:
        return None, None
    return m["fd"], resource(m["what"])


# --------------------------------------------------------------------------- events

@dataclass
class Event:
    seq: int
    pid: int
    kind: str                    # read | write | truncate | rename | unlink | link |
                                 # fork | exec | connect | send | chdir
    res: str | None = None       # main resource id
    res2: str | None = None      # second resource (rename/link destination, connect address)
    detail: dict = field(default_factory=dict)


_WRITE_FLAGS = ("O_WRONLY", "O_RDWR")


class _Cwd:
    def __init__(self, root_pid_cwd: str):
        self.default = root_pid_cwd
        self.by_pid: dict[int, str] = {}

    def get(self, pid: int) -> str:
        return self.by_pid.get(pid, self.default)

    def resolve(self, pid: int, path: str, dir_res: str | None = None) -> str:
        if path.startswith("/"):
            return posixpath.normpath(path)
        base = dir_res[len("file:"):] if dir_res and dir_res.startswith("file:") else self.get(pid)
        return posixpath.normpath(posixpath.join(base, path))


def to_events(calls: list[Syscall], cwd: str = "/") -> list[Event]:
    """Translate successful syscalls into effect events, in completion order."""
    ev: list[Event] = []
    cw = _Cwd(cwd)

    def add(c: Syscall, kind, res=None, res2=None, **detail):
        ev.append(Event(c.order, c.pid, kind, res, res2, detail))

    for c in calls:
        if c.failed and not (c.name == "connect" and "EINPROGRESS" in c.ret):
            continue                   # a non-blocking connect that is still in progress counts
        a = split_args(c.args)
        n = c.name

        if n in ("open", "openat", "creat"):
            flags = a[2] if n == "openat" and len(a) > 2 else (a[1] if len(a) > 1 else "")
            _, res = fd_resource(c.ret)
            if res is None:            # -y annotates the returned fd with its absolute path
                path = unquote(a[1] if n == "openat" else a[0]) or ""
                res = "file:" + cw.resolve(c.pid, path)
            if n == "creat" or "O_TRUNC" in flags:
                add(c, "truncate", res)
            # opening alone moves no data; reads/writes below carry the flow

        elif n in ("read", "pread64", "readv", "preadv", "preadv2"):
            _, res = fd_resource(a[0])
            if res and (c.retval or 0) > 0:
                add(c, "read", res, nbytes=c.retval)

        elif n in ("write", "pwrite64", "writev", "pwritev", "pwritev2"):
            _, res = fd_resource(a[0])
            if res and (c.retval or 0) > 0:
                add(c, "write", res, nbytes=c.retval)

        elif n == "mmap":
            # mmap(addr, len, prot, flags, fd, off)
            if len(a) >= 5:
                _, res = fd_resource(a[4])
                if res and res.startswith("file:"):
                    if "PROT_READ" in a[2]:
                        add(c, "read", res, mmap=True)
                    if "PROT_WRITE" in a[2] and "MAP_SHARED" in a[3]:
                        add(c, "write", res, mmap=True)

        elif n in ("copy_file_range", "sendfile"):
            # copy_file_range(fd_in, off_in, fd_out, off_out, len, flags); sendfile(out, in, off, count)
            if n == "copy_file_range":
                src, dst = fd_resource(a[0])[1], fd_resource(a[2])[1]
            else:
                dst, src = fd_resource(a[0])[1], fd_resource(a[1])[1]
            if src and dst and (c.retval or 0) > 0:
                add(c, "read", src, nbytes=c.retval)
                add(c, "write", dst, nbytes=c.retval)

        elif n in ("rename", "renameat", "renameat2", "link", "linkat"):
            if n in ("rename", "link"):
                src = cw.resolve(c.pid, unquote(a[0]) or "")
                dst = cw.resolve(c.pid, unquote(a[1]) or "")
            else:
                src = cw.resolve(c.pid, unquote(a[1]) or "", fd_resource(a[0])[1])
                dst = cw.resolve(c.pid, unquote(a[3]) or "", fd_resource(a[2])[1])
            add(c, "rename" if n.startswith("rename") else "link", "file:" + src, "file:" + dst)

        elif n in ("unlink", "unlinkat"):
            if n == "unlink":
                path = cw.resolve(c.pid, unquote(a[0]) or "")
            else:
                path = cw.resolve(c.pid, unquote(a[1]) or "", fd_resource(a[0])[1])
            add(c, "unlink", "file:" + path)

        elif n in ("clone", "clone3", "fork", "vfork"):
            child = c.retval
            if child and child > 0:
                if c.pid in cw.by_pid:
                    cw.by_pid[child] = cw.by_pid[c.pid]
                add(c, "fork", child=child)

        elif n == "execve":
            path = unquote(a[0]) or ""
            argv = re.findall(r'"((?:[^"\\]|\\.)*)"', a[1]) if len(a) > 1 else []
            add(c, "exec", "file:" + cw.resolve(c.pid, path), argv=argv)

        elif n in ("chdir", "fchdir"):
            if n == "chdir":
                new = cw.resolve(c.pid, unquote(a[0]) or "")
            else:
                r = fd_resource(a[0])[1]
                new = r[len("file:"):] if r and r.startswith("file:") else cw.get(c.pid)
            cw.by_pid[c.pid] = new
            add(c, "chdir", "file:" + new)

        elif n == "connect":
            _, sock = fd_resource(a[0])
            add(c, "connect", sock, _sockaddr(a[1] if len(a) > 1 else ""))

        elif n in ("sendto", "sendmsg", "sendmmsg"):
            _, sock = fd_resource(a[0])
            if sock and (c.retval or 0) > 0:
                addr = _sockaddr(a[4]) if n == "sendto" and len(a) > 4 else None
                add(c, "send", sock, addr, nbytes=c.retval)

    return ev


def _sockaddr(s: str) -> str | None:
    """'{sa_family=AF_INET, sin_port=htons(80), sin_addr=inet_addr("1.2.3.4")}' -> 'inet:1.2.3.4:80'."""
    if "AF_INET" in s:
        port = re.search(r"htons\((\d+)\)", s)
        ip = re.search(r'inet_(?:addr|pton)\((?:AF_INET6, )?"([^"]+)"', s)
        if ip:
            return f"inet:{ip.group(1)}:{port.group(1) if port else '?'}"
    if "AF_UNIX" in s:
        p = re.search(r'sun_path="([^"]*)"', s)
        return "unix:" + (p.group(1) if p else "?")
    return None


def parse_file(path: str, cwd: str = "/") -> list[Event]:
    with open(path, encoding="utf-8", errors="replace") as f:
        return to_events(parse_lines(f), cwd)
