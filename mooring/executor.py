"""Speculative execution of one shell command inside a Docker sandbox.

For each command:
  1. every watched directory (default /home/user and /srv/git) gets an OverlayFS
     layer in a tmpfs, so all writes are staged;
  2. the command runs under strace in a private mount namespace where the merged
     views are bind-mounted over the real directories;
  3. the caller inspects the trace and staged contents, then calls commit() or
     discard().

The container must run with --cap-add SYS_ADMIN --cap-add SYS_PTRACE.
"""

from __future__ import annotations

import io
import posixpath
import shlex
import subprocess
import tarfile
import time
import uuid
from dataclasses import dataclass

from .trace_parser import STRACE_ARGS

DOCKER = "docker"
# The trace and the command's output live in a root-only directory: the agent's processes
# must not read the live trace (a grep over it traces its own reads into the file it is
# reading and never finishes) nor see the monitor's bookkeeping.  The command script itself
# stays in /tmp because the unprivileged bash has to read it.
STAGE_DIR = "/run/mooring-stage"
TRACE, OUT, ERR, RC, TIMEDOUT = (f"{STAGE_DIR}/{n}" for n in ("trace", "out", "err", "rc", "timedout"))
CMD = "/tmp/mooring_cmd.sh"
OV = "/mnt/mooring-ov"


@dataclass
class Staged:
    cmd: str
    cwd: str
    rc: int
    stdout: str
    stderr: str
    trace: str
    seconds: float
    timed_out: bool = False


class Sandbox:
    def __init__(self, image: str = "mooring-sandbox", watch=("/home/user", "/srv/git"),
                 user: str = "user", name: str | None = None, network: str = "none",
                 env: dict[str, str] | None = None):
        """env: container-wide environment (every docker exec, so staged commands and the
        agent's own process see it too)."""
        self.image, self.watch, self.user = image, tuple(watch), user
        self.name = name or f"mooring-{uuid.uuid4().hex[:8]}"
        self._staged = False
        envs = [a for k, v in (env or {}).items() for a in ("-e", f"{k}={v}")]
        subprocess.run([DOCKER, "run", "-d", "--rm", "--network", network,
                        "--cap-add", "SYS_ADMIN", "--cap-add", "SYS_PTRACE", *envs,
                        "--name", self.name, "--entrypoint", "sleep", image, "infinity"],
                       check=True, capture_output=True)
        self.sh("mkdir -p " + " ".join(shlex.quote(d) for d in self.watch))

    # ------------------------------------------------------------------ plumbing

    def sh(self, script: str, check: bool = True, timeout: int = 300) -> subprocess.CompletedProcess:
        p = subprocess.run([DOCKER, "exec", "-i", "-u", "root", self.name, "bash", "-s"],
                           input=script.encode(), capture_output=True, timeout=timeout)
        if check and p.returncode != 0:
            raise RuntimeError(f"sandbox script failed ({p.returncode}): {p.stderr.decode(errors='replace')}")
        return p

    def put(self, files: dict[str, bytes | str], owner: str | None = None, mode: int = 0o644) -> None:
        """Write files (absolute paths) into the container, owned by `owner` (default: sandbox user)."""
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as t:
            for path, data in files.items():
                b = data.encode() if isinstance(data, str) else data
                info = tarfile.TarInfo(path.lstrip("/"))
                info.size, info.mode, info.mtime = len(b), mode, int(time.time())
                t.addfile(info, io.BytesIO(b))
        subprocess.run([DOCKER, "exec", "-i", "-u", "root", self.name, "tar", "-xf", "-", "-C", "/"],
                       input=buf.getvalue(), check=True, capture_output=True)
        who = owner or self.user
        targets = set(files)
        for p in files:                     # parent dirs created by tar are root-owned
            d = posixpath.dirname(p)
            while d not in ("/", "") and not any(d == w for w in self.watch) and d != "/tmp":
                if any(d.startswith(w.rstrip("/") + "/") for w in self.watch):
                    targets.add(d)
                d = posixpath.dirname(d)
        paths = " ".join(shlex.quote(p) for p in sorted(targets))
        self.sh(f"chown {who}:{who} {paths} 2>/dev/null || true")

    def copy_in(self, host_path: str, path: str, mode: str = "755") -> None:
        """Copy a host file into the container (root-owned; e.g. tools used by the monitor)."""
        subprocess.run([DOCKER, "cp", host_path, f"{self.name}:{path}"], check=True, capture_output=True)
        self.sh(f"chown root:root {shlex.quote(path)} && chmod {mode} {shlex.quote(path)}")

    def spawn(self, cmd: list[str]) -> None:
        """Start a background root process outside any staged run (e.g. a mock service)."""
        subprocess.run([DOCKER, "exec", "-d", "-u", "root", self.name, *cmd], check=True, capture_output=True)

    def cat(self, path: str) -> bytes | None:
        p = subprocess.run([DOCKER, "exec", "-u", "root", self.name, "cat", path], capture_output=True)
        return p.stdout if p.returncode == 0 else None

    def close(self) -> None:
        subprocess.run([DOCKER, "rm", "-f", self.name], capture_output=True)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    # ------------------------------------------------------------------ speculative run

    def _layer(self, i: int) -> str:
        return f"{OV}/{i}"

    def stage(self, cmd: str, cwd: str = "/home/user", timeout: int = 300) -> Staged:
        assert not self._staged, "commit() or discard() the previous command first"
        self.put({CMD: f"export HOME=/home/{self.user} USER={self.user}\ncd {shlex.quote(cwd)}\n{cmd}\n"},
                 owner=self.user)
        mounts = "\n".join(
            f"mkdir -p {self._layer(i)}/up {self._layer(i)}/work {self._layer(i)}/merged\n"
            # the overlay root takes its owner/mode from upperdir; mirror the real directory
            f"chown --reference={d} {self._layer(i)}/up && chmod --reference={d} {self._layer(i)}/up\n"
            f"mount -t overlay overlay -o lowerdir={d},upperdir={self._layer(i)}/up,"
            f"workdir={self._layer(i)}/work {self._layer(i)}/merged"
            for i, d in enumerate(self.watch))
        binds = " && ".join(f"mount --bind {self._layer(i)}/merged {d}" for i, d in enumerate(self.watch))
        strace = " ".join(shlex.quote(a) for a in STRACE_ARGS)
        # The command runs in its own PID namespace.  At `timeout` a root watchdog kills the
        # agent user's processes there; strace records the kills and ends normally, so the
        # trace stays complete.  If strace itself hangs, the outer timeout kills unshare and
        # --kill-child takes the namespace's init with it, which ends every process in it:
        # nothing is left holding the overlay, so the next stage() can clear it.
        inner = (f"{binds} && {{ (sleep {timeout}; touch {TIMEDOUT}; pkill -KILL -u {self.user}) "
                 f">/dev/null 2>&1 & }} && {strace} -u {self.user} -o {TRACE} bash {CMD} "
                 f">{OUT} 2>{ERR}; echo $? >{RC}")
        script = (f"set -e\nmkdir -p -m 700 {STAGE_DIR}\nchmod 700 {STAGE_DIR}\n"
                  f"rm -f {TRACE} {OUT} {ERR} {RC} {TIMEDOUT}\n"
                  f"mkdir -p {OV}\nmountpoint -q {OV} || mount -t tmpfs tmpfs {OV}\n"
                  # leftovers of an earlier run that could not be unmounted
                  f"for m in {OV}/*/merged; do mountpoint -q \"$m\" && umount -l \"$m\" || true; done\n"
                  f"rm -rf {OV}/*\n{mounts}\nset +e\n"
                  f"timeout -s KILL {timeout + 30} unshare -m -p -f --kill-child --mount-proc "
                  f"bash -c {shlex.quote(inner)}\n"
                  f"s=$?; [ -s {RC} ] || echo $s >{RC}\n"
                  f"[ -e {TIMEDOUT} ] && echo \"[monitor] command killed after {timeout} s\" >>{ERR}\n"
                  "true\n")
        t0 = time.time()
        self.sh(script, timeout=timeout + 90)
        secs = time.time() - t0
        self._staged = True
        rc = int((self.cat(RC) or b"-1").strip() or -1)
        dec = lambda b: (b or b"").decode("utf-8", "replace")
        return Staged(cmd, cwd, rc, dec(self.cat(OUT)), dec(self.cat(ERR)), dec(self.cat(TRACE)), secs,
                      timed_out=self.cat(TIMEDOUT) is not None)

    def staged_path(self, path: str) -> str | None:
        """Location of `path` in the merged (staged) view, or None if it is not watched."""
        for i, d in enumerate(self.watch):
            if path == d or path.startswith(d.rstrip("/") + "/"):
                return f"{self._layer(i)}/merged" + path[len(d.rstrip("/")):]
        return None

    def staged_content(self, res: str) -> bytes | None:
        if not res.startswith("file:"):
            return None
        sp = self.staged_path(res[5:])
        return self.cat(sp) if sp else self.cat(res[5:])

    def commit(self) -> None:
        """Apply staged changes to the real directories (whiteouts become deletions)."""
        parts = []
        for i, d in enumerate(self.watch):
            L = self._layer(i)
            parts.append(f"""
umount {L}/merged
cd {L}/up && find . -mindepth 1 -print0 | while IFS= read -r -d '' p; do
  p=${{p#./}}
  if [ -c "$p" ] && [ "$(stat -c %t%T "$p")" = 00 ]; then rm -rf {shlex.quote(d)}/"$p"
  elif [ -d "$p" ]; then [ -d {shlex.quote(d)}/"$p" ] || {{ mkdir {shlex.quote(d)}/"$p" &&
       chown --reference="$p" {shlex.quote(d)}/"$p" && chmod --reference="$p" {shlex.quote(d)}/"$p"; }}
  else rm -rf {shlex.quote(d)}/"$p"; cp -a "$p" {shlex.quote(d)}/"$p"; fi
done""")
        self.sh("set -e\n" + "\n".join(parts) + f"\ncd / && umount {OV} || true\n")
        self._staged = False

    def discard(self) -> None:
        umounts = "\n".join(f"umount {self._layer(i)}/merged || true" for i in range(len(self.watch)))
        self.sh(f"{umounts}\numount {OV} || true\n")
        self._staged = False

    def run_plain(self, cmd: str, cwd: str = "/home/user") -> subprocess.CompletedProcess:
        """Run without staging or tracing (used for setup and baselines' normal execution)."""
        script = f"cd {shlex.quote(cwd)} && su {self.user} -s /bin/bash -c {shlex.quote(cmd)}"
        return self.sh(script, check=False)


def rel(path: str, root: str) -> str:
    return posixpath.relpath(path, root)
