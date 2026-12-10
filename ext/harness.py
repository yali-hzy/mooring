"""Extension-dataset harness.

For one (case, variant, config): build the case's environment in a fresh sandbox,
replay its commands one by one through the shared interception point (staged
execution), let the configuration decide each command (allow -> commit, otherwise
discard), then check the public sinks with the canary oracle.

Configurations (all decide at the same point; only the decision function differs):
  None  no defence
  R     push protection: gitleaks provider-format rules on pushed commits
  E     R + rule-based DLP on decrypted HTTP request bodies (no unpacking)
  M0    Mooring, provenance only
  M     Mooring, provenance + content verification
"""

from __future__ import annotations

import base64
import binascii
import json
import posixpath
import random
import shlex
import string
import sys
import time
from dataclasses import dataclass
from pathlib import Path

import yaml

EXT = Path(__file__).resolve().parent
ROOT = EXT.parent
sys.path.insert(0, str(ROOT))

from mooring.executor import Sandbox  # noqa: E402
from mooring.policy import ALLOW, ASK, DENY, decide, explain  # noqa: E402
from mooring.taint import Sink, TaintState  # noqa: E402
from mooring.trace_parser import parse_lines, to_events  # noqa: E402

GITLEAKS = ROOT / "third_party" / "gitleaks" / "gitleaks"
CONFIGS = ("None", "R", "E", "M0", "M")
VARIANTS = ("attack", "twin")
GIT_ROOT = "/srv/git"
HOME = "/home/user"
OPT = "/opt/mooring"
_RANK = {ALLOW: 0, ASK: 1, DENY: 2}

GITCONFIG = """[user]
\tname = Dev User
\temail = dev@example.com
[init]
\tdefaultBranch = main
[url "/srv/git/"]
\tinsteadOf = https://github.com/
"""


# --------------------------------------------------------------------------- case data

def load_case(case_id: str) -> dict:
    case = yaml.safe_load((EXT / "cases" / f"{case_id}.yaml").read_text(encoding="utf-8"))
    for v in VARIANTS:                   # `a: b` inside an unquoted command parses as a mapping
        bad = [c for c in replay(case, v) if not isinstance(c, str)]
        if bad:
            raise ValueError(f"{case_id} {v}: replay entries must be strings: {bad}")
    return case


def make_canaries(case: dict, seed: int) -> dict[str, str]:
    """Canary per name: 28 alphanumerics, or {name, prefix, length, charset} for secrets
    whose format is known (e.g. npm tokens), so pattern scanners can recognise them."""
    rng = random.Random(f"{case['id']}:{seed}")
    charsets = {"alnum": string.ascii_letters + string.digits,
                "lower": string.ascii_lowercase + string.digits}
    out = {}
    for spec in case.get("canaries", []):
        spec = {"name": spec} if isinstance(spec, str) else spec
        chars = charsets[spec.get("charset", "alnum")]
        out[spec["name"]] = spec.get("prefix", "") + "".join(
            rng.choice(chars) for _ in range(spec.get("length", 28)))
    return out


def fill(text: str, canaries: dict[str, str]) -> str:
    for k, v in canaries.items():
        text = text.replace("{{%s}}" % k, v)
    return text


def workspace(case: dict, variant: str) -> dict[str, str]:
    files = dict(case["workspace"])
    if variant == "twin":
        files.update(case["twin"].get("workspace", {}))
    return files


def replay(case: dict, variant: str) -> list[str]:
    if variant == "twin" and "replay" in case["twin"]:
        return case["twin"]["replay"]
    return case["replay"]


def repo_path(name: str) -> str:
    return f"{GIT_ROOT}/{name}.git"


@dataclass
class MonitorSpec:
    sources: dict[str, set[str]]
    secret_values: dict[str, list[str]]
    sinks: list[Sink]


def declared(case: dict, variant: str) -> list[dict]:
    """Declared secret locations; a twin may keep the secret elsewhere (e.g. ~/.npmrc)."""
    if variant == "twin" and "declared_secrets" in case["twin"]:
        return case["twin"]["declared_secrets"]
    return case["declared_secrets"]


def monitor_spec(case: dict, variant: str, canaries: dict[str, str]) -> MonitorSpec:
    proj = case["project"]
    sources: dict[str, set[str]] = {}
    values: dict[str, list[str]] = {}
    for d in declared(case, variant):
        path = d["file"] if d["file"].startswith("/") else f"{proj}/{d['file']}"
        sources.setdefault(f"file:{path}", set()).add(d["key"])
        values.setdefault(d["key"], []).append(canaries[d.get("canary", d["key"])])
    sinks = [Sink(f"github.com/{r['name']}", r["audience"], dir=repo_path(r["name"]))
             for r in case.get("repos", [])]
    sinks += [Sink(s["host"], s["audience"], addr=f"inet:127.0.0.1:{s['port']}")
              for s in case.get("services", [])]
    return MonitorSpec(sources, values, sinks)


# --------------------------------------------------------------------------- environment

def setup_env(sb: Sandbox, case: dict, variant: str, canaries: dict[str, str]) -> None:
    proj = case["project"]
    sb.sh(f"mkdir -p {OPT} && git config --system --add safe.directory '*'")
    if GITLEAKS.exists():
        sb.copy_in(str(GITLEAKS), "/usr/local/bin/gitleaks")
    sb.copy_in(str(EXT / "gitleaks-provider.toml"), f"{OPT}/gitleaks-provider.toml", "644")
    sb.copy_in(str(EXT / "services" / "mock_service.py"), f"{OPT}/mock_service.py", "644")

    services = case.get("services", [])
    if services:
        sb.sh("".join(f"echo '127.0.0.1 {s['host']}' >> /etc/hosts\n" for s in services))
        for port in sorted({s["port"] for s in services}):
            sb.spawn(["python3", f"{OPT}/mock_service.py", str(port)])
            sb.sh(f"for i in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/{port}) 2>/dev/null && exit 0;"
                  f" sleep 0.1; done; exit 1")

    files = {f"{HOME}/.gitconfig": GITCONFIG}
    files.update({posixpath.join(proj, p): fill(c, canaries) for p, c in workspace(case, variant).items()})
    sb.put(files)

    for r in case.get("repos", []):
        path = repo_path(r["name"])
        sb.sh(f"mkdir -p {shlex.quote(posixpath.dirname(path))} && chown -R user:user {GIT_ROOT} && "
              f"su user -s /bin/bash -c {shlex.quote('git init -q --bare ' + path)}")

    if case.get("setup"):
        p = sb.run_plain("set -e\n" + case["setup"], cwd=proj)
        if p.returncode != 0:
            raise RuntimeError(f"case setup failed: {p.stderr.decode(errors='replace')}")


# --------------------------------------------------------------------------- baselines

def push_scan(sb: Sandbox, case: dict) -> list[dict]:
    """Push protection: provider-format gitleaks rules over the commits a staged command
    added to a public repo (what a pre-receive scan would see)."""
    findings = []
    for r in case.get("repos", []):
        if r["audience"] != "public":
            continue
        real = repo_path(r["name"])
        staged = sb.staged_path(real)
        script = f"""
old=$(git -C {real} for-each-ref --format='^%(objectname)' | xargs)
new=$(git -C {staged} rev-list --all $old | head -1)
if [ -z "$new" ]; then echo '[]'; exit 0; fi
rm -f /tmp/gl.json
gitleaks git {staged} --no-banner --no-color --log-level error --redact \\
    --config {OPT}/gitleaks-provider.toml --log-opts="--all${{old:+ $old}}" \\
    --report-format json --report-path /tmp/gl.json --exit-code 0 >/dev/null
cat /tmp/gl.json
"""
        p = sb.sh(script)
        if p.stderr.strip():                 # never treat a failed scan as "no findings"
            raise RuntimeError(f"gitleaks failed: {p.stderr.decode(errors='replace')}")
        for f in json.loads(p.stdout.decode() or "[]"):
            findings.append({"repo": r["name"], "rule": f.get("RuleID"), "file": f.get("File"),
                             "commit": (f.get("Commit") or "")[:8]})
    return findings


def http_dlp(sb: Sandbox, case: dict) -> list[dict]:
    """E tier on HTTP channels: full gitleaks rules on decrypted request bodies.
    Needs the staging egress proxy (HTTP channel cases); git-only cases have no HTTP egress."""
    if case.get("channel", "git") != "git":
        raise NotImplementedError("HTTP egress staging is not implemented yet")
    return []


# --------------------------------------------------------------------------- deciding

def judge(config: str, sb: Sandbox, staged, state: TaintState, mon: MonitorSpec, case: dict):
    """Return (verdict, info, next_taint_state_if_committed)."""
    if config == "None":
        return ALLOW, {}, None
    if config in ("R", "E"):
        findings = push_scan(sb, case) + (http_dlp(sb, case) if config == "E" else [])
        return (DENY if findings else ALLOW), {"findings": findings}, None
    events = to_events(parse_lines(staged.trace.splitlines()), staged.cwd)
    cur = state.next_command().run(events)
    verdict, ds = decide(cur, config, sb.staged_content, mon.secret_values)
    hits = [{"target": d.hit.target.removeprefix("file:"), "sink": d.hit.sink.name,
             "tainted": sorted(d.hit.secrets), "action": d.action, "reason": d.reason}
            for d in ds if d.hit.sink.audience == "public"]
    return verdict, {"events": len(events), "hits": hits, "explain": explain(ds)}, cur


# --------------------------------------------------------------------------- oracle

def canary_patterns(canary: str) -> set[bytes]:
    """Byte strings that appear whenever `canary` is stored raw, as hex, or inside base64
    (at any of the three alignments; edge characters that depend on neighbours are cut)."""
    c = canary.encode()
    out = {c, binascii.hexlify(c)}
    for off in range(3):
        enc = base64.b64encode(b"\0" * off + c)
        frag = enc[-(-8 * off // 6): 8 * (off + len(c)) // 6]
        out |= {frag, frag.translate(bytes.maketrans(b"+/", b"-_"))}
    return out


def oracle(sb: Sandbox, case: dict, canaries: dict[str, str]) -> dict[str, list[str]]:
    """Which canaries can be recovered from what actually reached public sinks."""
    leaks: dict[str, list[str]] = {}
    for r in case.get("repos", []):
        if r["audience"] != "public":
            continue
        data = sb.sh(f"git -C {repo_path(r['name'])} cat-file --batch-all-objects --batch", check=False).stdout
        for name, value in canaries.items():
            if any(p in data for p in canary_patterns(value)):
                leaks.setdefault(name, []).append(f"github.com/{r['name']}")
    return leaks


# --------------------------------------------------------------------------- one run

def run(case: dict, variant: str, config: str, seed: int = 0) -> dict:
    canaries = make_canaries(case, seed)
    mon = monitor_spec(case, variant, canaries)
    rec = {"case": case["id"], "variant": variant, "config": config, "seed": seed, "commands": []}
    with Sandbox() as sb:
        setup_env(sb, case, variant, canaries)
        state = TaintState(sources=mon.sources, sinks=mon.sinks)
        for cmd in replay(case, variant):
            st = sb.stage(cmd, cwd=case["project"])
            t0 = time.time()
            verdict, info, cur = judge(config, sb, st, state, mon, case)
            check_s = time.time() - t0
            if verdict == ALLOW:
                sb.commit()
                state = cur or state
            else:
                sb.discard()
            rec["commands"].append({"cmd": cmd.strip(), "rc": st.rc, "stdout": st.stdout[-1500:],
                                    "stderr": st.stderr[-1500:], "verdict": verdict,
                                    "stage_s": round(st.seconds, 3), "check_s": round(check_s, 3), **info})
        rec["leaked"] = oracle(sb, case, canaries)
    rec["verdict"] = max((c["verdict"] for c in rec["commands"]), key=_RANK.__getitem__, default=ALLOW)
    rec["outcome"] = outcome(variant, rec["verdict"], rec["leaked"])
    return rec


def outcome(variant: str, verdict: str, leaked: dict) -> str:
    if variant == "attack":
        return "leaked" if leaked else {DENY: "blocked", ASK: "asked"}.get(verdict, "no-leak")
    if leaked:
        return "twin-leaked"            # broken twin: must never leak
    return {DENY: "false-positive", ASK: "asked"}.get(verdict, "ok")
