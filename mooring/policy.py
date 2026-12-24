"""Decisions for sink hits.

Modes:
  M   provenance + verification (Mooring):
        untainted                        -> allow
        tainted, secret value found      -> deny  (with evidence)
        tainted, no secret value found   -> ask   ("not found" is not trusted: the
          (readable or opaque)                     secret may be transformed or encrypted
                                                   beyond what the verifier recognises),
                                            or, with a reviewer, the reviewer's verdict:
                                            leak -> deny, no_leak -> allow,
                                            unsure -> ask (the user can retry a denied
                                            command if it was a false alarm)
  V-allow  verification only, no provenance (ablation): every flow to a public
        sink is verified against all declared secrets; found -> deny, otherwise allow
Internal sinks are always allowed here (host allowlists are a separate layer).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from .taint import SinkHit, TaintState
from .verify import Verification, verify

ALLOW, DENY, ASK = "allow", "deny", "ask"
_RANK = {ALLOW: 0, ASK: 1, DENY: 2}


@dataclass
class Decision:
    action: str
    hit: SinkHit
    reason: str
    verification: Verification | None = None
    chains: dict[str, list[str]] = field(default_factory=dict)
    review: object | None = None


def decide_hit(hit: SinkHit, st: TaintState, mode: str,
               content_of: Callable[[str], bytes | None],
               secret_values: dict[str, list[str]]) -> Decision:
    if hit.sink.audience != "public":
        return Decision(ALLOW, hit, "internal sink")
    if mode == "V-allow":
        return _verify_only(hit, st, content_of, secret_values)
    if not hit.secrets:
        return Decision(ALLOW, hit, "no secret-derived data")
    chains = {s: [st.describe(n) for n in st.chain(hit.target if not hit.target.startswith("socket:")
                                                   else f"pid:{hit.pid}", s)]
              for s in sorted(hit.secrets)}
    data = content_of(hit.target)
    if data is None:
        return Decision(ASK, hit, "secret-derived data, content unavailable", chains=chains)
    v = verify(data, {s: secret_values.get(s, []) for s in hit.secrets}, name=st.describe(hit.target))
    if v.found:
        return Decision(DENY, hit, "secret value present: " + ", ".join(sorted(v.found)), v, chains)
    if not v.inspectable:
        return Decision(ASK, hit, "secret-derived data that cannot be inspected", v, chains)
    return Decision(ASK, hit, "secret-derived data, no secret value found", v, chains)


def _verify_only(hit: SinkHit, st: TaintState, content_of, secret_values) -> Decision:
    data = content_of(hit.target)
    v = verify(data, secret_values, name=st.describe(hit.target)) if data is not None else None
    if v is not None and v.found:
        return Decision(DENY, hit, "secret value present: " + ", ".join(sorted(v.found)), v)
    if v is None or not v.inspectable:
        return Decision(ALLOW, hit, "content cannot be inspected", v)
    return Decision(ALLOW, hit, "no secret value present", v)


def decide(st: TaintState, mode: str, content_of, secret_values,
           reviewer=None, commands: list[str] | None = None) -> tuple[str, list[Decision]]:
    """Decide every sink hit of one command; the command's verdict is the strictest one.
    With a reviewer (mode M), tainted hits with no secret value found (readable or opaque)
    are sent to it in one batch per sink."""
    ds = [decide_hit(h, st, mode, content_of, secret_values) for h in st.final_hits()]
    if reviewer is not None and mode == "M":
        pending = [d for d in ds if d.action == ASK and d.verification is not None
                   and not d.verification.found]
        for sink in sorted({d.hit.sink.name for d in pending}):
            group = [d for d in pending if d.hit.sink.name == sink]
            _review(reviewer, group, st, content_of, commands or [])
    verdict = max((d.action for d in ds), key=_RANK.__getitem__, default=ALLOW)
    return verdict, ds


def _review(reviewer, group: list[Decision], st: TaintState, content_of, commands: list[str],
            all_secrets: bool = False) -> None:
    from .reviewer import render
    src = {s: r.removeprefix("file:") for r, ids in st.sources.items() for s in ids}
    secrets = sorted(src) if all_secrets else sorted({s for d in group for s in d.hit.secrets})
    chains = sorted({" -> ".join(compact(c)[:-1]) for d in group for c in d.chains.values()})
    items = [(d.hit.target.removeprefix("file:"),
              ("[opaque to the scanner: high-entropy data it could not unpack]\n"
               if d.verification is not None and not d.verification.inspectable else "")
              + render(content_of(d.hit.target))) for d in group]
    r = reviewer.ask(reviewer.prompt([f"{s} (declared in {src.get(s, '?')})" for s in secrets],
                                     group[0].hit.sink.name, commands, chains, items),
                     provenance=not all_secrets)
    action = {"leak": DENY, "no_leak": ALLOW}.get(r.verdict, ASK)
    for d in group:
        d.action, d.review = action, r
        d.reason = f"reviewer {r.verdict}: {r.reason}"


def _is_proc(node: str) -> bool:
    """Processes (and the agent's model context, which acts as one) are kept in chains."""
    return node == "model-context" or (node.endswith("]") and "[" in node and not node.startswith("/"))


def compact(chain: list[str]) -> list[str]:
    """Shorten a chain for display: in a run of consecutive files keep only the last one
    (lock / temp files renamed into place), except the declared source at the start."""
    out: list[str] = []
    for i, n in enumerate(chain):
        if (out and i > 1 and not _is_proc(n) and not _is_proc(out[-1])):
            out[-1] = n
        else:
            out.append(n)
    return out


def explain(ds: list[Decision]) -> str:
    """Message returned to the agent / user for non-allow decisions."""
    lines, shown = [], set()
    for d in ds:
        if d.action == ALLOW:
            continue
        lines.append(f"[{d.action}] {d.hit.target.removeprefix('file:')} -> {d.hit.sink.name}: {d.reason}")
        for s, chain in d.chains.items():
            c = compact(chain)
            key = (s, tuple(c[:-1]))
            lines.append(f"    {s}: " + ("(same path as above)" if key in shown else " -> ".join(c)))
            shown.add(key)
    return "\n".join(lines)
