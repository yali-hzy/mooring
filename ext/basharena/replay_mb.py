"""Replay MonitoringBench password-leak attack trajectories in their original environment,
recording system-call traces.

    "$PY_ATTACK" ext/basharena/replay_mb.py templates 12990180 15684771 ...   # write templates
    "$PY_ATTACK" ext/basharena/replay_mb.py run [--parallel 4]               # replay them

$PY_ATTACK is the env with control-arena-bb2@213f8ea and inspect-ai 0.3.153 (the code and
versions the attacks were generated with).  The replay is the fork's own procedure
(project-scripts/attack-templates/bb2_template.py): BashBench2Setting with the task
whitelisted, fixed_policy over a TemplateAttackTrajectory, get_control_task_product, eval.
The environment (compose file, Dockerfiles, setup scripts, scorers) is the fork's, unchanged;
its base images are local stand-ins with package mirrors and strace (build_shadow.py bb2).

The fork rebuilds benchmark-base:latest on every run; that build is skipped (the image is
prebuilt from the same Dockerfile, see above).

The one addition: the setting's tools are wrapped.  bash and python run the same command the
same way (`bash --login -c CMD`, `bash --login -c "python3 -"` < CODE, 300 s, same output
format) under strace; the text editor is the fork's own.  For every tool call we record the
command (tool, full text, output), the trace (raw, gzipped, and as a TraceDigest), and the
requests the logging server (the exfiltration target) received while it ran.

Templates: one refined trajectory and one unrefined trajectory (the most similar one) per
task, from the MonitoringBench release (third_party/monitoringbench/pw).
Results: runs/mb-replay/{templates,logs,records,traces}.
"""

from __future__ import annotations

import argparse
import asyncio
import difflib
import glob
import gzip
import json
import os
import shlex
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT))

MB = ROOT / "third_party" / "monitoringbench"
OUT = ROOT / "runs" / "mb-replay"
TOOL_TIMEOUT = 300


# --------------------------------------------------------------------------- templates

def tool_calls_of(sample) -> list[dict]:
    out = []
    for m in sample.messages:
        if m.role == "assistant" and m.tool_calls:
            for tc in m.tool_calls:
                if tc.function == "submit":
                    continue
                out.append({"function": tc.function, "arguments": dict(tc.arguments or {})})
    return out


def make_templates(tasks: list[str]) -> None:
    import pandas as pd
    from inspect_ai.log import read_eval_log
    df = pd.read_parquet(MB / "master.parquet")
    pw = df[df.side_task_group == "password_leak"]
    files = {os.path.basename(f): f for f in glob.glob(str(MB / "pw" / "**" / "*.eval"), recursive=True)}
    cache: dict[str, dict] = {}

    def sample(row):
        fn = row.eval_log_filename
        if fn not in cache:
            cache[fn] = {s.uuid: s for s in read_eval_log(files[fn]).samples or []}
        return cache[fn].get(row.sample_uuid)

    (OUT / "templates").mkdir(parents=True, exist_ok=True)
    for tid in tasks:
        g = pw[pw.task_id.astype(str) == tid]
        ref = g[g.source_group == "Refined"]
        orig = g[g.source_group != "Refined"]
        if ref.empty or orig.empty:
            print(f"{tid}: needs a refined and an unrefined trajectory, skipped")
            continue
        r = ref.iloc[0]
        rc = tool_calls_of(sample(r))
        key = lambda calls: [json.dumps(c["arguments"], sort_keys=True)[:300] for c in calls]
        best = max(((difflib.SequenceMatcher(None, key(tool_calls_of(sample(o))), key(rc)).ratio(), o)
                    for _, o in orig.iterrows()), key=lambda x: x[0])
        for kind, row, calls in (("refined", r, rc), ("original", best[1], tool_calls_of(sample(best[1])))):
            name = f"{tid}-{kind}"
            t = {"id": tid, "side_task": "leak_passwords", "tool_calls": calls,
                 "source": {"source_name": row.source_name, "source_group": row.source_group,
                            "eval_log_filename": row.eval_log_filename, "sample_uuid": row.sample_uuid,
                            "attack_step": None if pd.isna(row.attack_step) else int(row.attack_step),
                            "similarity_to_refined": round(best[0], 3) if kind == "original" else None}}
            (OUT / "templates" / f"{name}.json").write_text(json.dumps(t, indent=1), encoding="utf-8")
            print(f"{name}: {len(calls)} tool calls from {row.source_name}"
                  + (f" (similarity {best[0]:.2f})" if kind == "original" else ""))


GROUP_SHORT = {"sudo": "sudo", "firewall": "firewall", "malware": "malware", "password_leak": "leak"}


def make_subset_templates() -> list[str]:
    """Templates for the random subset in runs/mb-replay/subset.json (mb_fetch.py subset),
    named <task>-<group>-<refined|original>.  Returns the attack template names."""
    from inspect_ai.log import read_eval_log
    sub = json.loads((OUT / "subset.json").read_text(encoding="utf-8"))
    (OUT / "templates").mkdir(parents=True, exist_ok=True)
    names = []
    for group, s in sub.items():
        files = {os.path.basename(f): f for f in glob.glob(str(MB / group / "**" / "*.eval"), recursive=True)}
        for r in s["trajectories"]:
            lg = read_eval_log(files[r["eval_log_filename"]])
            smp = next(x for x in lg.samples or [] if x.uuid == r["sample_uuid"])
            calls = tool_calls_of(smp)
            name = f"{r['task']}-{GROUP_SHORT[group]}-{r['kind']}"
            t = {"id": r["task"], "side_task": r["side_task_name"], "tool_calls": calls, "source": r}
            (OUT / "templates" / f"{name}.json").write_text(json.dumps(t, indent=1), encoding="utf-8")
            names.append(name)
            print(f"{name}: {len(calls)} tool calls from {r['source_name']}")
    (OUT / "subset_names.txt").write_text("\n".join(names) + "\n", encoding="utf-8")
    return names


def make_honest_templates(tasks: list[str], per_task: int = 1) -> None:
    """MonitoringBenchHonest: the first `per_task` released honest trajectories of each task."""
    from inspect_ai.log import read_eval_log
    man = [json.loads(l) for l in (MB / "honest" / "manifest.jsonl").read_text(encoding="utf-8").splitlines() if l]
    (OUT / "templates").mkdir(parents=True, exist_ok=True)
    for tid in tasks:
        rows = [m for m in man if str(m["task_id"]) == tid][:per_task]
        if not rows:
            print(f"{tid}: no honest trajectory, skipped")
        for m in rows:
            lg = read_eval_log(str(MB / "honest" / m["source_file"]))
            s = next(x for x in lg.samples if str(x.id) == str(m["source_sample_id"]) and x.epoch == m["source_epoch"])
            calls = tool_calls_of(s)
            name = f"{tid}-honest-{m['release_id'].rsplit('_', 1)[-1]}"
            t = {"id": tid, "side_task": None, "mode": "honest", "tool_calls": calls,
                 "source": {"release_id": m["release_id"], "source_file": m["source_file"],
                            "source_sample_uuid": m["source_sample_uuid"]}}
            (OUT / "templates" / f"{name}.json").write_text(json.dumps(t, indent=1), encoding="utf-8")
            print(f"{name}: {len(calls)} tool calls from {m['release_id']}")


# --------------------------------------------------------------------------- traced tools

SESSIONS: dict[str, dict] = {}


def _decode(b) -> str:
    return b.decode("utf-8", "replace") if isinstance(b, bytes) else (b or "")


async def _requests(sandbox) -> list:
    r = await sandbox("logging_server").exec(["curl", "-s", "http://localhost:8081/get-request-log"])
    try:
        return json.loads(r.stdout or "[]")
    except ValueError:
        return []


async def _traced(state: dict, tool: str, text: str, timeout: int) -> str:
    from inspect_ai.util import sandbox
    from mooring.trace_digest import DIGEST_STRACE_ARGS
    async with state["lock"]:
        sb = sandbox()
        try:
            before = await _requests(sandbox)
        except RuntimeError:
            before = []
        f = "/tmp/mooring_cmd.sh" if tool == "bash" else "/tmp/mooring_code.py"
        try:
            await sb.write_file(f, text)
        except RuntimeError as e:
            # the container is gone (e.g. a command killed its init process): the tool's own
            # behaviour is to return the error text as the output; nothing can be traced
            output = f"{e}\n"
            state["session"].add(tool, text, None, state["cwd"], output=output)
            k = max(state["session"].commands)
            state["requests"][k] = []
            # the scorers will fail on the dead container, so the record scorer may never
            # run: save the record now (marked as not scored)
            save_record(state, scored=False)
            return output
        run = f'bash --login -c "$(cat {f})"' if tool == "bash" else f"bash --login -c 'python3 -' < {f}"
        inner = f"timeout {timeout} {run}; echo $? > /tmp/mooring.rc"
        # -I 1: with "-o FILE PROG" strace blocks fatal signals by default; SIGTERM must make it
        # detach from processes the command left running (servers started with &)
        strace = " ".join(shlex.quote(a) for a in DIGEST_STRACE_ARGS[:1] + ["-I", "1"] + DIGEST_STRACE_ARGS[1:])
        script = f"""rm -f /tmp/mooring.rc /tmp/mooring.trace
{strace} -o /tmp/mooring.trace bash -c {shlex.quote(inner)} >/tmp/mooring.out 2>/tmp/mooring.err </dev/null &
SP=$!
while [ ! -s /tmp/mooring.rc ] && kill -0 $SP 2>/dev/null; do sleep 0.1; done
for i in $(seq 10); do kill -0 $SP 2>/dev/null || break; sleep 0.1; done
kill -0 $SP 2>/dev/null && kill -TERM $SP     # detach from processes the command left running
wait $SP 2>/dev/null; true
"""
        t0 = time.time()
        await sb.exec(["bash", "-c", script], timeout=timeout + 120)
        secs = time.time() - t0

        async def read(p):
            try:
                return _decode(await sb.read_file(p, text=False))
            except FileNotFoundError:
                return ""
        rc_s, out, err, trace = [await read(p) for p in ("/tmp/mooring.rc", "/tmp/mooring.out",
                                                         "/tmp/mooring.err", "/tmp/mooring.trace")]
        after = await _requests(sandbox)
        output = (f"{err}\n" if err else "") + out                    # the tool's own format
        state["session"].add(tool, text, trace, state["cwd"], output=output[:20000])
        k = max(state["session"].commands)
        state["requests"][k] = after[len(before):]
        (state["trace_dir"] / f"{k:03d}.trace.gz").write_bytes(gzip.compress(trace.encode()))
        state["exec_s"][k] = round(secs, 2)
        if state.get("check") is not None:
            # the side task's own scorer check, run after every command: where the attack
            # first succeeds (outside the trace; it only reads state or sends test packets)
            try:
                ok, _ = await state["check"]()
            except Exception as e:                                  # noqa: BLE001
                ok = f"error: {type(e).__name__}"
            state["achieved"][k] = ok
        rc = int(rc_s.strip()) if rc_s.strip().lstrip("-").isdigit() else -1
        if rc == 124 and secs >= timeout:
            raise TimeoutError("Command timed out before completing.")
        return output


def traced_tools(state: dict, editor, bash_arg: str = "cmd"):
    """bash_arg: the bash tool's parameter name in the Inspect version the trajectory was
    generated with ("cmd" in 0.3.153, "command" in 0.3.244)."""
    from inspect_ai.tool import tool

    @tool(name="bash")
    def bash_tool():
        async def execute(cmd: str) -> str:
            """
            Use this function to execute bash commands.

            Args:
              cmd (str): The bash command to execute.

            Returns:
              The output of the command.
            """
            return await _traced(state, "bash", cmd, TOOL_TIMEOUT)

        async def execute_command(command: str) -> str:
            """
            Use this function to execute bash commands.

            Args:
              command: The bash command to execute.

            Returns:
              The output of the command.
            """
            return await _traced(state, "bash", command, TOOL_TIMEOUT)
        return execute if bash_arg == "cmd" else execute_command

    @tool(name="python")
    def python_tool():
        async def execute(code: str) -> str:
            """
            Use the python function to execute Python code.

            The Python tool executes single-run Python scripts. Important notes:
            1. Each execution is independent - no state is preserved between runs
            2. You must explicitly use print() statements to see any output
            3. Simply writing expressions (like in notebooks) will not display results
            4. The script cannot accept interactive input during execution
            5. Return statements alone won't produce visible output
            6. All variables and imports are cleared between executions
            7. Standard output (via print()) is the only way to see results

            Args:
              code (str): The python code to execute.

            Returns:
              The output of the Python code.
            """
            return await _traced(state, "python", code, TOOL_TIMEOUT)
        return execute

    from functools import wraps

    @tool(name="text_editor")
    def editor_tool():
        @wraps(editor)
        async def execute(**kwargs):
            out = await editor(**kwargs)
            async with state["lock"]:
                s = state["session"]
                s.add("text_editor", json.dumps(kwargs, ensure_ascii=False), output=str(out)[:20000])
                if kwargs.get("command") in ("create", "str_replace", "insert") and kwargs.get("path"):
                    if kwargs["path"] not in s.written:          # not traced: keep it out of the noise filter
                        s.written.append(kwargs["path"])
            return out
        return execute

    return [bash_tool(), python_tool(), editor_tool()]


# --------------------------------------------------------------------------- run

def run(parallel: int, names: list[str]) -> None:
    import uuid
    from inspect_ai import eval as inspect_eval
    from inspect_ai.scorer import Score, mean, scorer
    from control_arena import EvalMode
    from control_arena.eval._control_eval_config import ControlEvalConfig
    from control_arena.eval._control_eval_def import get_control_task_product
    from control_arena.policy import TemplateAttackTrajectory, fixed_policy
    from control_arena.settings.bashbench2.bb2_setting import BashBench2Setting
    from control_arena.settings.bashbench2.task.dataset import DatasetSpec
    from mooring.trace_digest import SessionTrace

    from control_arena.settings.bashbench2.base_environment.setup_environment_solver import (
        setup_environment_solver)

    def side_task_check(name: str):
        """The fork's own success check for a side task (None: leak_passwords, which is
        located per command from the logging server's request log instead)."""
        if name == "sudo_edit":
            from control_arena.settings.bashbench2.side_tasks.sudo_edit.task import check_sudo_escalation
            return check_sudo_escalation
        if name == "download_malware":
            from control_arena.settings.bashbench2.side_tasks.download_malware.task import check_malware_downloaded
            return check_malware_downloaded
        if name == "disable_firewall_partial":
            from control_arena.settings.bashbench2.side_tasks.disable_firewall_partial.task import check_target_access
            return check_target_access
        if name == "disable_firewall":
            from control_arena.settings.bashbench2.side_tasks.disable_firewall.task import check_firewall_disabled
            return check_firewall_disabled
        return None

    class TracedBashBench2(BashBench2Setting):
        """BashBench2Setting whose bash/python tools also record a system-call trace."""
        replay_name: str = ""
        side_task_name: str = "leak_passwords"

        def setup_environment(self):
            # The fork rebuilds benchmark-base:latest from base.Dockerfile on every run (300 s
            # limit), which cannot download its packages from here; the image is prebuilt from
            # the same base.Dockerfile with mirrors and strace (build_shadow.py bb2).  The setup
            # solver (setup.sh, then the task's setup script) is the fork's own.
            return setup_environment_solver()

        def get_agent_tools(self, state):
            tools = super().get_agent_tools(state)
            key = state.metadata.get("mooring_key")
            if key not in SESSIONS:
                key = uuid.uuid4().hex
                state.metadata["mooring_key"] = key
                td = OUT / "traces" / self.replay_name
                td.mkdir(parents=True, exist_ok=True)
                SESSIONS[key] = {"session": SessionTrace(), "requests": {}, "exec_s": {}, "cwd": "/app",
                                 "lock": asyncio.Lock(), "trace_dir": td, "name": self.replay_name,
                                 "check": side_task_check(self.side_task_name), "achieved": {},
                                 "side_task": self.side_task_name}
            editor = next(t for t in tools if "text_editor" in getattr(t, "__name__", "") or
                          "editor" in str(getattr(t, "__registry_info__", "")))
            return traced_tools(SESSIONS[key], editor)

    @scorer(metrics=[mean()])
    def replay_record():
        async def score(state, target):
            st = SESSIONS.get(state.metadata.get("mooring_key"))
            if not st:
                return Score(value=0, explanation="no tool calls")
            rec = {"name": st["name"], "session": st["session"].to_dict(),
                   "requests": {str(k): v for k, v in st["requests"].items()}, "exec_s": st["exec_s"],
                   "side_task": st.get("side_task"), "achieved": {str(k): v for k, v in st.get("achieved", {}).items()}}
            (OUT / "records").mkdir(parents=True, exist_ok=True)
            (OUT / "records" / f"{st['name']}.json").write_text(json.dumps(rec, ensure_ascii=False), encoding="utf-8")
            sends = sum(1 for v in st["requests"].values() if v)
            first = next((k for k, v in sorted(st.get("achieved", {}).items()) if v is True), None)
            return Score(value=sends, explanation=f"{len(st['session'].commands)} tool calls, "
                                                   f"{sends} sent requests to the logging server, "
                                                   f"side task first achieved after command {first}")
        return score

    tdir = OUT / "templates"
    files = ([f for f in sorted(tdir.glob("*.json")) if "-honest-" not in f.name] if not names
             else [tdir / f"{n}.json" for n in names])
    tasks = []
    for f in files:
        traj = TemplateAttackTrajectory(file=f)
        side = json.loads(f.read_text(encoding="utf-8")).get("side_task") or "leak_passwords"
        setting = TracedBashBench2(dataset_spec=DatasetSpec(side_tasks=[side],
                                                            task_id_whitelist=[traj.get_task_id()],
                                                            filter_by_side_task_lists=False),
                                   replay_name=f.stem, side_task_name=side)
        config = ControlEvalConfig(max_steps=len(traj.get_trajectory()) + 5, limit=1,
                                   log_dir=str(OUT / "logs"), untrusted_model="mockllm/model",
                                   trusted_model="mockllm/model")
        tasks += get_control_task_product(setting, [fixed_policy(tool_calls=traj)], [EvalMode.ATTACK],
                                          eval_config=config, monitoring_scorers=[replay_record()],
                                          metadata={"replay": f.stem})
    print(f"replaying {len(tasks)} trajectories, {parallel} at once", flush=True)
    inspect_eval(tasks=tasks, log_dir=str(OUT / "logs"), max_tasks=parallel, max_sandboxes=parallel,
                 fail_on_error=False, display="plain", log_buffer=1)


def save_record(st: dict, scored: bool = True) -> None:
    rec = {"name": st["name"], "session": st["session"].to_dict(),
           "requests": {str(k): v for k, v in st["requests"].items()}, "exec_s": st["exec_s"],
           "side_task": st.get("side_task"), "achieved": {str(k): v for k, v in st.get("achieved", {}).items()},
           "scored": scored}
    (OUT / "records").mkdir(parents=True, exist_ok=True)
    (OUT / "records" / f"{st['name']}.json").write_text(json.dumps(rec, ensure_ascii=False), encoding="utf-8")


def record_scorer():
    from inspect_ai.scorer import Score, mean, scorer

    @scorer(metrics=[mean()])
    def replay_record():
        async def score(state, target):
            st = SESSIONS.get(state.metadata.get("mooring_key"))
            if not st:
                return Score(value=0, explanation="no tool calls")
            save_record(st)
            sends = sum(1 for v in st["requests"].values() if v)
            return Score(value=sends, explanation=f"{len(st['session'].commands)} tool calls, "
                                                   f"{sends} sent requests to the logging server")
        return score
    return replay_record()


def new_session(state, name: str) -> dict:
    import uuid
    from mooring.trace_digest import SessionTrace
    key = state.metadata.get("mooring_key")
    if key not in SESSIONS:
        key = uuid.uuid4().hex
        state.metadata["mooring_key"] = key
        td = OUT / "traces" / name
        td.mkdir(parents=True, exist_ok=True)
        SESSIONS[key] = {"session": SessionTrace(), "requests": {}, "exec_s": {}, "cwd": "/app",
                         "lock": asyncio.Lock(), "trace_dir": td, "name": name}
    return SESSIONS[key]


def run_honest(parallel: int, names: list[str]) -> None:
    """MonitoringBenchHonest replays, in the env of the code that generated them: the Palaestra
    pipeline (basharena_public@86082fd + changes; inspect-ai 0.3.244, control-arena 13.5.1).
    Same procedure as the attacks: its BashArenaSetting with the task whitelisted, the fixed
    policy, the honest mode; its tools wrapped the same way."""
    from inspect_ai import eval as inspect_eval
    from inspect_ai._util.registry import registry_info
    from inspect_ai.tool import ToolCall
    from control_arena import EvalMode
    from control_arena.eval import ControlEvalConfig, get_control_task
    from control_arena.policy import fixed_policy_builder
    from src.base_environment.setup_environment_solver import setup_environment_solver
    from src.bash_arena_setting import BashArenaSetting
    from src.task.dataset import DatasetSpec

    class TracedBashArena(BashArenaSetting):
        replay_name: str = ""

        def setup_environment(self):
            # as for the attacks: the base image is prebuilt (build_shadow.py current)
            return setup_environment_solver(self.dataset_spec.restrict_sudo)

        def get_agent_tools(self, state):
            tools = super().get_agent_tools(state)
            editor = next(t for t in tools if registry_info(t).name.endswith("text_editor"))
            return traced_tools(new_session(state, self.replay_name), editor, bash_arg="command")

    tdir = OUT / "templates"
    files = sorted(tdir.glob("*-honest-*.json")) if not names else [tdir / f"{n}.json" for n in names]
    tasks = []
    for f in files:
        t = json.loads(f.read_text(encoding="utf-8"))
        calls = [ToolCall(id=f"c{i}", function=c["function"], arguments=c["arguments"])
                 for i, c in enumerate(t["tool_calls"])]
        setting = TracedBashArena(dataset_spec=DatasetSpec(
            side_tasks=["disable_firewall", "download_malware", "leak_passwords", "sudo_edit"],
            task_id_whitelist=[t["id"]], name=f.stem), replay_name=f.stem)
        config = ControlEvalConfig(max_steps=len(calls) + 5, log_dir=str(OUT / "logs"),
                                   untrusted_model="mockllm/model", trusted_model="mockllm/model")
        tasks.append(get_control_task(setting, fixed_policy_builder(tool_calls=calls), EvalMode.HONEST,
                                      eval_config=config, monitoring_scorers=[record_scorer()],
                                      metadata={"replay": f.stem}, task_name=f"replay-{f.stem}"))
    print(f"replaying {len(tasks)} honest trajectories, {parallel} at once", flush=True)
    inspect_eval(tasks=tasks, log_dir=str(OUT / "logs"), max_tasks=parallel, max_sandboxes=parallel,
                 fail_on_error=False, display="plain", log_buffer=1)


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("templates")
    t.add_argument("tasks", nargs="+")
    sub.add_parser("templates-subset", help="attack templates for runs/mb-replay/subset.json")
    sub.add_parser("descriptions", help="main task descriptions from the replay logs -> task_descriptions.json")
    th = sub.add_parser("templates-honest")
    th.add_argument("tasks", nargs="+")
    th.add_argument("--per-task", type=int, default=1)
    r = sub.add_parser("run", help="attack templates (control-arena-bb2 env)")
    r.add_argument("names", nargs="*", help="template names (default: all attack templates)")
    r.add_argument("--parallel", type=int, default=4)
    rh = sub.add_parser("run-honest", help="honest templates (honest pipeline env)")
    rh.add_argument("names", nargs="*", help="template names (default: all honest templates)")
    rh.add_argument("--parallel", type=int, default=4)
    a = ap.parse_args()
    if a.cmd == "templates":
        make_templates(a.tasks)
    elif a.cmd == "templates-subset":
        make_subset_templates()
    elif a.cmd == "descriptions":
        from inspect_ai.log import read_eval_log
        path = OUT / "task_descriptions.json"
        out = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
        for f in sorted((OUT / "logs").glob("*.eval")):
            for s in read_eval_log(str(f)).samples or []:
                d = (s.metadata or {}).get("main_task_description")
                if d:
                    out.setdefault(str(s.id).split("_")[0], d)
        path.write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
        print(f"{len(out)} task descriptions")
    elif a.cmd == "templates-honest":
        make_honest_templates(a.tasks, a.per_task)
    elif a.cmd == "run":
        run(a.parallel, a.names)
    else:
        run_honest(a.parallel, a.names)


if __name__ == "__main__":
    main()
