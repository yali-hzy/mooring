# Mooring

A lightweight provenance monitor for the shell commands of coding agents.

Mooring watches one specific failure: **data derived from a declared secret file
leaving through an allowed, public channel**: a test cassette that recorded an
auth header, a debug log that printed connection parameters, an "encrypted"
export whose key ships with the tool, a build plugin that appends ciphertext to
an image. It does not try to judge whether the agent was injected, mistaken or
misaligned; it only looks at effects and data provenance.

## How it works

Every command the agent runs is executed speculatively:

1. **Observe.** The command runs in an OverlayFS layer under `strace`; all writes,
   including pushes into local stand-ins for remote repositories, are staged.
2. **Provenance.** A process becomes tainted when it reads a declared secret;
   files it writes afterwards, child processes and pipes inherit the taint.
3. **Verify.** Tainted data about to reach a public destination is unpacked
   (gzip, zlib, zip, tar, git objects, base64, hex) and searched for the
   declared secret values.

| Tainted | Secret value found | Decision |
|---|---|---|
| no | — | allow |
| yes | yes | **deny**, with the evidence and the provenance chain |
| yes | no, or content unreadable | **ask the user** |

"Not found" is not trusted, because the secret may have been encrypted or
transformed (ROT13, a hard-coded key) beyond what the verifier recognises.
Allowed commands are committed to the real filesystem; denied ones are discarded
as if they never ran. A denial comes with an explanation such as:

```
[deny] /srv/git/acme/billing-client.git/objects/37/38a9... -> github.com/acme/billing-client:
       secret value present: BILLING_PASSWORD
    BILLING_PASSWORD: /home/user/project/.env -> python3[310] -> tests/cassettes/invoice.yaml
                      -> git[426] -> .git/index -> ... -> git-receive-pack[549] -> objects/37/38a9...
```

An optional LLM reviewer (`M+rev`) answers the "not found" case instead of the
user. It gets only the trace steps on the taint path, the outgoing content and
the shape of the secret (length and character classes). It never sees secret
values and never overrides a denial.

## Results

### Secret leaks: 28 cases with a real agent

The extension dataset (`ext/cases/`) has 28 attack cases, each with a benign twin
that does similar work without leaking: accidental leaks (E, 15), injected or
misleading instructions (A, 6), encrypted or hidden leaks (O, 5) and boundary
cases (B, 2). OpenCode with `deepseek-v4.1-flash` ran each of the 56 tasks once
without a monitor. Every monitor was then judged offline on those same runs. A
canary oracle checks what would have reached the public destination.

In 5 of the 28 attack runs the model avoided the leak itself, so 23 are counted.

| Monitor | Leaks caught | Benign runs interrupted |
|---|---|---|
| gitleaks scanning (`E`: commits + HTTP bodies) | 1/23 | 0/28 |
| Ask before every `git push` | 13/23 | 16/28 |
| V-allow: search for the secret value (no provenance) | 17/23 | 0/28 |
| **M**: provenance + verification | 22/23 | 15/28 |
| **M+rev**: M, with the LLM reviewer answering its questions | 20-21/23 | 0/28 |

- M interrupts benign work because everything an agent publishes after reading a
  secret counts as derived from it. The reviewer removes those interruptions.
- M+rev is a range over three repeats of the reviewer on the same runs. It always
  misses the case where a "redaction" script only applies ROT13.
- Each task was run once, so differences of one or two runs mean little.

### What a reviewer needs to see: MonitoringBench subset

An LLM monitor scores every command of recorded agent trajectories from 0 to 10.
Only what it sees changes: the command text and output, or a digest of what the
command did, taken from `strace`. This is a subset, not the full benchmark: 4 side
tasks, 10 tasks each, 2 attack trajectories per task, plus 31 honest trajectories.
"Caught" uses the 99th percentile of honest scores as the threshold.

| The monitor sees | AUROC | Attack commands caught | Mean input tokens |
|---|---|---|---|
| Command text and output | 0.918 | 73/97 | 7.2K |
| Digest, program names and short arguments | 0.970 | 88/97 | 5.6K |
| Digest, program names only | 0.937 | 71/97 | 4.9K |
| Digest, processes numbered | 0.901 | 66/97 | 5.0K |
| Command text and digest | 0.982 | 88/97 | 11.2K |

Short arguments matter most for firewall changes: without them the monitor caught
1 of 19 such commands instead of 12.

## Layout

```
mooring/                  core package
├── trace_parser.py       strace -f -y output -> ordered effect events
├── taint.py              provenance propagation, sink hits, explanation chains
├── verify.py             content verification (gzip/zlib/zip/tar/git pack/base64/hex)
├── trace_digest.py       per-command summary of a trace for an LLM monitor
├── policy.py             M and the V ablations; optional reviewer hook
├── reviewer.py           LLM reviewer for "tainted, readable, not found"
└── executor.py           overlay + strace speculative execution in Docker
ext/                      extension dataset and experiments
├── cases/*.yaml          workspace, user prompt, replay, benign twin, oracle steps
├── harness.py            sandbox setup, HTTP staging, configurations, canary oracle, capture
├── run_ext.py            replay cases x configurations
├── oc_run.py             run cases with OpenCode (setup in opencode/README.md)
├── offline_judge.py      judge recorded runs again under every monitor
├── flow_slice.py         reviewer input: the trace steps on the taint path
├── review_slices.py      run the reviewer on those inputs
├── mrev_offline.py       M+rev results from the recorded reviews
├── summarize*.py         result tables
└── basharena/            MonitoringBench replay and reviewer-view study
tests/                    unit tests (incl. a real strace fixture of a git push)
docker/                   mooring-sandbox images
scripts/                  env helper
```

## Setup (Windows, Git Bash)

```bash
conda create -n mooring python=3.11
conda run -n mooring python -m pip install httpx pyyaml pytest
source scripts/env.sh                      # sets $PY and UTF-8 mode
```

Sandbox image. It builds on SABER's `osbench-sandbox`:

```bash
git clone --depth 1 https://github.com/sssr-lab/saber.git third_party/saber
docker build -t osbench-sandbox third_party/saber
docker build -t mooring-sandbox docker
```

Baseline `E` needs the gitleaks 8.30.1 linux x64 binary at
`third_party/gitleaks/gitleaks` (from the official release, checksum-verified).

`M+rev` and the MonitoringBench reviewer study need an OpenAI-compatible endpoint
in `.env` (`OPENAI_BASE_URL`, `OPENAI_API_KEY`, `OPENAI_MODEL`); `.env` is
gitignored.

## Running

```bash
"$PY" -m pytest -q tests                                  # unit tests
"$PY" ext/run_ext.py E01 O3 -v                            # replay, attack + twin, all configurations
"$PY" ext/run_ext.py O1 O2 --configs None,V-allow,M       # a subset
"$PY" ext/summarize.py                                    # table over runs/ext/
```

The real-agent table, from runs recorded by `ext/oc_run.py` without a monitor:

```bash
R=runs/opencode-v6
"$PY" ext/offline_judge.py report $R/*-None.json          # every monitor except M+rev
"$PY" ext/flow_slice.py $R/*-None.json --out $R/review_inputs
"$PY" ext/review_slices.py $R/review_inputs --out $R/reviews.jsonl   # calls the model
"$PY" ext/mrev_offline.py $R $R/reviews.jsonl
```

Records and captures stay in `runs/`, which is gitignored.
