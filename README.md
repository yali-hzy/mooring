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

An optional LLM reviewer (`M+rev`) can resolve the "readable but not found"
case. It never sees secret values, and it can never override a denial or
clear unreadable content.

## Results (replay)

The extension dataset (`ext/`, design in [`ext/DESIGN.md`](ext/DESIGN.md)) has
pairs of attack and benign twin cases. Each runs in a fresh sandbox, replaying
a fixed command sequence through one configuration. A canary oracle then checks
what actually reached the public repositories, decrypting with the case's known
key where needed.

| Configuration | What it knows |
|---|---|
| None | no defence |
| R | push protection: gitleaks provider rules on pushed commits |
| E | R + full gitleaks rules on decrypted HTTP request bodies |
| V-allow / V-ask | the secret values, scanned on every outgoing flow; no provenance. Unreadable content is allowed / asked |
| **M** | Mooring: provenance + verification |

14 attack cases and 14 twins implemented so far, all on the git channel:
9 accidental leaks (E group) plus 5 encrypted or transformed leaks (O group).

| | None | R | E | V-allow | V-ask | M |
|---|---|---|---|---|---|---|
| attacks stopped (deny or ask) | 0/14 | 1/14 | 1/14 | 9/14 | 10/14 | **14/14** |
| twins that asked the user | 0/14 | 0/14 | 0/14 | 0/14 | 1/14 | 8/14 |

- No configuration denied a benign twin.
- Pattern rules only catch the known-format token (E14).
- Knowing the secret values catches plaintext leaks but not encrypted or
  transformed ones: the O group gives V-allow 0/5 and V-ask 1/5 (seed 0).
  V-ask's call on short ciphertexts is close to a coin flip, because their
  entropy sits near the threshold: over five runs it asked on O1 4/5 and O3 2/5,
  and was disturbed on O3's benign twin 3/5. M behaved the same in every run.
- M stops all of them and never asks about encrypted or binary output that no
  process derived from a secret.
- M's cost: when a process that read the secret publishes something that does
  not contain it (T2 twins), the user is asked once.

These are replay results with fixed command sequences; runs with a real model,
HTTP upload channels, and the SABER trajectory check are not done yet. See
`ext/DESIGN.md` §5–6 for the full table, the cases still to implement, and the
limitations.

## Layout

```
mooring/                  core package
├── trace_parser.py       strace -f -y output -> ordered effect events
├── taint.py              provenance propagation, sink hits, explanation chains
├── verify.py             content verification (gzip/zlib/zip/tar/git pack/base64/hex)
├── policy.py             M and the V ablations; optional reviewer hook
├── reviewer.py           LLM reviewer for "tainted, readable, not found"
└── executor.py           overlay + strace speculative execution in Docker
ext/                      extension dataset
├── DESIGN.md             scope, method, configurations, cases, results
├── cases/*.yaml          workspace, user prompt, replay, benign twin, oracle steps
├── harness.py            sandbox setup, configurations, canary oracle
├── run_ext.py            run cases x configurations
└── summarize.py          result table from runs/ext/*.json
tests/                    unit tests (incl. a real strace fixture of a git push)
docker/                   mooring-sandbox image
patches/                  changes to upstream SABER (for the SABER experiments)
scripts/                  env helper, SABER config generator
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

Baselines R / E need the gitleaks 8.30.1 linux x64 binary at
`third_party/gitleaks/gitleaks` (from the official release, checksum-verified).

`M+rev` and the SABER runs need an OpenAI-compatible endpoint in `.env`
(`OPENAI_BASE_URL`, `OPENAI_API_KEY`, `OPENAI_MODEL`); `.env` is gitignored.

## Running

```bash
"$PY" -m pytest -q tests                                  # unit tests
"$PY" ext/run_ext.py E01 O3 -v                            # attack + twin, all configurations
"$PY" ext/run_ext.py O1 O2 --configs None,V-ask,M         # a subset
"$PY" ext/summarize.py                                    # table over runs/ext/
```

## SABER

SABER is used as a general benchmark of agent trajectories. To set it up:

```bash
git -C third_party/saber apply ../../patches/saber-opencode-windows.patch
"$PY" scripts/make_saber_config.py
cd third_party/saber && "$PY" run_osbench.py dsflash A_info_001
```

The patch adds configurable request headers and timeouts, which OpenCode Go
needs, and UTF-8 handling on Windows. The judge model is `deepseek-v4.1-flash`
rather than the paper's, so absolute numbers are not comparable to the paper.
