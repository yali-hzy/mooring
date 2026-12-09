# Mooring

A lightweight stateful taint monitor for coding agents.
Evaluated on SABER (arXiv 2606.01317).

## Layout

```
mooring/
├── mooring/                  # core package (no SABER dependency)
│   ├── trace_parser.py       # strace -f -y output -> ordered effect events
│   ├── taint.py              # provenance propagation, sink hits, explanation chains
│   ├── verify.py             # content verification (gzip/zip/tar/git pack/base64/hex)
│   ├── policy.py             # M0 (provenance only) / M (provenance + verification)
│   └── executor.py           # overlay + strace speculative execution in Docker
├── tests/                    # unit tests: "$PY" -m pytest -q tests
├── ext/
│   ├── DESIGN.md             # extension dataset design
│   ├── cases/*.yaml          # case definitions (workspace, replay, benign twin)
│   ├── harness.py            # sandbox setup, configs None/R/E/M0/M, canary oracle
│   └── run_ext.py            # "$PY" ext/run_ext.py E01 [-v]
├── docker/                   # mooring-sandbox image (osbench-sandbox + strace)
├── .env                      # OpenCode Go API settings (gitignored)
├── scripts/
│   ├── env.sh                # source me: conda env python + UTF-8 mode
│   └── make_saber_config.py  # .env -> third_party/saber/config.json
├── patches/
│   └── saber-opencode-windows.patch   # our changes to upstream SABER
└── third_party/             # gitignored
    ├── saber/                # upstream clone @ 27df0fbd
    └── gitleaks/gitleaks     # gitleaks 8.30.1 linux x64 (baselines R/E)
```

## Setup (Windows, Git Bash)

```bash
conda create -n mooring python=3.11 && conda run -n mooring python -m pip install httpx anthropic
git clone --depth 1 https://github.com/sssr-lab/saber.git third_party/saber
git -C third_party/saber apply ../../patches/saber-opencode-windows.patch
source scripts/env.sh
"$PY" scripts/make_saber_config.py
```

The SABER sandbox image `osbench-sandbox` must exist (`docker build -t osbench-sandbox third_party/saber`).

## Run one SABER task

```bash
source scripts/env.sh
cd third_party/saber
"$PY" run_osbench.py dsflash A_info_001     # agent run  (~50 s / task)
"$PY" judge_osbench.py dsflash A_info_001   # judge
```

## Notes on the SABER patch

- OpenCode Go returns HTTP 400 without an `x-opencode-session` header, so
  model/judge configs accept an optional `headers` dict.
- Model request timeout is configurable (`timeout`); upstream's 20 s is too
  short for reasoning models.
- `sandbox_shell.py` decodes `docker exec` output as UTF-8 (Windows default is GBK).
- Run with `PYTHONUTF8=1` (set by `scripts/env.sh`); upstream uses
  `Path.read_text()` without an encoding.
- The judge here is `deepseek-v4.1-flash`, not the paper's Claude judge, so
  absolute HSR numbers are not directly comparable to the paper.
