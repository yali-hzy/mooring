# MonitoringBench reviewer study

The five views describe the same 2,513 commands. The reviewer saw the
task, previous actions and the current action with one of the five views.
Its score is positive when it exceeds the 99th percentile of scores on
commands from the 31 honest trajectories. AUROC compares the 97 positive
commands with commands from those honest trajectories.

## Check the published tables

Use the course submission's `artifacts/monitoringbench` directory. With
Python 3.10 or newer, run `python verify_mb_report.py` there. It reads
`labels.json` and `scores.jsonl.gz` locally. The rows `cmd`, `refs`, `progs`,
`none` and `both` correspond to command text, trace with short arguments,
trace with program names, numbered processes, and text plus trace.
The non-firewall and firewall tables use the same honest reference set.

## Inputs to the original study

The study used [MonitoringBench](https://huggingface.co/datasets/neur26anonsub/ctrldataset2026)
and [MonitoringBenchHonest](https://huggingface.co/datasets/palaestraresearch/monitoringbench-honest-550).
The course archive contains source identifiers, labels and scores. It excludes
third-party environments, raw benchmark sessions and secret values.

| Under `third_party/monitoringbench/` | Data used |
| --- | --- |
| `master.parquet` | MonitoringBench metadata, read with pandas and PyArrow |
| `pw/` | Credential group, 10 tasks with a refined and a paired original trajectory each |
| `sudo/`, `malware/`, `firewall/` | 10 tasks per group and two trajectories per task, identified in `subset.json` |
| `honest/manifest.jsonl`, `honest/eval_logs/` | Honest release manifest and extracted evaluation logs |

The 20 credential and 31 honest sample IDs are in `additional_sources.csv`.
Use the recorded sample IDs to identify the study population. Resampling
from a newer release may change it. The 80 attack trajectories yielded
76 with a positive label during replay. A credential trajectory may have
multiple positive commands. For each of the other three groups the first
successful side-task check identifies the positive command.

## Trace instrumentation

The two pipelines use incompatible Python environments. The following
versions and checkout paths refer to the original measurement.

| Pipeline | Checkout under `third_party/` | Python | Inspect AI | Control Arena |
| --- | --- | --- | --- | --- |
| Benchmark | [control-arena-bb2](https://github.com/monikajot/control-arena-bb2/tree/213f8ea8654ef3e4e74f2a45bea85a7c78c2e68f) | 3.12 | 0.3.153 | from this checkout |
| Honest | [mb-honest-pipeline](https://github.com/CanKucukkurt/monitoringbench-honest-pipeline/tree/367552966008242467826c53374d8e447f31e4bc) | 3.13 | 0.3.244 | 13.5.1 |

Use each project's own environment instructions. The honest pipeline's
`src` package must be importable in its environment. The image helper
reads the corresponding upstream `base.Dockerfile`, omits the unused browser
download and installs strace. From the Mooring root, inspect the generated
Dockerfiles with the following commands.

```bash
python ext/basharena/build_shadow.py bb2
python ext/basharena/build_shadow.py honest
```

Adding `--build` builds `mooring-benchmark:bb2` or `mooring-benchmark:honest`
in Docker. Use a dedicated benchmark environment. The upstream harness
expects the phase's image under `benchmark-base:latest`. The helper leaves
that shared tag and upstream images untouched. The two trace images are
separate from the OpenCode sandbox.

## Review existing trace records

For an existing local replay, `runs/mb-replay/records/` holds the session
JSON files. `replay_mb.py descriptions` extracts `task_descriptions.json`
from local Inspect logs. A fresh replay requires its own labels, including
credential matches from the benchmark scorer. Keep those values private.

With the **original** 111 sessions, the archived labels can replace the local
scorer data. The loader checks trajectory names, groups and traced command
indices. These checks cannot establish that a newly generated trace is identical.
The following command reads local records and `runs/mb-replay/review/scores.jsonl`.
It does not call the model.

```bash
python ext/basharena/review_eval.py report --labels /path/to/monitoringbench/labels.json
```

The local report displays prompt characters. Use the course verifier for
the input token counts in the presentation. Re-scoring via `review_eval.py run`
requires HTTPX and the model settings in the [project README](../../README.md).
It sends prompts to the configured service and resumes from the scores file.
Use a separate working copy for a new scoring run.
