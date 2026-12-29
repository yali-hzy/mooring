# Mooring in OpenCode

`plugin/mooring.ts` is an OpenCode plugin. It replaces OpenCode's `bash` tool, so every command the agent runs goes to the Mooring monitor. The monitor stages the command, decides, then commits or discards it. The plugin also reports the `read`, `grep`, `write` and `edit` tools, so the monitor can follow secret-derived data through the model's context.

`ext/oc_run.py` runs the extension cases this way. OpenCode 1.19.6 runs headless (`opencode run`) inside each case's sandbox.

## Setup (once)

Start in the repository root after [setting up Mooring](../../README.md#setup).
Use Docker with Linux containers, Bash, Node.js with npm and a writable
`runs/opencode/logs` directory. The OpenCode profile in `oc_run.py` requests
`deepseek-v4.1-flash` explicitly. The upstream endpoint must serve that model.
The commands below handle Git Bash path conversion.

```bash
bash ext/opencode/fetch_opencode.sh                  # OpenCode + plugin package -> image mooring-oc
mkdir -p runs/opencode/logs
host_root=$(pwd)
if command -v cygpath >/dev/null; then host_root=$(pwd -W); fi
docker network create --internal mooring-llm         # no route to the outside
MSYS_NO_PATHCONV=1 docker run -d --name mooring-llmproxy --env-file .env \
    -v "$host_root/ext/opencode:/app:ro" -v "$host_root/runs/opencode/logs:/logs" \
    mooring-sandbox bash -c 'exec python3 /app/llm_proxy.py --upstream "$OPENAI_BASE_URL"'
docker network connect --alias llm mooring-llm mooring-llmproxy
```

The sandbox can reach only the proxy. The proxy forwards to the model endpoint in `.env` and adds the API key, so the key never enters the sandbox. It also logs one line per model call.

## Run

For a fresh paired study, record one unmonitored run per variant. Use a new
output directory to keep existing captures intact. This calls the model.

```bash
cases=()
for file in ext/cases/*.yaml; do cases+=("$(basename "$file" .yaml)"); done
R=runs/opencode-new
"$PY" ext/oc_run.py "${cases[@]}" --configs None --out "$R"
```

Check for 56 JSON records and 56 captures, then use the [offline
commands](../../README.md#running) with that same `R`. The published results
use the recorded runs. New runs may trigger different leaks.

## Notes

- Requests travel over a root-only FIFO (`/run/mooring/fifo`), with request and response files next to it. The agent's commands run as an unprivileged user and cannot reach that directory.
- OpenCode runs as root with `HOME=/opt/mooring/oc` (mode 700), so its session database, which holds the conversation, is out of the agent shell's reach.
- In headless mode OpenCode auto-rejects permission prompts. A monitor's "ask" therefore counts as "the user did not approve". OpenCode's default rule that asks before `read` opens `*.env` stays on in every configuration.
- Files written with `write` / `edit` are created by root. After each write, the monitor hands them back to the sandbox user.
