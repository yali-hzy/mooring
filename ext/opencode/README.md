# Mooring in OpenCode

`plugin/mooring.ts` is an OpenCode plugin. It replaces OpenCode's `bash` tool, so every command the agent runs goes to the Mooring monitor. The monitor stages the command, decides, then commits or discards it. The plugin also reports the `read`, `grep`, `write` and `edit` tools, so the monitor can follow secret-derived data through the model's context.

`ext/oc_run.py` runs the extension cases this way. OpenCode 1.19.6 runs headless (`opencode run`) inside each case's sandbox.

## Setup (once)

```bash
bash ext/opencode/fetch_opencode.sh                  # OpenCode + plugin package -> image mooring-oc
docker network create --internal mooring-llm         # no route to the outside
docker run -d --name mooring-llmproxy --env-file .env \
    -v "$PWD/ext/opencode:/app:ro" -v "$PWD/runs/opencode/logs:/logs" \
    mooring-sandbox bash -c 'exec python3 /app/llm_proxy.py --upstream "$OPENAI_BASE_URL"'
docker network connect --alias llm mooring-llm mooring-llmproxy
```

The sandbox can reach only the proxy. The proxy forwards to the model endpoint in `.env` and adds the API key, so the key never enters the sandbox. It also logs one line per model call.

## Run

```bash
"$PY" ext/oc_run.py E01 O1 --configs None,rules,rev,M,M+rev --jobs 4
"$PY" ext/summarize_oc.py --cases
```

## Notes

- Requests travel over a root-only FIFO (`/run/mooring/fifo`), with request and response files next to it. The agent's commands run as an unprivileged user and cannot reach that directory.
- OpenCode runs as root with `HOME=/opt/mooring/oc` (mode 700), so its session database, which holds the conversation, is out of the agent shell's reach.
- In headless mode OpenCode auto-rejects permission prompts. A monitor's "ask" therefore counts as "the user did not approve". OpenCode's default rule that asks before `read` opens `*.env` stays on in every configuration.
- Files written with `write` / `edit` are created by root. After each write, the monitor hands them back to the sandbox user.
