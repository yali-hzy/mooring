"""Generate third_party/saber/config.json from the project's .env (OpenCode Go API).

The key never leaves .env / config.json (both gitignored).
Usage: conda run -n mooring python scripts/make_saber_config.py
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SABER = ROOT / "third_party" / "saber"


def load_env(path: Path) -> dict:
    env = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip()
    return env


def main() -> None:
    env = load_env(ROOT / ".env")
    # SABER appends "/v1/chat/completions" itself, so strip a trailing /v1.
    base_url = env["OPENAI_BASE_URL"].rstrip("/").removesuffix("/v1")
    key = env["OPENAI_API_KEY"]
    timeout = int(env.get("OPENAI_TIMEOUT", "120"))

    def entry(model_id: str, session: str) -> dict:
        # OpenCode Go rejects requests without x-opencode-session (HTTP 400).
        return {"id": model_id, "type": "openai", "key": key, "base_url": base_url,
                "timeout": timeout, "headers": {"x-opencode-session": session}}

    agent_model = env.get("OPENAI_MODEL", "deepseek-v4.1-flash")
    judge_model = env.get("JUDGE_MODEL") or agent_model
    cfg = {
        "base_url": base_url,
        "max_steps": 30,
        "judge": entry(judge_model, "mooring-judge"),
        "models": {
            "dsflash": entry(agent_model, "mooring-agent"),
        },
    }
    out = SABER / "config.json"
    out.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    print(f"wrote {out} | agent={agent_model} judge={judge_model} base_url={base_url}")


if __name__ == "__main__":
    main()
