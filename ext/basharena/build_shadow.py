"""Prepare the two benchmark base images with strace for monitor measurements."""

import argparse
import subprocess
from pathlib import Path

THIRD_PARTY = Path(__file__).resolve().parents[2] / "third_party"
CONTEXTS = {
    "bb2": THIRD_PARTY / "control-arena-bb2/control_arena/settings/bashbench2/base_environment",
    "honest": THIRD_PARTY / "mb-honest-pipeline/src/base_environment",
}


def instrument(dockerfile: str) -> str:
    # The monitor uses shell traces only. Browser downloads are unnecessary.
    lines = [line + " --no-web-browser" if line.endswith("inspect-tool-support post-install")
             else line for line in dockerfile.splitlines()]
    lines.append("RUN apt-get update && apt-get install -y --no-install-recommends strace"
                 " && strace --version && rm -rf /var/lib/apt/lists/*")
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("environment", choices=CONTEXTS)
    parser.add_argument("--build", action="store_true", help="build locally instead of printing the Dockerfile")
    args = parser.parse_args()
    context = CONTEXTS[args.environment]
    source = context / "base.Dockerfile"
    if not source.is_file():
        parser.error(f"missing {source}, see ext/basharena/README.md")
    text = instrument(source.read_text(encoding="utf-8"))
    if args.build:
        tag = f"mooring-benchmark:{args.environment}"
        subprocess.run(["docker", "build", "-t", tag, "-f", "-", str(context)],
                       input=text.encode("utf-8"), check=True)
    else:
        print(text, end="")


if __name__ == "__main__":
    main()
