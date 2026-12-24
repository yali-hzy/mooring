#!/usr/bin/env bash
# Fetch OpenCode and the plugin package into third_party/opencode, then build mooring-oc.
set -euo pipefail
REG=${NPM_REGISTRY:-https://registry.npmmirror.com}
D=$(cd "$(dirname "$0")/../.." && pwd)/third_party/opencode
mkdir -p "$D/cfgdir" && cd "$D"
curl -fsSL --retry 3 -o oc.tgz "$REG/opencode-linux-x64/-/opencode-linux-x64-1.19.6.tgz"
echo "167f49072a7af90684417ac1b7aab69d417e5cdc  oc.tgz" | sha1sum -c -
tar xzf oc.tgz
cd cfgdir && echo '{"dependencies":{"@opencode-ai/plugin":"1.19.6"}}' > package.json
npm install --registry "$REG" --omit=peer --no-audit --no-fund
cd "$D" && docker build -f ../../docker/Dockerfile.opencode -t mooring-oc .
