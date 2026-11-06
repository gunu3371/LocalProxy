#!/bin/bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
mkdir -p .tools
if [[ ! -x .tools/go/bin/go ]]; then
 archive="$(mktemp -t localproxy-go).tar.gz"
 trap 'rm -f "$archive"' EXIT
 curl -fL https://go.dev/dl/go1.27.3.darwin-arm64.tar.gz -o "$archive"
 echo 'dd3908cf20959d798c1e06ebe5b72213f0505ce01373b40ce3110975a6cd99c2  '"$archive" | shasum -a 256 -c -
 tar -xzf "$archive" -C .tools
fi
python3 scripts/generate-project.py
scripts/build-engine.sh
