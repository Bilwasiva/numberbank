#!/usr/bin/env bash
set -euo pipefail

# 60-Second Live Terminal Demo for NumberBank (suitable for asciinema / video capture)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

export PYTHONPATH="${REPO_ROOT}/src:${PYTHONPATH:-}"
python3 -m numberbank demo --pace "${1:-1.5}"
