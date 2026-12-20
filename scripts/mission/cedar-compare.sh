#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
CEDAR_PYTHON=/home/catcado/.cache/scopelock-cedar/venv/bin/python
if [[ ! -x "$CEDAR_PYTHON" ]]; then
  echo "Cedar comparison requires $CEDAR_PYTHON with cedarpy 4.12.2" >&2
  exit 1
fi
export GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off
exec "$CEDAR_PYTHON" -B "$SCRIPT_DIR/../../eval/cedar/cedar_compare.py" "$@"
