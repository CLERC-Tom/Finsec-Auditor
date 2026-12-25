#!/bin/bash
set -e

here="$(cd "$(dirname "$0")" && pwd)"

if [ ! -x "$here/.venv/bin/finsec" ]; then
    python3 -m venv "$here/.venv"
    "$here/.venv/bin/pip" install -q -e "$here"
fi

if [ "$EUID" -ne 0 ]; then
    echo "Warning: not running as root. Checks that need root are reported as unknown."
    echo "For a full audit: sudo ./run_audit.sh"
    echo ""
fi

"$here/.venv/bin/finsec" audit linux "$@"
