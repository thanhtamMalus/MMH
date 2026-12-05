#!/usr/bin/env bash

export PATH="/mingw64/bin:/usr/bin:$PATH"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ ! -f "$SCRIPT_DIR/cpc.sh" ]]; then
    echo "Error: cpc.sh not found."
    exit 1
fi

exec bash "$SCRIPT_DIR/cpc.sh" "$@"