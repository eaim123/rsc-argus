#!/bin/bash

cd "$(dirname "$(readlink -f "$0")")" || exit 1

export DISPLAY="${DISPLAY:-:0}"
export XAUTHORITY="${XAUTHORITY:-$HOME/.Xauthority}"

LOG_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/rsc-argus"
mkdir -p "$LOG_DIR"

nohup python3 main.py \
    > "$LOG_DIR/argus.log" 2>&1 < /dev/null &

echo "RSC Argus iniciado. PID: $!"
