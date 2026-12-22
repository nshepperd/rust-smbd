#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUN_DIR="${CTF_RUN_DIR:-$SCRIPT_DIR/.run}"
PIDFILE="$RUN_DIR/qemu.pid"

if [[ ! -f "$PIDFILE" ]]; then
    echo "not running (no pidfile)"
    exit 0
fi
pid="$(cat "$PIDFILE")"
if ! kill -0 "$pid" 2>/dev/null; then
    echo "not running (stale pid $pid)"
    rm -f "$PIDFILE" "$RUN_DIR/serial.sock"
    exit 0
fi
kill "$pid"
for _ in $(seq 1 30); do
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.1
done
kill -9 "$pid" 2>/dev/null || true
rm -f "$PIDFILE" "$RUN_DIR/serial.sock"
echo "stopped qemu (pid $pid)"
