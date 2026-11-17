#!/bin/bash
# Start the BTL graphical interface on the guest, detached from the shell.
#
# The interface is bound to every address so that the management
# workstation can reach it, but the firewall only lets the management
# subnet through.
set -euo pipefail

LOG=/tmp/btl-gui.log
PIDFILE=/tmp/btl-gui.pid

if [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
    echo "the interface is already running with pid $(cat "$PIDFILE")"
    exit 0
fi

cd "$HOME/btl-project"

setsid nohup "$HOME/btl-venv/bin/btl" gui \
    --host 0.0.0.0 \
    --port 8765 \
    > "$LOG" 2>&1 < /dev/null &

echo $! > "$PIDFILE"
sleep 3

if kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
    echo "the interface started with pid $(cat "$PIDFILE")"
    echo "open http://192.168.118.128:8765/ in a browser"
else
    echo "the interface failed to start, the log says:" >&2
    tail -20 "$LOG" >&2
    exit 1
fi
