#!/bin/bash

set -u

source "$HOME/mini-siem/etc/siem.conf"

mkdir -p "$SIEM_HOME/mini-siem/run" "$SIEM_HOME/mini-siem/data" "$SIEM_HOME/mini-siem/logs"

FIFO="$SIEM_HOME/run/events.fifo"

[[ -p $FIFO ]] || mkfifo "$FIFO"

echo "$(date '+%F %T') collector listening on port $SIEM_PORT" >>"$SIEM_HOME/mini-siem/logs/siem.log"

exec socat TCP-LISTEN:"$SIEM_PORT",fork,reuseaddr EXEC:"$SIEM_HOME/mini-siem/bin/ingest.sh"
