#!/bin/bash

set -u

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

mkdir -p "$SIEM_HOME/run" "$SIEM_HOME/data" "$SIEM_HOME/logs"

FIFO="$SIEM_HOME/run/events.fifo"

[[ -p $FIFO ]] || mkfifo "$FIFO"

echo "$(date '+%F %T') collector listening on port $SIEM_PORT" >>"$SIEM_HOME/logs/siem.log"

exec socat TCP-LISTEN:"$SIEM_PORT",fork,reuseaddr EXEC:"$SIEM_HOME/bin/ingest.sh"
