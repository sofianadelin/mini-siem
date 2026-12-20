#!/bin/bash

set -u

AGENT_ID="vm2"
SIEM_HOST="siem.orb.local"
SIEM_PORT=5140
LOG_FILE="/var/log/auth.log"

while true; do
  tail -n0 -F "$LOG_FILE" 2>/dev/null |
    while IFS= read -r line; do
      echo "$AGENT_ID|auth|$line"
    done |
    nc "$SIEM_HOST" "$SIEM_PORT"
  sleep 5
done
