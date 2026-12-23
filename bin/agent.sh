#!/bin/bash

set -u

AGENT_ID="vm2"
SIEM_HOST="siem.orb.local"
SIEM_PORT=5140
AUTH_LOG="/var/log/auth.log"
APACHE_LOG="/var/log/apache2/access.log"

follow_log() {
  local source="$1"
  local log_file="$2"

  if [[ ! -r "$log_file" ]]; then
    printf 'agent: cannot read %s log: %s\n' "$source" "$log_file" >&2
    return 1
  fi

  while true; do
    tail -n0 -F "$log_file" |
      while IFS= read -r line; do
        printf '%s|%s|%s\n' "$AGENT_ID" "$source" "$line"
      done |
      nc "$SIEM_HOST" "$SIEM_PORT"
    sleep 5
  done
}

follow_log auth "$AUTH_LOG" &
follow_log apache "$APACHE_LOG" &
wait
