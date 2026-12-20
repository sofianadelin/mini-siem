#!/bin/bash

set -u

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

FIFO="$SIEM_HOME/run/events.fifo"
AGENTS_FILE="$SIEM_HOME/etc/agents.conf"
PEER_IP="${SOCAT_PEERADDR:-}"

reject() {
    printf 'ingest: rejected input (%s)\n' "$1" >&2
}

if [[ -z "$PEER_IP" ]]; then
    reject "socat did not provide the sender IP"
    exit 1
fi

if [[ ! -p "$FIFO" || ! -r "$AGENTS_FILE" ]]; then
    reject "FIFO or agents file is missing"
    exit 1
fi


is_allowed_agent(){
    local allowed_ip allowed_id

    while read -r allowed_ip allowed_id; do
        [[ -z "$allowed_ip" || "$allowed_ip" == \#* ]] && continue

        if [[ "$allowed_ip" == "$PEER_IP" && "$allowed_id" == "$1" ]]; then
            return 0
        fi
    done < "$AGENTS_FILE"

    return 1
}

while IFS= read -r line; do
    IFS='|' read -r agent_id source raw <<< "$line"

    if [[ -z "$agent_id" || -z "$source" || -z "$raw" ]]; then
        reject "line must contain agent ID, source, and log text"
        continue
    fi

    case "$source" in 
        auth|apache) ;;
        *) reject "unknown log source"; continue;;
    esac

    if ! is_allowed_agent "$agent_id"; then
        reject "sender IP and agent ID are not allowed"
        continue
    fi

        if ! printf '%s\n' "$line" > "$FIFO"; then
            reject "could not write to events FIFO"
        exit 1
    fi
done

