#!/bin/bash


source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
FIFO="$SIEM_HOME/run/events.fifo"
EVENTS="$SIEM_HOME/data/events.log"

reject() {
    printf 'parser error: %s\n' "$1" >&2
}

if [[ ! -p "$FIFO" ]]; then
    reject "events FIFO is missing"
    exit 1
fi

if ! exec 9>>"$EVENTS"; then
    reject "cannot open events.log"
    exit 1
fi

parse_record() {
    local record="$1"
    local agent_id source raw type src_ip user detail epoch

    IFS="|" read -r agent_id source raw <<< "$record"

    if [[ -z "$agent_id" || -z "$source" || -z "$raw" ]]; then
        reject "malformed input line"
        return 0
    fi

    if [[ "$source" != auth ]]; then
        reject "this version only parses auth logs"
        return 0
    fi

    if [[ "$raw" =~ Failed\ password\ for\ (invalid\ user\ )?([^[:space:]]+)\ from\ ([0-9.]+)\ port ]]; then
        type="AUTH_FAIL"
        user="${BASH_REMATCH[2]}"
        src_ip="${BASH_REMATCH[3]}"
    elif [[ "$raw" =~ Accepted\ (password|publickey)\ for\ ([^[:space:]]+)\ from\ ([0-9.]+)\ port ]]; then
        type="AUTH_OK"
        user="${BASH_REMATCH[2]}"
        src_ip="${BASH_REMATCH[3]}"
    else
        return 0
    fi

    detail="${raw//$'\t'/ }"
    epoch="$(date +%s)"

    if ! flock -x 9; then
        reject "could not lock events.log"
        return 1
    fi

    if ! printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$epoch" "$agent_id" "$source" "$type" "$src_ip" "$user" "$detail" >&9; then
        reject "could not write to events.log"
        flock -u 9
        return 1
    fi

    flock -u 9
}

while true; do
    while IFS= read -r record; do
        if ! parse_record "$record"; then
            exit 1
        fi
    done < "$FIFO"
done