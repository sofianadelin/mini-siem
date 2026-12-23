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
    local method request_path status apache_re

    IFS="|" read -r agent_id source raw <<< "$record"

    if [[ -z "$agent_id" || -z "$source" || -z "$raw" ]]; then
        reject "malformed input line"
        return 0
    fi

    case "$source" in
        auth)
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
            ;;

        apache)
            apache_re='^([0-9.]+)[[:space:]]+[^[:space:]]+[[:space:]]+[^[:space:]]+[[:space:]]+\[[^]]+\][[:space:]]+"([A-Z]+)[[:space:]]+([^[:space:]]+)[[:space:]]+HTTP/[0-9.]+"[[:space:]]+([0-9]{3})([[:space:]]|$)'

            if [[ "$raw" =~ $apache_re ]]; then
                src_ip="${BASH_REMATCH[1]}"
                method="${BASH_REMATCH[2]}"
                request_path="${BASH_REMATCH[3]}"
                status="${BASH_REMATCH[4]}"
                user="-"

                case "$status" in
                    4??) type="HTTP_4XX" ;;
                    5??) type="HTTP_5XX" ;;
                    *)   type="HTTP_REQ" ;;
                esac
            else
                reject "unrecognized Apache access line"
                return 0
            fi
            ;;

        *)
            reject "unknown log source"
            return 0
            ;;
    esac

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