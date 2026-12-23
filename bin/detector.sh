#!/bin/bash
set -u

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

EVENTS="$SIEM_HOME/data/events.log"
ALERTS="$SIEM_HOME/data/alerts.log"

THRESHOLD=5
WINDOW=60
COOLDOWN=300
RULE="SSH_BRUTE_FORCE"

WEB_THRESHOLD=20
WEB_RULE="WEB_SCANNING"

if [[ ! -r "$EVENTS" ]]; then
    printf 'detector: events.log is missing or unreadable; start parser.sh first\n' >&2
    exit 1
fi

if ! touch "$ALERTS"; then
    printf 'detector: cannot create alerts.log\n' >&2
    exit 1
fi

exec 9>>"$ALERTS"

while true; do
    now="$(date +%s)"
    window_start=$((now - WINDOW))
    cooldown_start=$((now - COOLDOWN))

    while IFS=$'\t' read -r src_ip agent_id count; do
        [[ -z "$src_ip" ]] && continue

        flock -x 9

        last_alert="$(awk -F '\t' \
            -v rule="$RULE" \
            -v ip="$src_ip" \
            -v cutoff="$cooldown_start" \
            '$4 == rule && $5 == ip && $2 >= cutoff {
                if ($2 > latest) latest = $2
            }
            END { print latest + 0 }' "$ALERTS")"

        if (( last_alert < cooldown_start )); then
            alert_id="${now}-${src_ip}"
            printf '%s\t%s\tmedium\t%s\t%s\t%s\topen\t%d failed SSH logins in %d seconds\n' \
                "$alert_id" "$now" "$RULE" "$src_ip" "$agent_id" "$count" "$WINDOW" >&9
        fi

        flock -u 9
    done < <(awk -F '\t' \
        -v since="$window_start" \
        -v threshold="$THRESHOLD" \
        '$1 >= since && $3 == "auth" && $4 == "AUTH_FAIL" {
            count[$5]++
            agent[$5] = $2
        }
        END {
            for (ip in count)
                if (count[ip] >= threshold)
                    printf "%s\t%s\t%d\n", ip, agent[ip], count[ip]
        }' "$EVENTS")

    while IFS=$'\t' read -r src_ip agent_id count; do
        [[ -z "$src_ip" ]] && continue

        flock -x 9

        last_alert="$(awk -F '\t' \
            -v rule="$WEB_RULE" \
            -v ip="$src_ip" \
            -v cutoff="$cooldown_start" \
            '$4 == rule && $5 == ip && $2 >= cutoff {
                    if ($2 > latest) latest = $2
            }
            END { print latest + 0 }' "$ALERTS")"

        if (( last_alert < cooldown_start )); then
            alert_id="${now}-${src_ip}-web"
            printf '%s\t%s\tlow\t%s\t%s\t%s\topen\t%d HTTP 4xx responses in %d seconds\n' \
                "$alert_id" "$now" "$WEB_RULE" "$src_ip" "$agent_id" "$count" "$WINDOW" >&9
        fi

        flock -u 9
    done < <(awk -F '\t' \
        -v since="$window_start" \
        -v threshold="$WEB_THRESHOLD" \
        '$1 >= since && $3 == "apache" && $4 == "HTTP_4XX" {
            count[$5]++
            agent[$5] = $2
        }
        END {
            for (ip in count)
                if (count[ip] >= threshold)
                    printf "%s\t%s\t%d\n", ip, agent[ip], count[ip]
        }' "$EVENTS")

    sleep 10
done