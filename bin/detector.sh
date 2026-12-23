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
STUFFING_THRESHOLD=5
STUFFING_RULE="CREDENTIAL_STUFFING"

SUCCESS_RULE="SSH_SUCCESS_AFTER_FAILURES"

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

    while IFS=$'\t' read -r src_ip agent_id count; do
        [[ -z "$src_ip" ]] && continue

        flock -x 9

        last_alert="$(awk -F '\t' \
            -v rule="$STUFFING_RULE" \
            -v ip="$src_ip" \
            -v cutoff="$cooldown_start" \
            '$4 == rule && $5 == ip && $2 >= cutoff {
                if ($2 > latest) latest = $2
            }
            END { print latest + 0 }' "$ALERTS")"

        if (( last_alert < cooldown_start )); then
            alert_id="${now}-${src_ip}-stuffing"
            printf '%s\t%s\tmedium\t%s\t%s\t%s\topen\t%d different usernames failed SSH login in %d seconds\n' \
                "$alert_id" "$now" "$STUFFING_RULE" "$src_ip" "$agent_id" "$count" "$WINDOW" >&9
        fi

        flock -u 9
    done < <(awk -F '\t' \
        -v since="$window_start" \
        -v threshold="$STUFFING_THRESHOLD" \
        '$1 >= since && $3 == "auth" && $4 == "AUTH_FAIL" && $6 != "" {
            key = $5 SUBSEP $6
            if (!(key in seen)) {
                seen[key] = 1
                count[$5]++
                agent[$5] = $2
            }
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
            -v rule="$SUCCESS_RULE" \
            -v ip="$src_ip" \
            -v cutoff="$cooldown_start" \
            '$4 == rule && $5 == ip && $2 >= cutoff {
                if ($2 > latest) latest = $2
            }
            END { print latest + 0 }' "$ALERTS")"

        if (( last_alert < cooldown_start )); then
            alert_id="${now}-${src_ip}-success"
            printf '%s\t%s\thigh\t%s\t%s\t%s\topen\tSuccessful SSH login after %d failed attempts within %d seconds\n' \
                "$alert_id" "$now" "$SUCCESS_RULE" "$src_ip" "$agent_id" "$count" "$WINDOW" >&9
        fi

        flock -u 9
    done < <(awk -F '\t' \
        -v now="$now" \
        -v success_since="$window_start" \
        -v history_since="$((now - 2 * WINDOW))" \
        -v threshold="$THRESHOLD" \
        -v window="$WINDOW" \
        '$1 >= history_since && $1 <= now && $3 == "auth" {
            ip = $5

            if ($4 == "AUTH_FAIL") {
                n = ++fail_count[ip]
                fail_time[ip, n] = $1
                fail_line[ip, n] = NR
            } else if ($4 == "AUTH_OK" && $1 >= success_since) {
                failures = 0

                for (i = 1; i <= fail_count[ip]; i++) {
                    if (fail_line[ip, i] < NR &&
                        fail_time[ip, i] >= $1 - window &&
                        fail_time[ip, i] <= $1) {
                        failures++
                    }
                }

                if (failures >= threshold) {
                    matched[ip] = failures
                    agent[ip] = $2
                }
            }
        }
        END {
            for (ip in matched)
                printf "%s\t%s\t%d\n", ip, agent[ip], matched[ip]
        }' "$EVENTS")

    sleep 10
done