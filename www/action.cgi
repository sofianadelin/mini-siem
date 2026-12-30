#!/bin/bash
set -u

source "$(dirname "${BASH_SOURCE[0]}")/../bin/lib.sh"

fail() {
    printf 'Status: %s\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s\n' "$1" "$2"
    exit 0
}

[[ "${REQUEST_METHOD:-}" == POST ]] || fail "405 Method Not Allowed" "Use POST."

content_type="${CONTENT_TYPE:-}"
content_type="${content_type%%;*}"
[[ "$content_type" == application/x-www-form-urlencoded ]] ||
    fail "415 Unsupported Media Type" "Expected an HTML form."

content_length="${CONTENT_LENGTH:-}"
[[ "$content_length" =~ ^[0-9]{1,3}$ ]] && (( 10#$content_length <= 256 )) ||
    fail "400 Bad Request" "Invalid form length."

if ! body="$(head -c "$content_length")"; then
    fail "400 Bad Request" "Could not read the form."
fi

form_re='^action=(ban|false_positive)&alert_id=([[:alnum:]._-]+)$'
[[ "$body" =~ $form_re ]] || fail "400 Bad Request" "Invalid form data."
action="${BASH_REMATCH[1]}"
alert_id="${BASH_REMATCH[2]}"

ALERTS_FILE="$SIEM_HOME/data/alerts.log"
STATUS_FILE="$SIEM_HOME/data/alert-status.log"
[[ -r "$ALERTS_FILE" ]] || fail "500 Internal Server Error" "Alerts file unavailable."

found=false
while IFS=$'\t' read -r row_id epoch severity rule src_ip agent status detail; do
    if [[ "$row_id" == "$alert_id" ]]; then
        found=true
        break
    fi
done < "$ALERTS_FILE"

[[ "$found" == true ]] || fail "404 Not Found" "Alert not found."
[[ "$status" == open ]] || fail "409 Conflict" "Alert is not open."

mkdir -p "$SIEM_HOME/data" || fail "500 Internal Server Error" "Cannot create data directory."
touch "$STATUS_FILE" || fail "500 Internal Server Error" "Cannot open status file."
exec 9>>"$STATUS_FILE" || fail "500 Internal Server Error" "Cannot open status file."
flock -x 9 || fail "500 Internal Server Error" "Cannot lock status file."

latest_status="$(awk -F '\t' -v id="$alert_id" '$2 == id { status = $3 } END { print status }' "$STATUS_FILE")"
[[ -z "$latest_status" ]] || fail "409 Conflict" "Alert already actioned."

if [[ "$action" == ban ]]; then
    "$SIEM_HOME/bin/responder.sh" ban "$src_ip" >&2 ||
        fail "409 Conflict" "Ban request refused; check the whitelist and server log."
    status="BAN_REQUESTED"
else
    status="FALSE_POSITIVE"
fi

printf '%s\t%s\t%s\n' "$(date +%s)" "$alert_id" "$status" >&9 ||
    fail "500 Internal Server Error" "Could not save status."
flock -u 9

printf 'Status: 303 See Other\r\nLocation: /siem/alerts.cgi\r\n\r\n'
