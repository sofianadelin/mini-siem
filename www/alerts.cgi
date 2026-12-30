#!/bin/bash
set -u
set -o pipefail

source "$(dirname "${BASH_SOURCE[0]}")/../bin/lib.sh"

ALERTS_FILE="$SIEM_HOME/data/alerts.log"
STATUS_FILE="$SIEM_HOME/data/alert-status.log"

send_error() {
    printf 'Status: 500 Internal Server Error\r\n'
    printf 'Content-Type: text/html; charset=utf-8\r\n\r\n'
    printf '<!doctype html><html lang="en"><meta charset="utf-8"><title>SIEM error</title><body><h1>Unable to display alerts</h1><p>%s</p></body></html>\n' "$1"
}

if [[ ! -r "$ALERTS_FILE" ]]; then
    printf 'alerts.cgi: alerts file is missing or unreadable: %s\n' "$ALERTS_FILE" >&2
    send_error "the alerts file is missing or unreadable. Check that the detector is running and Apache can read the SIEM data directory."
    exit 1
fi

if ! recent_alerts="$(tail -n 100 "$ALERTS_FILE")"; then
    printf 'alerts.cgi: failed to read alerts file: %s\n' "$ALERTS_FILE" >&2
    send_error "the alerts file could not be read."
    exit 1
fi

html_escape() {
    printf '%s' "$1" |
        sed \
            -e 's/&/\&amp;/g' \
            -e 's/</\&lt;/g' \
            -e 's/>/\&gt;/g' \
            -e 's/"/\&quot;/g' \
            -e "s/'/\\&#39;/g"
}

if [[ -e "$STATUS_FILE" && ! -r "$STATUS_FILE" ]]; then
    send_error "the alert status file is unreadable."
    exit 1
fi

printf 'Content-Type: text/html; charset=utf-8\r\n\r\n'
cat <<'HTML'
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Mini SIEM alerts</title>
</head>
<body>
  <h1>Recent alerts</h1>
  <table border="1">
    <thead>
      <tr>
        <th scope="col">Alert ID</th>
        <th scope="col">Time (epoch)</th>
        <th scope="col">Severity</th>
        <th scope="col">Rule</th>
        <th scope="col">Source IP</th>
        <th scope="col">Agent</th>
        <th scope="col">Status</th>
        <th scope="col">Details</th>
        <th scope="col">Actions</th>
      </tr>
    </thead>
    <tbody>
HTML

row_count=0
while IFS=$'\t' read -r alert_id epoch severity rule src_ip agent status detail; do
    [[ -z "$alert_id" ]] && continue
    row_count=$((row_count + 1))

    if [[ -r "$STATUS_FILE" ]]; then
        saved_status="$(awk -F '\t' -v id="$alert_id" '$2 == id { status = $3 } END { print status }' "$STATUS_FILE")"
        [[ -z "$saved_status" ]] || status="$saved_status"
    fi

    if [[ "$status" == open ]]; then
        escaped_alert_id="$(html_escape "$alert_id")"
        actions_html="<form method=\"post\" action=\"/siem/action.cgi\"><input type=\"hidden\" name=\"action\" value=\"ban\"><input type=\"hidden\" name=\"alert_id\" value=\"$escaped_alert_id\"><button type=\"submit\">Request ban (dry run)</button></form><form method=\"post\" action=\"/siem/action.cgi\"><input type=\"hidden\" name=\"action\" value=\"false_positive\"><input type=\"hidden\" name=\"alert_id\" value=\"$escaped_alert_id\"><button type=\"submit\">False positive</button></form>"
    else
        actions_html='&mdash;'
    fi

    printf '      <tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>\n' \
        "$(html_escape "$alert_id")" \
        "$(html_escape "$epoch")" \
        "$(html_escape "$severity")" \
        "$(html_escape "$rule")" \
        "$(html_escape "$src_ip")" \
        "$(html_escape "$agent")" \
        "$(html_escape "$status")" \
        "$(html_escape "$detail")" \
        "$actions_html"
done <<< "$recent_alerts"

if (( row_count == 0 )); then
    printf '      <tr><td colspan="9">no alerts.</td></tr>\n'
fi

cat <<'HTML'
    </tbody>
  </table>
</body>
</html>
HTML
