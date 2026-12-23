#!/bin/bash
set -u
set -o pipefail

source "$(dirname "${BASH_SOURCE[0]}")/../bin/lib.sh"

ALERTS_FILE="$SIEM_HOME/data/alerts.log"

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
      </tr>
    </thead>
    <tbody>
HTML

row_count=0
while IFS=$'\t' read -r alert_id epoch severity rule src_ip agent status detail; do
    [[ -z "$alert_id" ]] && continue
    row_count=$((row_count + 1))

    printf '      <tr>'
    printf '<td>%s</td>' "$(html_escape "$alert_id")"
    printf '<td>%s</td>' "$(html_escape "$epoch")"
    printf '<td>%s</td>' "$(html_escape "$severity")"
    printf '<td>%s</td>' "$(html_escape "$rule")"
    printf '<td>%s</td>' "$(html_escape "$src_ip")"
    printf '<td>%s</td>' "$(html_escape "$agent")"
    printf '<td>%s</td>' "$(html_escape "$status")"
    printf '<td>%s</td>' "$(html_escape "$detail")"
    printf '</tr>\n'
done <<< "$recent_alerts"

if (( row_count == 0 )); then
    printf '      <tr><td colspan="8">no alerts.</td></tr>\n'
fi

cat <<'HTML'
    </tbody>
  </table>
</body>
</html>
HTML
