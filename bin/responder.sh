#!/bin/bash
set -u

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

BANLIST="$SIEM_HOME/data/banlist.txt"
WHITELIST="$SIEM_HOME/etc/whitelist.conf"

reject() {
    printf 'responder: %s\n' "$1" >&2
}

if [[ $# -ne 2 ]]; then
    reject "usage: responder.sh ban|unban IPv4"
    exit 2
fi

action="$1"
ip="$2"

case "$action" in
    ban|unban) ;;
    *)
        reject "action must be ban or unban"
        exit 2
        ;;
esac

if [[ ! "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    reject "invalid IPv4 address: $ip"
    exit 2
fi

IFS=. read -r octet1 octet2 octet3 octet4 <<< "$ip"
for octet in "$octet1" "$octet2" "$octet3" "$octet4"; do
    if [[ ${#octet} -gt 1 && "$octet" == 0* ]] ||
        (( 10#$octet > 255 )); then
        reject "invalid IPv4 address: $ip"
        exit 2
    fi
done

if [[ "$DRY_RUN" != 1 ]]; then
    reject "real firewall actions are not implemented; set DRY_RUN=1"
    exit 1
fi

if [[ ! -r "$WHITELIST" ]]; then
    reject "whitelist is missing or unreadable: $WHITELIST"
    exit 1
fi

if [[ "$action" == ban ]] &&
    awk -v ip="$ip" '$1 == ip { found = 1 } END { exit !found }' "$WHITELIST"; then
    reject "$ip is whitelisted; refusing to record a ban"
    exit 1
fi

if ! mkdir -p "$SIEM_HOME/data" || ! touch "$BANLIST"; then
    reject "cannot create banlist: $BANLIST"
    exit 1
fi

if ! exec 9>>"$BANLIST"; then
    reject "cannot open banlist: $BANLIST"
    exit 1
fi

if ! flock -x 9; then
    reject "cannot lock banlist"
    exit 1
fi

last_action="$(awk -F '\t' -v ip="$ip" '$3 == ip { action = $2 } END { print action }' "$BANLIST")"

if [[ "$action" == ban ]]; then
    if [[ "$last_action" == BAN_REQUESTED ]]; then
        printf 'responder: %s already has a dry-run ban request\n' "$ip"
        exit 0
    fi
    record_action="BAN_REQUESTED"
else
    if [[ "$last_action" != BAN_REQUESTED ]]; then
        printf 'responder: no active dry-run ban request for %s\n' "$ip"
        exit 0
    fi
    record_action="UNBAN_REQUESTED"
fi

if ! printf '%s\t%s\t%s\tDRY_RUN\n' \
    "$(date +%s)" "$record_action" "$ip" >&9; then
    reject "could not record action in banlist"
    exit 1
fi

printf 'responder: recorded %s for %s (dry run; firewall unchanged)\n' \
    "$record_action" "$ip"