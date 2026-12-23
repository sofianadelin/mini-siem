# mini-siem
> a small siem written in Bash.

agents on a few Linux virtual machines send their logs over TCP to a central server. The servers parses them, looks for attacks (SSH brute force, port scans, web scanning etc), can block the source IP, and shows everything on a web page served by Apache.

## Dry-run responder

`bin/responder.sh` records ban and unban requests in `data/banlist.txt`; it does not change firewall rules. Add protected IPv4 addresses, one per line, to `etc/whitelist.conf`.

```bash
./bin/responder.sh ban 203.0.113.88
./bin/responder.sh unban 203.0.113.88
tail -n 5 data/banlist.txt
```