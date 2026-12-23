# mini-siem
> a small siem written in Bash.

agents on a few Linux virtual machines send their logs over TCP to a central server. The servers parses them, looks for attacks (SSH brute force, port scans, web scanning etc), can block the source IP, and shows everything on a web page served by Apache.

Install and start the services on the SIEM server:

```bash
sudo cp systemd/mini-siem-collector.service systemd/mini-siem-parser.service \
  systemd/mini-siem-detector.service systemd/mini-siem.target /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now mini-siem.target
```

Check their status and follow their logs:

```bash
sudo systemctl status mini-siem-collector mini-siem-parser mini-siem-detector
sudo journalctl -f -u mini-siem-collector -u mini-siem-parser -u mini-siem-detector
```

Stop the SIEM services with:

```bash
sudo systemctl stop mini-siem.target
```

