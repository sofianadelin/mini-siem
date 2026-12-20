# mini-siem
> a small siem written in Bash.

Agents on a few Linux virtual machines send their logs over TCP to a central server. The servers parses them, looks for attacks (SSH brute force, port scans, web scanning etc), can block the source IP, and shows everything on a web page served by Apache.

