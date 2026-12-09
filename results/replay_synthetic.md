benchmark/data/synthetic_events.csv: 75,648 events over 4.0 h; labels: BENIGN 72,453, PortScan 2,060, SSH-BruteForce 935, DNSTunnel 150, Exfiltration 50
Positives: per rule (# Targets: line), else every non-benign label

| Rule | Positives | Alerts | Event precision | Event recall | Attackers flagged | Entity precision | Entity recall |
|---|---|---|---|---|---|---|---|
| brute_force_ssh | SSH-BruteForce, SSH-Patator | 444 | 0.991 | 0.924 | 4/5 (src_ip) | 0.800 | 0.800 |
| port_scan | PortScan | 0 | 0.000 | 0.000 | 0/3 (src_ip) | 0.000 | 0.000 |
| large_upload | Exfiltration | 91 | 0.209 | 0.380 | 1/1 (src_ip) | 0.500 | 1.000 |
| dns_tunnel | DNSTunnel | 157 | 0.955 | 1.000 | 1/1 (src_ip) | 1.000 | 1.000 |
| ftp_bruteforce_flows | FTP-Patator | 0 | 0.000 | 0.000 | 0/0 (src_ip) | 0.000 | 0.000 |
| port_scan_any | PortScan | 1,900 | 1.000 | 0.922 | 2/3 (src_ip) | 1.000 | 0.667 |
| ssh_bruteforce_flows | SSH-BruteForce, SSH-Patator | 28 | 1.000 | 0.061 | 3/4 (src_ip) | 1.000 | 0.750 |
