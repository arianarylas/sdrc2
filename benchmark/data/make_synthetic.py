"""Generate a small labeled, SYNTHETIC event log for testing the replay simulator offline.

Not real traffic. It mixes benign activity (including realistic noise: users mistyping passwords,
a misconfigured service account, a nightly backup) with labeled attacks (SSH brute force, fast and
slow port scans, bulk exfiltration, DNS tunneling), so precision and recall are not trivially 1.0.
For the real-data evaluation use CIC-IDS2017 (see README). Deterministic: seed 476.

    python benchmark/data/make_synthetic.py            -> benchmark/data/synthetic_events.csv
"""
import csv
import datetime as dt
import pathlib
import random

OUT = pathlib.Path(__file__).with_name("synthetic_events.csv")
COLS = ["timestamp", "source", "src_ip", "dst_ip", "dst_port", "bytes", "user", "success",
        "query", "query_length", "response_bytes", "label"]
T0 = dt.datetime(2026, 12, 1, 9, 0, 0)
HOURS = 4
rng = random.Random(476)
rows = []


def at(sec: float) -> str:
    return (T0 + dt.timedelta(seconds=sec)).strftime("%Y-%m-%dT%H:%M:%S")


def auth(t, ip, user, ok, label="BENIGN"):
    rows.append({"timestamp": at(t), "source": "auth", "src_ip": ip, "user": user,
                 "success": str(ok).lower(), "label": label})


def flow(t, src, dst, port, nbytes, label="BENIGN"):
    rows.append({"timestamp": at(t), "source": "netflow", "src_ip": src, "dst_ip": dst,
                 "dst_port": port, "bytes": int(nbytes), "label": label})


def dns(t, ip, q, resp, label="BENIGN"):
    rows.append({"timestamp": at(t), "source": "dns", "src_ip": ip, "query": q,
                 "query_length": len(q), "response_bytes": int(resp), "label": label})


SPAN = HOURS * 3600
servers = [f"10.0.5.{i}" for i in range(10, 20)]

# ---- benign users: logins, mistyped passwords, web/DNS traffic
for u in range(150):
    ip, user = f"10.0.{u // 50 + 1}.{u % 50 + 10}", f"user{u:03d}"
    t = rng.uniform(0, 600)
    while t < SPAN:
        fails = 0 if rng.random() > 0.05 else rng.choice([1, 1, 2, 3, 4])   # occasional typos
        for k in range(fails):
            auth(t + k * 8, ip, user, False)
        auth(t + fails * 8 + 5, ip, user, True)
        t += rng.uniform(900, 2400)
    t = rng.uniform(0, 60)
    while t < SPAN:
        port = rng.choice([443, 443, 443, 80, 53, 22, 8080])
        flow(t, ip, rng.choice(servers), port, rng.lognormvariate(10, 1.2))
        if rng.random() < 0.3:
            q = rng.choice(["mail.example.com", "intranet.example.com", "cdn.example.net", "example.com"])
            dns(t, ip, q, rng.uniform(80, 600))
        t += rng.expovariate(1 / 40)

# ---- benign noise that looks suspicious
for k in range(9):            # misconfigured service account: 9 failures in 6 minutes, once
    auth(5400 + k * 40, "10.0.9.20", "svc_report", False)
for k in range(60):           # nightly-style backup: 900 MB in 30 min to the file server
    flow(7200 + k * 30, "10.0.9.30", "192.168.10.5", 445, 15 * 1024 * 1024)
for k in range(40):           # vulnerability scanner run by IT: 40 ports in 5 minutes
    flow(9000 + k * 7.5, "10.0.9.40", "10.0.5.10", 1000 + k, 300)

# ---- attacks (labeled)
for a, start in enumerate([1800, 4200, 8000, 11500]):      # SSH brute force
    ip, n = f"203.0.113.{a + 10}", rng.randint(25, 200)
    for k in range(n):
        t = start + k * rng.uniform(2, 6)
        auth(t, ip, rng.choice(["root", "admin", "ubuntu"]), False, "SSH-BruteForce")
        flow(t, ip, "10.0.5.12", 22, rng.uniform(2000, 5000), "SSH-BruteForce")
auth(1800 + 900, "203.0.113.10", "root", True, "SSH-BruteForce")  # one attacker gets in
for k in range(4):            # low-and-slow brute force: 4 tries per 10 min (evades a >5/10 min rule)
    for j in range(4):
        auth(3000 + k * 900 + j * 60, "198.51.100.77", "admin", False, "SSH-BruteForce")
for s, start in enumerate([2500, 10000]):                  # fast port scans
    ip = f"198.51.100.{s + 20}"
    for port in range(1, 1001):
        flow(start + port * 0.06, ip, "10.0.5.11", port, 60, "PortScan")
for port in range(1, 61):                                  # slow scan: 60 ports over 30 min
    flow(6000 + port * 30, "198.51.100.30", "10.0.5.11", port, 60, "PortScan")
for k in range(50):                                        # exfiltration: 800 MB in 25 minutes
    flow(12000 + k * 30, "10.0.2.33", "203.0.113.200", 443, 16 * 1024 * 1024, "Exfiltration")
for k in range(150):                                       # DNS tunneling
    q = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(120)) + ".t.evil.example"
    dns(4000 + k * 4, "10.0.3.44", q, rng.uniform(200, 900), "DNSTunnel")

rows.sort(key=lambda r: r["timestamp"])
with open(OUT, "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=COLS)
    w.writeheader()
    w.writerows(rows)
print(f"wrote {OUT} ({len(rows):,} events, {HOURS} h, synthetic)")
