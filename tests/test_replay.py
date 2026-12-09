"""Log-replay simulator tests: window/group semantics, scoring, and the CIC-IDS2017 loader.

Run with:  python -m pytest tests   (or)   python tests/test_replay.py
"""
import pathlib
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sdrc.parser import parse  # noqa: E402
from sdrc.replay import RuleRunner, load_cic, score  # noqa: E402

BRUTE = parse("RULE b { WHEN auth.failed_logins > 3 [count] WITHIN 1 [min] FROM SAME src_ip "
              "DO alert(severity = high) }").rules[0]


def fails(ip, start, n, gap, label):
    return [{"ts": start + i * gap, "source": "auth", "src_ip": ip, "user": "u", "success": False,
             "label": label} for i in range(n)]


def test_window_and_grouping():
    ev = sorted(fails("1.1.1.1", 0, 6, 5, "Attack")      # 6 failures in 25 s -> fires on the 4th..6th
                + fails("2.2.2.2", 0, 6, 30, "BENIGN")   # 6 failures spread over 150 s -> never 4 in 60 s
                + fails("3.3.3.3", 0, 2, 1, "BENIGN"), key=lambda e: e["ts"])
    fired = RuleRunner(BRUTE).run(ev)
    assert {e["src_ip"] for e in fired} == {"1.1.1.1"} and len(fired) == 3


def test_scores():
    ev = sorted(fails("1.1.1.1", 0, 6, 5, "Attack") + fails("9.9.9.9", 0, 8, 2, "BENIGN")
                + fails("4.4.4.4", 0, 2, 5, "Attack"), key=lambda e: e["ts"])
    s = score(BRUTE, ev, ["Attack"])
    assert s["alerts"] == 3 + 5
    assert abs(s["event_precision"] - 3 / 8) < 1e-9 and abs(s["event_recall"] - 3 / 8) < 1e-9
    assert (s["entity_tp"], s["attackers"], s["flagged"]) == (1, 2, 2)


def test_cic_loader_header_spaces_and_12_hour_clock():
    csv_text = ("Flow ID, Source IP, Source Port, Destination IP, Destination Port, Protocol, Timestamp,"
                " Total Length of Fwd Packets, Total Length of Bwd Packets, Label\n"
                "x,172.16.0.1,4000,192.168.10.50,22,6,4/7/2017 9:20,100,200,SSH-Patator\n"
                "x,192.168.10.3,4001,8.8.8.8,53,17,4/7/2017 1:30,50,70,BENIGN\n")
    p = pathlib.Path(tempfile.mkdtemp()) / "Tuesday.pcap_ISCX.csv"
    p.write_text(csv_text)
    ev = load_cic(str(p))
    assert ev[0]["src_ip"] == "172.16.0.1" and ev[0]["dst_port"] == 22 and ev[0]["bytes"] == 300
    assert ev[1]["ts"] - ev[0]["ts"] == (13 * 60 + 30 - (9 * 60 + 20)) * 60  # 1:30 read as 13:30


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("PASS", name)
