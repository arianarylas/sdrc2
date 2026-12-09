"""Offline log-replay simulator: run verified rules over labeled events, measure precision/recall.

Only rules that pass the semantic analyzer are replayed (the same gate as code generation).
The simulator interprets the canonical AST directly, with the semantics the Sigma output encodes:

  * per-event fields (user, dst_port, query, ...) filter events of the rule's source;
  * count fields are aggregates over the sliding WITHIN window, per FROM SAME group:
      auth.failed_logins    events with success == false
      dns.query_count       events
      netflow.flows         events
      netflow.distinct_ports number of distinct dst_port values
  * byte fields are per event without a window, and summed over the window with one;
  * the rule fires on an event when the whole condition holds at that moment.

Inputs
  sdrc format: CSV with columns timestamp, source, label and any field names
               (src_ip, dst_ip, dst_port, bytes, user, success, query, ...).
  CIC-IDS2017: a "GeneratedLabelledFlows" / TrafficLabelling CSV (has Source IP and Timestamp).
               Each flow becomes a netflow event; bytes = forward + backward payload bytes.

Scores, with the target attack labels as positives and everything else as negatives:
  event level   an alert is a true positive if the event that fired is a target-attack event
  entity level  an entity (the FROM SAME key, e.g. src_ip) is flagged if it raised any alert;
                it is an attacker if any of its events carries a target-attack label
"""
from __future__ import annotations

import csv
import datetime as dt
import ipaddress
import sys
from collections import defaultdict, deque

from . import ast_nodes as A
from . import registry as R
from .analyzer import check
from .lexer import DSLError
from .parser import parse

BENIGN = {"benign", "normal", ""}


# ------------------------------------------------------------------ loading events
_TS_FORMATS = ["%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%d/%m/%Y %H:%M:%S", "%d/%m/%Y %H:%M",
               "%m/%d/%Y %I:%M:%S %p", "%m/%d/%Y %I:%M %p"]


def parse_ts(s: str) -> float:
    s = s.strip()
    try:
        return float(s)
    except ValueError:
        pass
    for f in _TS_FORMATS:
        try:
            return dt.datetime.strptime(s, f).replace(tzinfo=dt.timezone.utc).timestamp()
        except ValueError:
            continue
    raise ValueError(f"unrecognised timestamp {s!r}")


def _num(x):
    try:
        f = float(x)
        return int(f) if f.is_integer() else f
    except (TypeError, ValueError):
        return x


def load_sdrc(path: str) -> list[dict]:
    events = []
    with open(path, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            ev = {k: v for k, v in row.items() if v not in (None, "")}
            ev["ts"] = parse_ts(ev.pop("timestamp"))
            for k in ("dst_port", "bytes", "query_length", "response_bytes"):
                if k in ev:
                    ev[k] = _num(ev[k])
            if "success" in ev:
                ev["success"] = str(ev["success"]).strip().lower() in ("true", "1", "yes")
            ev["label"] = ev.get("label", "BENIGN")
            events.append(ev)
    return events


def load_cic(path: str, business_hours_fix: bool = True) -> list[dict]:
    """CIC-IDS2017 flow CSV -> netflow events.

    The published CSVs write afternoon times without AM/PM on a 12-hour clock (e.g. 1:30 for
    13:30). Capture ran 09:00-17:00, so hours 1-7 are shifted by +12 h when business_hours_fix.
    """
    events = []
    with open(path, newline="", encoding="latin-1") as f:
        reader = csv.reader(f)
        header = [h.strip() for h in next(reader)]
        idx = {h: i for i, h in enumerate(header)}
        need = ["Source IP", "Destination IP", "Destination Port", "Timestamp", "Label"]
        missing = [n for n in need if n not in idx]
        if missing:
            raise SystemExit(f"{path}: missing columns {missing}. Use the GeneratedLabelledFlows "
                             "(TrafficLabelling) CSVs, which include Source IP and Timestamp.")
        fwd, bwd = idx.get("Total Length of Fwd Packets"), idx.get("Total Length of Bwd Packets")
        for row in reader:
            if len(row) < len(header) or not row[idx["Source IP"]]:
                continue
            try:
                ts = parse_ts(row[idx["Timestamp"]])
            except ValueError:
                continue
            if business_hours_fix and 1 <= dt.datetime.fromtimestamp(ts, dt.timezone.utc).hour <= 7:
                ts += 12 * 3600
            nbytes = sum(_num(row[i]) or 0 for i in (fwd, bwd) if i is not None
                         and isinstance(_num(row[i]), (int, float)))
            events.append({"ts": ts, "source": "netflow", "src_ip": row[idx["Source IP"]].strip(),
                           "dst_ip": row[idx["Destination IP"]].strip(),
                           "dst_port": _num(row[idx["Destination Port"]]), "bytes": nbytes,
                           "label": row[idx["Label"]].strip()})
    return events


def load_events(path: str, fmt: str = "auto") -> list[dict]:
    if fmt == "auto":
        with open(path, encoding="latin-1") as f:
            head = f.readline()
        fmt = "cic" if "Source IP" in head else "sdrc"
    ev = load_cic(path) if fmt == "cic" else load_sdrc(path)
    ev.sort(key=lambda e: e["ts"])
    return ev


# ------------------------------------------------------------------ interpreting a rule
def _ftype(c: A.Compare):
    return R.FIELDS[c.field.source][c.field.name]


def _is_agg(c: A.Compare, windowed: bool) -> bool:
    t = _ftype(c)
    return t == R.COUNT or (t == R.BYTES and windowed)


def _base(q: A.Quantity) -> float:
    return q.value * (R.UNITS[q.unit][1] if q.unit else 1)


def _cmp(op: str, a, b) -> bool:
    if a is None:
        return False
    return {">": a > b, ">=": a >= b, "<": a < b, "<=": a <= b, "==": a == b, "!=": a != b}[op]


class RuleRunner:
    def __init__(self, rule: A.Rule):
        self.rule = rule
        w = rule.when
        self.window = _base(w.window) if w.window else None
        self.group = w.group_by
        self.sources = {c.field.source for c in _compares(w.expr)}

    def eval(self, e, ev: dict, agg: dict, base_only: bool) -> bool:
        if isinstance(e, A.BinOp):
            l, r = self.eval(e.left, ev, agg, base_only), self.eval(e.right, ev, agg, base_only)
            return (l and r) if e.op == "AND" else (l or r)
        if isinstance(e, A.Not):
            return not self.eval(e.operand, ev, agg, base_only)
        if _is_agg(e, self.window is not None):
            return True if base_only else _cmp(e.op, agg.get(f"{e.field.source}.{e.field.name}"),
                                                _base(e.value))
        val, v = ev.get(e.field.name), e.value
        if isinstance(v, A.Quantity):
            return _cmp(e.op, val, _base(v)) if isinstance(val, (int, float)) else False
        if e.op == "IN":
            try:
                return ipaddress.ip_address(str(val)) in ipaddress.ip_network(str(v.value), strict=False)
            except ValueError:
                return False
        lit = v.value if isinstance(v, A.LiteralValue) else ev.get(v.name)
        if isinstance(lit, bool):
            return _cmp(e.op, bool(val), lit)
        return _cmp(e.op, None if val is None else str(val), str(lit))

    def aggregates(self, window_events) -> dict:
        n = len(window_events)
        return {"auth.failed_logins": sum(1 for x in window_events if x.get("success") is False),
                "dns.query_count": n, "netflow.flows": n,
                "netflow.distinct_ports": len({x.get("dst_port") for x in window_events}),
                "netflow.bytes": sum(x.get("bytes", 0) or 0 for x in window_events),
                "dns.response_bytes": sum(x.get("response_bytes", 0) or 0 for x in window_events)}

    def run(self, events: list[dict]) -> list[dict]:
        """-> list of fired events (each annotated with its group key)."""
        fired, groups = [], defaultdict(deque)
        for ev in events:
            if ev.get("source") not in self.sources:
                continue
            if not self.eval(self.rule.when.expr, ev, {}, base_only=True):
                continue
            key = ev.get(self.group, "*") if self.group else "*"
            if self.window is None:
                agg = {"netflow.bytes": ev.get("bytes"), "dns.response_bytes": ev.get("response_bytes")}
            else:
                q = groups[key]
                q.append(ev)
                while q and q[0]["ts"] < ev["ts"] - self.window:
                    q.popleft()
                agg = self.aggregates(q)
            if self.eval(self.rule.when.expr, ev, agg, base_only=False):
                fired.append({**ev, "_key": key})
        return fired


def _compares(e):
    if isinstance(e, A.BinOp):
        yield from _compares(e.left)
        yield from _compares(e.right)
    elif isinstance(e, A.Not):
        yield from _compares(e.operand)
    else:
        yield e


# ------------------------------------------------------------------ scoring
def score(rule: A.Rule, events: list[dict], attack_labels=None) -> dict:
    runner = RuleRunner(rule)
    is_attack = (lambda lab: lab.lower() not in BENIGN) if not attack_labels else \
        (lambda lab: lab.lower() in {a.lower() for a in attack_labels})
    relevant = [e for e in events if e.get("source") in runner.sources]
    fired = runner.run(events)
    tp = sum(1 for e in fired if is_attack(e["label"]))
    attack_events = sum(1 for e in relevant if is_attack(e["label"]))
    entity = runner.group or "src_ip"
    attackers = {e.get(entity) for e in relevant if is_attack(e["label"]) and e.get(entity)}
    flagged = {e.get(entity) for e in fired if e.get(entity)}
    hours = max((events[-1]["ts"] - events[0]["ts"]) / 3600, 1e-9) if events else 1

    def pr(t, p, a):
        prec = t / p if p else 0.0
        rec = t / a if a else 0.0
        return prec, rec, (2 * prec * rec / (prec + rec) if prec + rec else 0.0)

    ep, er, ef = pr(tp, len(fired), attack_events)
    xp, xr, xf = pr(len(flagged & attackers), len(flagged), len(attackers))
    return {"rule": rule.name, "events": len(relevant), "attack_events": attack_events,
            "alerts": len(fired), "alerts_per_hour": len(fired) / hours,
            "event_precision": ep, "event_recall": er, "event_f1": ef,
            "entity": entity, "attackers": len(attackers), "flagged": len(flagged),
            "entity_tp": len(flagged & attackers),
            "entity_precision": xp, "entity_recall": xr, "entity_f1": xf}


def main(args) -> int:
    events = load_events(args.data, args.format)
    labels = [x.strip() for x in args.attack.split(",")] if args.attack else None
    span = (events[-1]["ts"] - events[0]["ts"]) / 3600 if events else 0
    counts = defaultdict(int)
    for e in events:
        counts[e["label"]] += 1
    print(f"{args.data}: {len(events):,} events over {span:.1f} h; labels: "
          + ", ".join(f"{k} {v:,}" for k, v in sorted(counts.items(), key=lambda kv: -kv[1])))
    print(f"Positives: {', '.join(labels) if labels else 'per rule (# Targets: line), else every non-benign label'}\n")
    rc = 0
    rows = []
    for path in args.rules:
        src = open(path, encoding="utf-8").read()
        # "# Targets: LabelA, LabelB" in a rule file names the attack labels that rule is meant to catch
        targets = labels
        for line in src.splitlines():
            if line.strip().lower().startswith("# targets:") and not labels:
                targets = [x.strip() for x in line.split(":", 1)[1].split(",") if x.strip()]
        try:
            prog = parse(src)
        except DSLError as e:
            print(f"{path}:{e}  (not replayed)")
            rc = 1
            continue
        diags = check(prog)
        if diags:
            print(f"{path}: rejected by the verifier, not replayed: " + "; ".join(str(d).splitlines()[0] for d in diags))
            rc = 1
            continue
        for rule in prog.rules:
            rows.append({**score(rule, events, targets), "targets": ", ".join(targets) if targets else "all attacks"})
    if rows:
        print("| Rule | Positives | Alerts | Event precision | Event recall | Attackers flagged | Entity precision | Entity recall |")
        print("|---|---|---|---|---|---|---|---|")
        for s in rows:
            print(f"| {s['rule']} | {s['targets']} | {s['alerts']:,} | {s['event_precision']:.3f} | {s['event_recall']:.3f} | "
                  f"{s['entity_tp']}/{s['attackers']} ({s['entity']}) | {s['entity_precision']:.3f} | "
                  f"{s['entity_recall']:.3f} |")
    sys.stdout.flush()
    return rc
