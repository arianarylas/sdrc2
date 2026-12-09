"""Code generator: verified AST -> Sigma detection rule + firewall/response actions.

Only ASTs that passed the semantic analyzer should reach this module (the CLI
enforces that). Output per rule:
  * Sigma YAML: a base detection rule, plus a correlation rule when the rule
    counts events over a time window (Sigma 2 correlations).
  * Response plan: ufw commands for block, and the hand-off for actions
    Sigma cannot express (quarantine, disable_account, log).
"""
from __future__ import annotations

import uuid

import yaml

from . import ast_nodes as A
from . import registry as R

LOGSOURCE = {
    "auth": {"category": "authentication"},
    "dns": {"category": "dns"},
    "netflow": {"category": "network_connection"},
    "endpoint": {"category": "process_creation"},
}
# Count fields are not columns in the logs: each is a count of base events.
# field -> (correlation type, base-event selection, distinct-value field for value_count)
COUNT_FIELDS = {
    "auth.failed_logins": ("event_count", {"success": False}, None),
    "dns.query_count": ("event_count", {"query|exists": True}, None),
    "netflow.distinct_ports": ("value_count", {"dst_port|exists": True}, "dst_port"),
    "netflow.flows": ("event_count", {"dst_port|exists": True}, None),
}
OPS = {">": "gt", ">=": "gte", "<": "lt", "<=": "lte"}
CORR_OPS = {">": "gt", ">=": "gte", "<": "lt", "<=": "lte", "==": "eq", "!=": "neq"}
SIGMA_UNIT = {"s": "s", "min": "m", "h": "h"}


class CodegenError(Exception):
    pass


def _base(q: A.Quantity):
    """Quantity -> number in base units (bytes, seconds, events)."""
    v = q.value * (R.UNITS[q.unit][1] if q.unit else 1)
    return int(v) if float(v).is_integer() else v


def _timespan(q: A.Quantity) -> str:
    return f"{int(q.value)}{SIGMA_UNIT[q.unit]}"


def _conjuncts(e):
    """Flatten a top-level AND chain."""
    if isinstance(e, A.BinOp) and e.op == "AND":
        return _conjuncts(e.left) + _conjuncts(e.right)
    return [e]


def _and(parts):
    out = parts[0]
    for p in parts[1:]:
        out = A.BinOp(op="AND", left=out, right=p)
    return out


class _Detection:
    def __init__(self):
        self.selections: dict[str, dict] = {}

    def add(self, sel: dict) -> str:
        name = f"sel{len(self.selections) + 1}"
        self.selections[name] = sel
        return name

    def cond(self, e, top: bool = True) -> str:
        if isinstance(e, A.BinOp):
            s = f"{self.cond(e.left, False)} {e.op.lower()} {self.cond(e.right, False)}"
            return s if top else f"({s})"
        if isinstance(e, A.Not):
            return f"not {self.cond(e.operand, False)}"
        return self.compare(e)

    def compare(self, c: A.Compare) -> str:
        key, v = c.field.name, c.value
        if isinstance(v, A.Quantity):
            val = _base(v)
        elif isinstance(v, A.LiteralValue):
            val = v.value
        else:
            raise CodegenError(f"{c.pos.line}:{c.pos.col}: cannot compile a field compared to an identifier")
        if c.op == "IN":
            return self.add({f"{key}|cidr": val})
        if c.op in OPS:
            return self.add({f"{key}|{OPS[c.op]}": val})
        name = self.add({key: val})
        return f"not {name}" if c.op == "!=" else name


def _level(rule: A.Rule) -> str:
    for a in rule.actions:
        if a.name == "alert":
            for g in a.args:
                if g.name == "severity":
                    return g.value.value
    return "informational"


def to_sigma(rule: A.Rule) -> list[dict]:
    """Return the Sigma documents (base rule [+ correlation]) for one rule."""
    w = rule.when
    sources = set()
    _collect_sources(w.expr, sources)
    if len(sources) != 1:
        raise CodegenError(f"rule {rule.name}: Sigma needs one log source, got {sorted(sources)}")
    source = sources.pop()

    parts = _conjuncts(w.expr)
    counts = [p for p in parts if isinstance(p, A.Compare)
              and f"{p.field.source}.{p.field.name}" in COUNT_FIELDS]
    _reject_nested_counts(w.expr, top_level=set(map(id, counts)))
    if len(counts) > 1:
        raise CodegenError(f"rule {rule.name}: only one count condition per rule is supported")
    others = [p for p in parts if p not in counts]

    # A byte total compared over a window -> value_sum correlation.
    sums = [p for p in others if w.window is not None and isinstance(p, A.Compare)
            and R.FIELDS[p.field.source].get(p.field.name) == R.BYTES and p.op in OPS]
    if counts and sums:
        raise CodegenError(f"rule {rule.name}: cannot combine a count and a byte total in one correlation")
    others = [p for p in others if p not in sums]

    det = _Detection()
    corr = None
    if counts:
        c = counts[0]
        ctype, base_sel, vfield = COUNT_FIELDS[f"{c.field.source}.{c.field.name}"]
        if w.window is None:
            raise CodegenError(f"rule {rule.name}: a count condition needs WITHIN")
        base_name = det.add(dict(base_sel))
        cond = base_name + (f" and {det.cond(_and(others), False)}" if others else "")
        corr = {"type": ctype, "op": CORR_OPS[c.op], "n": _base(c.value), "field": vfield}
    elif sums:
        s = sums[0]
        base_name = det.add({f"{s.field.name}|exists": True})
        cond = base_name + (f" and {det.cond(_and(others), False)}" if others else "")
        corr = {"type": "value_sum", "op": CORR_OPS[s.op], "n": _base(s.value), "field": s.field.name}
    else:
        cond = det.cond(w.expr)

    rid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"sdrc/{rule.name}"))
    base = {
        "title": rule.name.replace("_", " ").capitalize(),
        "id": rid,
        "name": f"{rule.name}_events" if corr else rule.name,
        "status": "experimental",
        "description": f"Generated by sdrc from rule {rule.name} (verified AST).",
        "logsource": LOGSOURCE[source],
        "detection": {**det.selections, "condition": cond},
        "level": _level(rule),
    }
    if not corr:
        if w.window is not None or w.group_by:
            base["description"] += (" Every condition matches a single event, so WITHIN/FROM SAME"
                                    " add nothing here and are not emitted.")
        return [base]
    correlation = {"type": corr["type"], "rules": [base["name"]]}
    if w.group_by:
        correlation["group-by"] = [w.group_by]
    correlation["timespan"] = _timespan(w.window)
    condition = {corr["op"]: corr["n"]}
    if corr["field"]:
        condition["field"] = corr["field"]
    correlation["condition"] = condition
    corr_doc = {
        "title": rule.name.replace("_", " ").capitalize(),
        "id": str(uuid.uuid5(uuid.NAMESPACE_URL, f"sdrc/{rule.name}/correlation")),
        "status": "experimental",
        "correlation": correlation,
        "level": _level(rule),
    }
    if corr["type"] == "value_sum":
        corr_doc["description"] = "value_sum is a newer Sigma correlation type; check your backend supports it."
    return [base, corr_doc]


def _collect_sources(e, out: set) -> None:
    if isinstance(e, A.BinOp):
        _collect_sources(e.left, out); _collect_sources(e.right, out)
    elif isinstance(e, A.Not):
        _collect_sources(e.operand, out)
    else:
        out.add(e.field.source)


def _reject_nested_counts(e, top_level: set) -> None:
    if isinstance(e, A.BinOp):
        _reject_nested_counts(e.left, top_level); _reject_nested_counts(e.right, top_level)
    elif isinstance(e, A.Not):
        _reject_nested_counts(e.operand, top_level)
    elif f"{e.field.source}.{e.field.name}" in COUNT_FIELDS and id(e) not in top_level:
        raise CodegenError(f"{e.pos.line}:{e.pos.col}: a count condition must be joined to the rule with AND, "
                           "not placed under OR or NOT")


def to_response(rule: A.Rule) -> list[str]:
    """Response actions as shell commands / hand-off notes. {field} = filled in per alert."""
    tag = f"sdrc:{rule.name}"
    out = []
    for a in rule.actions:
        args = {g.name: g.value for g in a.args}
        if a.name == "block":
            t = args["target"]
            target = "{" + t.name + "}" if isinstance(t, A.IdentRef) else t.value
            minutes = max(1, int(_base(args["duration"]) // 60))
            out.append(f"ufw insert 1 deny from {target} comment '{tag}'")
            out.append(f"echo \"ufw delete deny from {target}\" | at now + {minutes} minutes")
        elif a.name == "quarantine":
            out.append(f"# quarantine host {{host}} via the EDR integration  [{tag}]")
        elif a.name == "disable_account":
            out.append(f"# disable account {{user}} via the identity provider  [{tag}]")
        elif a.name == "log":
            msg = args["message"].value if "message" in args else rule.name
            out.append(f"logger -t sdrc \"{msg}\"")
    return out


def compile_rule(rule: A.Rule) -> str:
    docs = to_sigma(rule)
    sigma = "---\n".join(yaml.safe_dump(d, sort_keys=False, default_flow_style=False) for d in docs)
    resp = to_response(rule)
    text = f"# ===== Sigma rule: {rule.name} =====\n{sigma}"
    if resp:
        text += f"# ===== Response actions: {rule.name} =====\n" + "\n".join(resp) + "\n"
    return text


def compile_program(prog: A.Program) -> str:
    return "\n".join(compile_rule(r) for r in prog.rules)
