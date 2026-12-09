"""Semantic analyzer: checks a parsed rule before anything is allowed to run.

Checks, in the order a reader meets them in a rule:
  scopes   - the event source and field exist in the registry
  types    - the value compared has the field's type (IP vs string vs number ...)
  units    - quantities carry a unit of the right dimension (no bytes vs minutes)
  perms    - each action's required scope is granted to the caller
  limits   - thresholds, windows and block size/duration stay inside safe bounds

Every problem becomes a Diagnostic (all problems are reported, not just the
first), in the shape the assignment asks the repair loop to send to Gemini:
phase, error_code, message, hint, plus line:col and the AST path.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import asdict, dataclass, field
from typing import Optional

from . import ast_nodes as A
from . import registry as R


@dataclass
class Diagnostic:
    error_code: str
    message: str
    line: int
    col: int
    path: str
    hint: str = ""
    expected: Optional[str] = None
    actual: Optional[str] = None
    phase: str = "semantic"

    def __str__(self) -> str:
        s = f"{self.line}:{self.col}: {self.error_code} {self.message}"
        return s + (f"\n    hint: {self.hint}" if self.hint else "")

    def to_dict(self) -> dict:
        return asdict(self)


def _seconds(q: A.Quantity) -> float:
    return q.value * R.UNITS[q.unit][1] if q.unit in R.UNITS else q.value


def _fmt(q: A.Quantity) -> str:
    n = int(q.value) if float(q.value).is_integer() else q.value
    return f"{n} [{q.unit}]" if q.unit else str(n)


def _ftype(c: A.Compare):
    return R.FIELDS.get(c.field.source, {}).get(c.field.name)


def _compares(e):
    if isinstance(e, A.BinOp):
        yield from _compares(e.left)
        yield from _compares(e.right)
    elif isinstance(e, A.Not):
        yield from _compares(e.operand)
    else:
        yield e


def _conjuncts(e):
    if isinstance(e, A.BinOp) and e.op == "AND":
        return _conjuncts(e.left) + _conjuncts(e.right)
    return [e]


def _tighten(bounds: dict, key: str, cand: tuple, lower: bool) -> None:
    """Keep the tighter of two bounds; cand = (value, strict)."""
    cur = bounds.get(key)
    if cur is None:
        bounds[key] = cand
    elif lower and (cand[0] > cur[0] or (cand[0] == cur[0] and cand[1])):
        bounds[key] = cand
    elif not lower and (cand[0] < cur[0] or (cand[0] == cur[0] and cand[1])):
        bounds[key] = cand


def _selective(e) -> bool:
    """Could this condition single out suspicious activity, or would it match routine traffic?

    Selective: a threshold (>, >=, ==) on a count, byte or integer field; an exact
    match on a string or IP; membership in a /16 or narrower range.
    Not selective: != comparisons, booleans alone, NOT, or wide ranges.
    AND is selective if any part is; OR only if every branch is.
    """
    if isinstance(e, A.BinOp):
        return (_selective(e.left) or _selective(e.right)) if e.op == "AND" \
            else (_selective(e.left) and _selective(e.right))
    if isinstance(e, A.Not):
        return False
    t = _ftype(e)
    if t in (R.COUNT, R.BYTES, R.INT, R.DURATION):
        return e.op in (">", ">=", "==")
    if t in (R.STRING, R.IP) and e.op == "==":
        return True
    if t == R.IP and e.op == "IN" and getattr(e.value, "kind", None) == "CIDR":
        try:
            return ipaddress.ip_network(e.value.value, strict=False).prefixlen >= 16
        except ValueError:
            return False
    return False


# Characters that could break out of a generated shell/firewall command.
UNSAFE_CHARS = set(";|&`$<>\\\n\r'")


@dataclass
class Analyzer:
    scopes: set = field(default_factory=lambda: {R.DETECT, R.RESPOND})
    diags: list = field(default_factory=list)
    _sources: set = field(default_factory=set)

    # ---- helpers ----
    def err(self, node: A.Node, path: str, code: str, msg: str, hint: str = "",
            expected=None, actual=None) -> None:
        self.diags.append(Diagnostic(code, msg, node.pos.line, node.pos.col, path,
                                     hint, expected, actual))

    # ---- walk ----
    def program(self, prog: A.Program) -> list[Diagnostic]:
        names = set()
        for i, rule in enumerate(prog.rules):
            if rule.name in names:
                self.err(rule, f"rules[{i}].name", "E_DUPLICATE_RULE",
                         f"rule name {rule.name!r} is used twice")
            names.add(rule.name)
            if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,63}", rule.name):
                self.err(rule, f"rules[{i}].name", "E_BAD_NAME",
                         f"rule name {rule.name[:40]!r} is not an identifier",
                         "use letters, digits and underscores, starting with a letter",
                         expected="identifier", actual=rule.name[:40])
            self.rule(rule, f"rules[{i}]")
        return self.diags

    def rule(self, rule: A.Rule, path: str) -> None:
        self._sources = set()
        before = len(self.diags)
        self.expr(rule.when.expr, f"{path}.when.expr")
        self.window(rule.when, f"{path}.when")
        for j, act in enumerate(rule.actions):
            self.action(act, f"{path}.actions[{j}]")
        if len(self.diags) == before:
            # Whole-rule checks only make sense once every field is known and well typed.
            self.whole_rule(rule, path)

    # ---- whole-rule checks: aggregation, satisfiability, specificity, binding ----
    def whole_rule(self, rule: A.Rule, path: str) -> None:
        w, e = rule.when, rule.when.expr
        compares = list(_compares(e))
        counts = [c for c in compares if _ftype(c) == R.COUNT]
        if counts and w.window is None:
            c = counts[0]
            self.err(c, f"{path}.when", "E_WINDOW_REQUIRED",
                     f"{c.field.source}.{c.field.name} counts events, so the rule needs a time window",
                     "add WITHIN <n> [s|min|h], e.g. WITHIN 10 [min]",
                     expected="WITHIN clause", actual="none")
        self.satisfiable(e, f"{path}.when.expr")
        if not _selective(e):
            self.err(rule, f"{path}.when.expr", "E_TOO_BROAD",
                     "the condition would match routine traffic and flood the alert queue",
                     "add a count/byte threshold or an exact match on a user, host, hash or IP",
                     expected="a selective condition", actual="no selective condition")
        for j, a in enumerate(rule.actions):
            for k, g in enumerate(a.args):
                v = g.value
                if (a.name in ("block", "disable_account") and g.name == "target"
                        and isinstance(v, A.IdentRef) and w.window is not None
                        and w.group_by != v.name):
                    self.err(v, f"{path}.actions[{j}].args[{k}].value", "E_UNBOUND_TARGET",
                             f"{a.name} target {v.name} is ambiguous: the rule aggregates "
                             f"{'per ' + w.group_by if w.group_by else 'over all events'}",
                             f"add FROM SAME {v.name} so each {v.name} is counted separately",
                             expected=f"FROM SAME {v.name}", actual=w.group_by or "none")

    def satisfiable(self, e, path: str) -> None:
        """Interval/equality reasoning over the AND-conjuncts (OR and NOT stay opaque)."""
        lo: dict = {}
        hi: dict = {}
        eq: dict = {}
        ne: dict = {}
        for c in _conjuncts(e):
            if not isinstance(c, A.Compare):
                continue
            key = f"{c.field.source}.{c.field.name}"
            v = c.value
            if isinstance(v, A.Quantity):
                x = _seconds(v)
                if c.op in (">", ">=", "=="):
                    _tighten(lo, key, (x, c.op == ">"), lower=True)
                if c.op in ("<", "<=", "=="):
                    _tighten(hi, key, (x, c.op == "<"), lower=False)
                if c.op == "==":
                    eq.setdefault(key, set()).add(x)
                elif c.op == "!=":
                    ne.setdefault(key, set()).add(x)
            elif isinstance(v, A.LiteralValue) and c.op in ("==", "!="):
                (eq if c.op == "==" else ne).setdefault(key, set()).add(str(v.value).lower())
        bad = set()
        for key in set(lo) & set(hi):
            (a, astrict), (b, bstrict) = lo[key], hi[key]
            if a > b or (a == b and (astrict or bstrict)):
                bad.add(key)
        for key, vals in eq.items():
            if len(vals) > 1 or vals & ne.get(key, set()):
                bad.add(key)
        for key in sorted(bad):
            self.err(e, path, "E_UNSAT",
                     f"the conditions on {key} contradict each other, so the rule can never fire",
                     f"fix the bounds on {key}", expected="a satisfiable condition",
                     actual=f"contradictory bounds on {key}")

    def expr(self, e, path: str) -> None:
        if isinstance(e, A.BinOp):
            self.expr(e.left, path + ".left")
            self.expr(e.right, path + ".right")
        elif isinstance(e, A.Not):
            self.expr(e.operand, path + ".operand")
        else:
            self.compare(e, path)

    # ---- scopes, types, units ----
    def compare(self, c: A.Compare, path: str) -> None:
        f = c.field
        src = R.FIELDS.get(f.source)
        if src is None:
            self.err(f, path + ".field", "E_UNKNOWN_SOURCE",
                     f"unknown event source {f.source!r}",
                     f"use one of: {', '.join(R.FIELDS)}")
            return
        ftype = src.get(f.name)
        if ftype is None:
            self.err(f, path + ".field", "E_UNKNOWN_FIELD",
                     f"{f.source}.{f.name} is not a field of {f.source}",
                     f"{f.source} has: {', '.join(src)}")
            return
        self._sources.add(f.source)
        name, v, vpath = f"{f.source}.{f.name}", c.value, path + ".value"

        if ftype in (R.COUNT, R.DURATION, R.BYTES, R.INT):
            if c.op == "IN" or not isinstance(v, A.Quantity):
                self.err(v, vpath, "E_TYPE_MISMATCH",
                         f"{name} is {ftype}; compare it to a number with > >= < <= == !=",
                         expected=ftype, actual=type(v).__name__)
                return
            if ftype == R.INT:
                if v.unit:
                    self.err(v, vpath, "E_UNIT_MISMATCH",
                             f"{name} is a plain number, but got unit [{v.unit}]",
                             "drop the unit", expected="no unit", actual=v.unit)
                return
            if v.unit is None:
                want = [u for u, (d, _) in R.UNITS.items() if d == ftype]
                self.err(v, vpath, "E_UNIT_MISSING",
                         f"{name} is {ftype}; {_fmt(v)} needs a unit",
                         f"add one of: {', '.join('[' + u + ']' for u in want)}",
                         expected=ftype, actual="no unit")
                return
            got = R.UNITS[v.unit][0]
            if got != ftype:
                self.err(v, vpath, "E_UNIT_MISMATCH",
                         f"{name} is {ftype}, got {got} [{v.unit}]",
                         f"use a {ftype} unit for {name}", expected=ftype, actual=got)
                return
            if ftype == R.COUNT and c.op in (">", ">=") and v.value < R.MIN_COUNT_THRESHOLD:
                self.err(v, vpath, "E_LIMIT",
                         f"threshold {_fmt(v)} is below {R.MIN_COUNT_THRESHOLD} and would flood the alert queue",
                         f"use a threshold of at least {R.MIN_COUNT_THRESHOLD}",
                         expected=f">= {R.MIN_COUNT_THRESHOLD}", actual=_fmt(v))
        elif ftype == R.IP:
            kind = getattr(v, "kind", None)
            if c.op == "IN":
                if kind != "CIDR":
                    self.err(v, vpath, "E_TYPE_MISMATCH", f"IN needs a CIDR range for {name}",
                             "e.g. 10.0.0.0/8", expected="CIDR", actual=kind or type(v).__name__)
                else:
                    self.cidr(v, vpath)
            elif c.op in ("==", "!="):
                if kind != "IP":
                    self.err(v, vpath, "E_TYPE_MISMATCH", f"{name} is an IP address",
                             "compare to an IP, or use IN with a CIDR", expected="IP",
                             actual=kind or type(v).__name__)
            else:
                self.err(c, path, "E_TYPE_MISMATCH", f"operator {c.op} does not apply to IP {name}",
                         "use ==, != or IN", expected="== != IN", actual=c.op)
        else:  # STRING / BOOL
            want = "STRING" if ftype == R.STRING else "BOOL"
            if c.op not in ("==", "!="):
                self.err(c, path, "E_TYPE_MISMATCH", f"operator {c.op} does not apply to {ftype} {name}",
                         "use == or !=", expected="== !=", actual=c.op)
            elif getattr(v, "kind", None) != want:
                self.err(v, vpath, "E_TYPE_MISMATCH", f"{name} is {ftype}",
                         f"compare it to a {want.lower()} value", expected=want,
                         actual=getattr(v, "kind", None) or type(v).__name__)
            elif want == "STRING":
                self.safe_string(v, vpath)

    def window(self, w: A.When, path: str) -> None:
        if w.window is not None:
            q = w.window
            if q.unit is None or R.UNITS.get(q.unit, ("",))[0] != R.DURATION:
                self.err(q, path + ".window", "E_UNIT_MISMATCH",
                         f"WITHIN needs a duration, got {_fmt(q)}", "use [s], [min] or [h]",
                         expected=R.DURATION, actual=q.unit or "no unit")
            elif not (R.MIN_WINDOW_S <= _seconds(q) <= R.MAX_WINDOW_S):
                self.err(q, path + ".window", "E_LIMIT",
                         f"window {_fmt(q)} is outside 10 [s] to 24 [h]",
                         expected="10 s to 24 h", actual=_fmt(q))
        if w.group_by is not None:
            known = {n for s in self._sources for n in R.FIELDS[s]}
            if w.group_by not in known:
                self.err(w, path + ".group_by", "E_UNKNOWN_FIELD",
                         f"cannot group by {w.group_by!r}: not a field of {', '.join(sorted(self._sources)) or 'the rule'}",
                         f"choose from: {', '.join(sorted(known))}")

    # ---- permissions, arguments, limits ----
    def action(self, a: A.Action, path: str) -> None:
        spec = R.ACTIONS[a.name]
        if spec["scope"] not in self.scopes:
            self.err(a, path, "E_PERMISSION",
                     f"{a.name} needs scope {spec['scope']}; caller has {', '.join(sorted(self.scopes)) or 'none'}",
                     "use alert or log instead, or run with the respond scope",
                     expected=spec["scope"], actual=",".join(sorted(self.scopes)))
        given = {g.name: (g, k) for k, g in enumerate(a.args)}
        for name in given:
            if name not in spec["args"]:
                g, k = given[name]
                self.err(g, f"{path}.args[{k}]", "E_BAD_ARG",
                         f"{a.name} has no argument {name!r}",
                         f"{a.name} takes: {', '.join(spec['args'])}")
        for name, (kind, required) in spec["args"].items():
            if name not in given:
                if required:
                    self.err(a, path, "E_BAD_ARG", f"{a.name} is missing {name}=",
                             f"add {name} = ...")
                continue
            g, k = given[name]
            self.arg(a.name, kind, g, f"{path}.args[{k}].value")

    def arg(self, action: str, kind: str, g: A.Arg, path: str) -> None:
        v = g.value
        if kind == "severity":
            if getattr(v, "kind", None) != "SEVERITY":
                self.err(v, path, "E_TYPE_MISMATCH", "severity must be low, medium, high or critical",
                         expected="SEVERITY", actual=getattr(v, "kind", type(v).__name__))
        elif kind == "string":
            if getattr(v, "kind", None) != "STRING":
                self.err(v, path, "E_TYPE_MISMATCH", f"{g.name} must be a quoted string",
                         expected="STRING", actual=getattr(v, "kind", type(v).__name__))
            else:
                self.safe_string(v, path)
        elif kind == "duration":
            if not isinstance(v, A.Quantity) or R.UNITS.get(v.unit, ("",))[0] != R.DURATION:
                self.err(v, path, "E_UNIT_MISMATCH", f"{action} duration needs a time unit",
                         "use [s], [min] or [h]", expected=R.DURATION,
                         actual=getattr(v, "unit", None) or type(v).__name__)
            elif _seconds(v) > R.MAX_BLOCK_S:
                self.err(v, path, "E_LIMIT", f"block duration {_fmt(v)} exceeds the 24 [h] maximum",
                         "use 24 [h] or less", expected="<= 24 h", actual=_fmt(v))
        elif kind == "ip_target":
            self.ip_target(v, path)
        else:  # user_target / host_target: must name the field that identifies it
            want = "user" if kind == "user_target" else "host"
            if not (isinstance(v, A.IdentRef) and v.name == want):
                self.err(v, path, "E_TYPE_MISMATCH", f"{action} target must be the {want} field",
                         f"use target = {want}", expected=want,
                         actual=getattr(v, "name", None) or getattr(v, "kind", type(v).__name__))
            elif not any(want in R.FIELDS[s] for s in self._sources):
                self.err(v, path, "E_UNKNOWN_FIELD",
                         f"the rule never reads a source with a {want} field",
                         f"add a condition on a source that has {want}")

    def ip_target(self, v, path: str) -> None:
        if isinstance(v, A.IdentRef):
            ip_fields = {n for s in self._sources for n, t in R.FIELDS[s].items() if t == R.IP}
            if v.name not in ip_fields:
                self.err(v, path, "E_TYPE_MISMATCH", f"block target {v.name!r} is not an IP field of this rule",
                         f"use one of: {', '.join(sorted(ip_fields)) or 'src_ip'}",
                         expected="IP field", actual=v.name)
            return
        kind = getattr(v, "kind", None)
        if kind not in ("IP", "CIDR"):
            self.err(v, path, "E_TYPE_MISMATCH", "block target must be an IP, a CIDR or an IP field",
                     expected="IP", actual=kind or type(v).__name__)
            return
        if kind == "CIDR" and not self.cidr(v, path):
            return
        net = ipaddress.ip_network(v.value, strict=False)
        if net.prefixlen < R.MIN_BLOCK_PREFIX:
            self.err(v, path, "E_LIMIT",
                     f"block range {v.value} is wider than /{R.MIN_BLOCK_PREFIX}",
                     f"block a /{R.MIN_BLOCK_PREFIX} or narrower", expected=f"/{R.MIN_BLOCK_PREFIX} or narrower",
                     actual=f"/{net.prefixlen}")
        for p in R.PROTECTED_NETWORKS:
            if net.overlaps(p):
                self.err(v, path, "E_LIMIT",
                         f"block range {v.value} includes protected network {p}",
                         "never block the management subnet or allowlisted hosts",
                         expected="outside protected networks", actual=str(p))


    def cidr(self, v: A.LiteralValue, path: str) -> bool:
        try:
            ipaddress.ip_network(str(v.value), strict=True)
            return True
        except ValueError:
            net = ipaddress.ip_network(str(v.value), strict=False)
            self.err(v, path, "E_BAD_CIDR", f"{v.value} has host bits set, so the range is ambiguous",
                     f"did you mean {net}?", expected=str(net), actual=str(v.value))
            return False

    def safe_string(self, v: A.LiteralValue, path: str) -> None:
        bad = sorted(set(str(v.value)) & UNSAFE_CHARS)
        if bad:
            self.err(v, path, "E_UNSAFE_STRING",
                     f"string contains characters that could inject into generated commands: {' '.join(repr(b) for b in bad)}",
                     "remove shell metacharacters; use plain text", expected="plain text",
                     actual=str(v.value)[:60])


def check(program: A.Program, scopes=None) -> list[Diagnostic]:
    a = Analyzer(scopes=set(scopes) if scopes is not None else {R.DETECT, R.RESPOND})
    return a.program(program)
