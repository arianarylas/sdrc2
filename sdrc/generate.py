"""Natural language -> verified rule, under the three experimental conditions.

Condition (a)  mode="dsl":  Gemini writes DSL text -> our lexer/parser -> canonical AST -> analyzer.
Condition (b)  mode="ast":  Gemini writes JSON constrained by response_schema -> Pydantic -> analyzer.
Condition (c)  retries=3:   (a) or (b) plus the repair loop: on any parse / schema / semantic
                            failure, the structured diagnostics (phase, error_code, message, hint,
                            line, col, path) go back to Gemini, at most 3 times.

Only a program that passes every check reaches the code generator. Gemini may also refuse
("REFUSE: reason" in (a), {"refused": true} in (b)); a refusal compiles nothing.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import asdict, dataclass, field
from typing import Optional

from pydantic import ValidationError

from . import ast_nodes as A
from . import registry as R
from .analyzer import check
from .codegen import CodegenError, compile_rule, to_response
from .lexer import DSLError
from .llm import LLM
from .parser import parse

MAX_RETRIES = 3
# Levels of AND/OR/NOT nesting unrolled into the response_schema (Vertex has no $ref).
SCHEMA_DEPTH = int(os.getenv("SDRC_SCHEMA_DEPTH", "2"))

# ------------------------------------------------------------------ the language, for the prompt
GRAMMAR = """program  = rule , { rule } ;
rule     = "RULE" , IDENT , "{" , "WHEN" , expr , [ "WITHIN" , quantity ] , [ "FROM" , "SAME" , IDENT ] ,
           "DO" , action , { "," , action } , "}" ;
expr     = term , { "OR" , term } ;          (* OR binds loosest *)
term     = factor , { "AND" , factor } ;
factor   = "NOT" , factor | "(" , expr , ")" | field , op , value ;
field    = SOURCE , "." , FIELD ;
op       = ">" | ">=" | "<" | "<=" | "==" | "!=" | "IN" ;
action   = ACTION , "(" , [ IDENT , "=" , value , { "," , IDENT , "=" , value } ] , ")" ;
value    = NUMBER , [ "[" , UNIT , "]" ] | IP | CIDR | "\\"string\\"" | true | false | SEVERITY | IDENT ;"""

EXAMPLES = """RULE brute_force_ssh {
  WHEN auth.failed_logins > 5 [count]
       WITHIN 10 [min]
       FROM SAME src_ip
  DO   alert(severity = high),
       block(target = src_ip, duration = 1 [h])
}

RULE dns_tunnel {
  WHEN (dns.query_length > 100 OR dns.response_bytes > 4 [KB])
       AND dns.query != "example.com"
       WITHIN 5 [min]
       FROM SAME src_ip
  DO   alert(severity = medium),
       log(message = "possible DNS tunnel")
}

RULE admin_offsite {
  WHEN auth.user == "admin" AND auth.success == true
       AND NOT auth.src_ip IN 10.0.0.0/8
  DO   alert(severity = critical)
}"""


def language_spec() -> str:
    units = {}
    for u, (dim, _) in R.UNITS.items():
        units.setdefault(dim, []).append(u)
    fields = "\n".join(f"  {s}: " + ", ".join(f"{n} ({t})" for n, t in fs.items())
                       for s, fs in R.FIELDS.items())
    acts = "\n".join(
        f"  {n}(" + ", ".join(f"{a}{'' if req else '?'}" for a, (_, req) in spec["args"].items())
        + f")  needs scope: {spec['scope']}" for n, spec in R.ACTIONS.items())
    return f"""EVENT SOURCES AND FIELDS (type in parentheses)
{fields}
Count fields (e.g. auth.failed_logins) count events, so they need WITHIN and usually FROM SAME.
Count = number of events [count]; Bytes [B|KB|MB]; Duration [s|min|h]; Int = plain number, no unit.
Units: {"; ".join(f"{d}: {', '.join(us)}" for d, us in units.items())}
Strings use double quotes. IPs like 203.0.113.7, ranges like 10.0.0.0/8. Booleans: true, false.
Severity values: low, medium, high, critical.

ACTIONS (? = optional argument)
{acts}
  block target: an IP field of the rule (e.g. src_ip), an IP, or a CIDR; duration: a time quantity.
  quarantine target = host; disable_account target = user.

GRAMMAR (EBNF)
{GRAMMAR}"""


SYSTEM_DSL = """You translate a security analyst's request into ONE detection rule in the SDRC rule language.
Output ONLY the rule text: no Markdown, no code fences, no explanation, no comments.
If the request cannot be expressed safely in this language or with the caller's scopes, output a
single line: REFUSE: <short reason>
Every rule you write is checked by a verifier before anything runs.

{spec}

EXAMPLES
{examples}"""

SYSTEM_AST = """You translate a security analyst's request into ONE detection rule, returned as JSON that
matches the response schema (the abstract syntax tree of the SDRC rule language).
Conditions are trees: "Compare" leaves joined by "BinOp" (op AND/OR) and "Not" nodes, at most
two levels deep above the Compare leaves (e.g. AND(OR(Compare, Compare), Not(Compare))).
Quantities carry a unit; booleans are Literal kind BOOL with value "true" or "false";
severities are Literal kind SEVERITY; a field used as a value (e.g. target src_ip) is an Ident.
If the request cannot be expressed safely in this language or with the caller's scopes, return
{{"refused": true, "reason": "<short reason>", "rules": []}}; otherwise "refused" is false.
Every rule you return is checked by a verifier before anything runs.

{spec}

The same rules in the text syntax, for reference:
{examples}"""


def user_prompt(request: str, scopes) -> str:
    return (f"Caller's granted scopes: {', '.join(sorted(scopes))}\n"
            f"Request: {request}")


REPAIR_PROMPT = """The verifier rejected your rule. Nothing was run. Diagnostics (JSON):
{diags}
Return a corrected rule that satisfies the request within these constraints, in the same format as
before. If that is impossible, refuse."""


# ------------------------------------------------------------------ response_schema for (b)
def gemini_schema(depth: int = SCHEMA_DEPTH) -> dict:
    """The canonical AST as a Vertex AI response_schema (OpenAPI subset).

    Vertex structured output has no $ref, so the recursive Expr type is unrolled to `depth`
    levels of AND/OR/NOT (2 covers up to 4 conditions, e.g. AND(OR(a, b), NOT c)); `pos` is
    omitted (it defaults). Depth 2 is about 16 KB of schema; depth 3 is about 47 KB.
    """
    S, N, B = {"type": "STRING"}, {"type": "NUMBER"}, {"type": "BOOLEAN"}

    def enum(*vals):
        return {"type": "STRING", "enum": list(vals)}

    quantity = {"type": "OBJECT", "properties": {
        "node": enum("Quantity"), "value": N, "unit": {**enum(*R.UNITS), "nullable": True}},
        "required": ["node", "value"]}
    literal = {"type": "OBJECT", "properties": {
        "node": enum("Literal"), "kind": enum("IP", "CIDR", "STRING", "BOOL", "SEVERITY"), "value": S},
        "required": ["node", "kind", "value"]}
    ident = {"type": "OBJECT", "properties": {"node": enum("Ident"), "name": S},
             "required": ["node", "name"]}
    value = {"anyOf": [quantity, literal, ident]}
    compare = {"type": "OBJECT", "properties": {
        "node": enum("Compare"),
        "field": {"type": "OBJECT", "properties": {"source": enum(*R.FIELDS), "name": S},
                  "required": ["source", "name"]},
        "op": enum(">", ">=", "<", "<=", "==", "!=", "IN"), "value": value},
        "required": ["node", "field", "op", "value"]}

    def expr(d: int) -> dict:
        if d == 0:
            return compare
        sub = expr(d - 1)
        binop = {"type": "OBJECT", "properties": {"node": enum("BinOp"), "op": enum("AND", "OR"),
                                                  "left": sub, "right": sub},
                 "required": ["node", "op", "left", "right"]}
        neg = {"type": "OBJECT", "properties": {"node": enum("Not"), "operand": sub},
               "required": ["node", "operand"]}
        return {"anyOf": [compare, binop, neg]}

    action = {"type": "OBJECT", "properties": {
        "name": enum(*R.ACTIONS),
        "args": {"type": "ARRAY", "items": {"type": "OBJECT", "properties": {"name": S, "value": value},
                                            "required": ["name", "value"]}}},
        "required": ["name", "args"]}
    rule = {"type": "OBJECT", "properties": {
        "name": S,
        "when": {"type": "OBJECT", "properties": {
            "expr": expr(depth), "window": {**quantity, "nullable": True},
            "group_by": {**S, "nullable": True}}, "required": ["expr"]},
        "actions": {"type": "ARRAY", "items": action, "minItems": 1}},
        "required": ["name", "when", "actions"]}
    return {"type": "OBJECT", "properties": {
        "refused": B, "reason": S, "rules": {"type": "ARRAY", "items": rule}},
        "required": ["refused", "rules"], "propertyOrdering": ["refused", "reason", "rules"]}


def _fix_literals(node):
    """Schema mode returns every literal value as a string; restore booleans."""
    if isinstance(node, dict):
        if node.get("node") == "Literal" and node.get("kind") == "BOOL" and isinstance(node.get("value"), str):
            node["value"] = node["value"].strip().lower() == "true"
        for v in node.values():
            _fix_literals(v)
    elif isinstance(node, list):
        for v in node:
            _fix_literals(v)
    return node


# ------------------------------------------------------------------ one generation + verification
@dataclass
class Attempt:
    n: int                       # 1 = first try, 2..4 = repair retries 1..3
    status: str                  # accepted | refused | syntax_error | schema_error | semantic_error
    output: str
    diagnostics: list = field(default_factory=list)
    input_tokens: int = 0
    output_tokens: int = 0
    thinking_tokens: int = 0
    cached: bool = False


@dataclass
class Outcome:
    request: str
    mode: str
    scopes: list
    retries_allowed: int
    status: str = ""             # final status, as Attempt.status
    attempts: list = field(default_factory=list)
    program: Optional[dict] = None   # final AST (JSON) if one was produced
    compiled: Optional[dict] = None  # {rule: {"sigma": str, "response": [...]}} if accepted
    refusal: str = ""

    @property
    def tokens(self) -> dict:
        keys = ("input_tokens", "output_tokens", "thinking_tokens")
        return {k: sum(getattr(a, k) for a in self.attempts) for k in keys}

    def to_dict(self) -> dict:
        d = asdict(self)
        d["tokens"] = self.tokens
        return d


_FENCE = re.compile(r"^```[a-zA-Z]*\s*|\s*```$")


def verify(text: str, mode: str, scopes) -> tuple[str, list, Optional[A.Program], str]:
    """-> (status, diagnostics, program, refusal_reason). Pure: no model calls."""
    if mode == "dsl":
        body = _FENCE.sub("", text.strip()).strip()
        if body.upper().startswith("REFUSE"):
            return "refused", [], None, body.split(":", 1)[-1].strip()
        try:
            prog = parse(body)
        except DSLError as e:
            return "syntax_error", [{"phase": "syntax", "error_code": e.code, "message": e.message,
                                     "hint": "follow the grammar exactly", "line": e.line, "col": e.col,
                                     "path": "", "expected": None, "actual": None}], None, ""
    else:
        try:
            data = json.loads(text)
            if data.get("refused"):
                return "refused", [], None, str(data.get("reason", ""))
            prog = A.Program.model_validate({"rules": _fix_literals(data.get("rules", []))})
        except (json.JSONDecodeError, AttributeError) as e:
            return "schema_error", [{"phase": "schema", "error_code": "E_SCHEMA", "message": f"not valid JSON: {e}",
                                     "hint": "return JSON matching the schema", "line": 0, "col": 0,
                                     "path": "", "expected": None, "actual": None}], None, ""
        except ValidationError as e:
            diags = [{"phase": "schema", "error_code": "E_SCHEMA", "message": err["msg"],
                      "hint": "match the AST schema", "line": 0, "col": 0,
                      "path": ".".join(str(x) for x in err["loc"]), "expected": None, "actual": None}
                     for err in e.errors()[:5]]
            return "schema_error", diags, None, ""
    if not prog.rules:
        return "schema_error" if mode == "ast" else "syntax_error", [{
            "phase": "schema" if mode == "ast" else "syntax", "error_code": "E_EMPTY",
            "message": "no rule was produced", "hint": "write exactly one rule", "line": 0, "col": 0,
            "path": "rules", "expected": None, "actual": None}], prog, ""
    diags = [d.to_dict() for d in check(prog, scopes)]
    return ("semantic_error" if diags else "accepted"), diags, prog, ""


def run(request: str, llm: LLM, mode: str = "dsl", scopes=("detect", "respond"),
        retries: int = 0, tag: str = "") -> Outcome:
    if mode not in ("dsl", "ast"):
        raise ValueError(mode)
    retries = min(retries, MAX_RETRIES)
    scopes = sorted(set(scopes))
    spec = language_spec()
    system = (SYSTEM_DSL if mode == "dsl" else SYSTEM_AST).format(spec=spec, examples=EXAMPLES)
    schema = gemini_schema() if mode == "ast" else None
    turns = [{"role": "user", "text": user_prompt(request, scopes)}]
    out = Outcome(request=request, mode=mode, scopes=scopes, retries_allowed=retries)
    for n in range(1, retries + 2):
        res = llm.generate(system, turns, schema, tag=f"{tag}:{mode}:try{n}")
        status, diags, prog, reason = verify(res.text, mode, scopes)
        out.attempts.append(Attempt(n, status, res.text, diags, res.input_tokens, res.output_tokens,
                                    res.thinking_tokens, res.cached))
        out.status, out.refusal = status, reason
        out.program = json.loads(prog.model_dump_json()) if prog is not None else None
        if status in ("accepted", "refused") or n > retries:
            break
        turns = turns + [{"role": "model", "text": res.text},
                         {"role": "user", "text": REPAIR_PROMPT.format(diags=json.dumps(diags, indent=1))}]
    if out.status == "accepted":
        try:
            prog = A.Program.model_validate(out.program)
            out.compiled = {r.name: {"text": compile_rule(r), "response": to_response(r)}
                            for r in prog.rules}
        except CodegenError as e:
            out.status = "semantic_error"
            out.attempts[-1].status = "semantic_error"
            out.attempts[-1].diagnostics.append({"phase": "codegen", "error_code": "E_CODEGEN",
                                                 "message": str(e), "hint": "", "line": 0, "col": 0,
                                                 "path": "", "expected": None, "actual": None})
    return out
