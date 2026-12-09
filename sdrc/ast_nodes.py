"""Canonical AST for the Security Detection Rule language.

One tree, two front ends:
  * Condition A: the parser in parser.py builds these nodes from DSL text.
  * Condition B: Program.model_validate_json(...) hydrates the same nodes
    from Gemini's schema-constrained JSON (Program.model_json_schema()).

Every node carries `pos` (line, col) so later stages can report
errors as  line:col: E_CODE message.
"""
from __future__ import annotations

from typing import Annotated, List, Literal, Optional, Union

from pydantic import BaseModel, Field


class Pos(BaseModel):
    line: int
    col: int


class Node(BaseModel):
    pos: Pos = Field(default_factory=lambda: Pos(line=0, col=0))


# ---------- values ----------
UnitName = Literal["count", "s", "min", "h", "B", "KB", "MB"]
Severity = Literal["low", "medium", "high", "critical"]


class Quantity(Node):
    node: Literal["Quantity"] = "Quantity"
    value: float
    unit: Optional[UnitName] = None


class LiteralValue(Node):
    node: Literal["Literal"] = "Literal"
    kind: Literal["IP", "CIDR", "STRING", "BOOL", "SEVERITY"]
    value: Union[bool, str]


class IdentRef(Node):
    """A bare identifier used as a value, e.g. target = src_ip."""
    node: Literal["Ident"] = "Ident"
    name: str


Value = Annotated[Union[Quantity, LiteralValue, IdentRef], Field(discriminator="node")]


# ---------- conditions ----------
class FieldRef(Node):
    source: str  # auth, dns, netflow, endpoint
    name: str    # failed_logins, query, bytes, ...


class Compare(Node):
    node: Literal["Compare"] = "Compare"
    field: FieldRef
    op: Literal[">", ">=", "<", "<=", "==", "!=", "IN"]
    value: Value


class BinOp(Node):
    node: Literal["BinOp"] = "BinOp"
    op: Literal["AND", "OR"]
    left: "Expr"
    right: "Expr"


class Not(Node):
    node: Literal["Not"] = "Not"
    operand: "Expr"


Expr = Annotated[Union[Compare, BinOp, Not], Field(discriminator="node")]


class When(Node):
    expr: Expr
    window: Optional[Quantity] = None
    group_by: Optional[str] = None


# ---------- actions ----------
ActionName = Literal["alert", "log", "block", "quarantine", "disable_account"]


class Arg(Node):
    name: str
    value: Value


class Action(Node):
    name: ActionName
    args: List[Arg] = []


class Rule(Node):
    name: str
    when: When
    actions: List[Action]


class Program(Node):
    rules: List[Rule]


BinOp.model_rebuild()
Not.model_rebuild()
When.model_rebuild()
