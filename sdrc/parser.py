"""Recursive-descent parser: tokens -> canonical AST (Condition A front end).

One method per EBNF rule:
  program  = rule , { rule } ;
  rule     = "RULE" , IDENT , "{" , when , do , "}" ;
  when     = "WHEN" , expr , [ window ] , [ group ] ;
  expr     = term , { "OR" , term } ;
  term     = factor , { "AND" , factor } ;
  factor   = "NOT" , factor | "(" , expr , ")" | compare ;
  compare  = field , op , value ;
  field    = IDENT , "." , IDENT ;
  window   = "WITHIN" , quantity ;
  group    = "FROM" , "SAME" , IDENT ;
  do       = "DO" , action , { "," , action } ;
  action   = ACTION , "(" , [ arg , { "," , arg } ] , ")" ;
  arg      = IDENT , "=" , value ;
  value    = quantity | IP | CIDR | STRING | BOOL | SEVERITY | IDENT ;
  quantity = NUMBER , [ "[" , UNIT , "]" ] ;
"""
from __future__ import annotations

from . import ast_nodes as A
from .lexer import DSLError, Token, tokenize

UNITS = {"count", "s", "min", "h", "B", "KB", "MB"}
SEVERITIES = {"low", "medium", "high", "critical"}
ACTIONS = {"alert", "log", "block", "quarantine", "disable_account"}
BOOLS = {"true": True, "false": False}
COMPARE_OPS = {">", ">=", "<", "<=", "==", "!="}


def _describe(tok: Token) -> str:
    return "end of file" if tok.kind == "EOF" else repr(tok.text)


class Parser:
    def __init__(self, src: str):
        self.toks = tokenize(src)
        self.i = 0

    # ---- helpers ----
    @property
    def tok(self) -> Token:
        return self.toks[self.i]

    def _pos(self, tok: Token | None = None) -> A.Pos:
        t = tok or self.tok
        return A.Pos(line=t.line, col=t.col)

    def _error(self, expected: str) -> DSLError:
        t = self.tok
        return DSLError(t.line, t.col, "E_SYNTAX", f"expected {expected} but found {_describe(t)}")

    def _is(self, text: str) -> bool:
        return self.tok.text == text and self.tok.kind in ("KEYWORD", "PUNCT", "OP")

    def _expect(self, text: str) -> Token:
        if not self._is(text):
            raise self._error(repr(text))
        t = self.tok
        self.i += 1
        return t

    def _ident(self, what: str = "identifier") -> Token:
        if self.tok.kind != "IDENT":
            raise self._error(what)
        t = self.tok
        self.i += 1
        return t

    # ---- grammar ----
    def program(self) -> A.Program:
        start = self._pos()
        rules = [self.rule()]
        while self.tok.kind != "EOF":
            rules.append(self.rule())
        return A.Program(pos=start, rules=rules)

    def rule(self) -> A.Rule:
        start = self._pos()
        self._expect("RULE")
        name = self._ident("rule name").text
        self._expect("{")
        when = self.when()
        actions = self.do()
        self._expect("}")
        return A.Rule(pos=start, name=name, when=when, actions=actions)

    def when(self) -> A.When:
        start = self._pos()
        self._expect("WHEN")
        expr = self.expr()
        window = group = None
        if self._is("WITHIN"):
            self.i += 1
            window = self.quantity()
        if self._is("FROM"):
            self.i += 1
            self._expect("SAME")
            group = self._ident("field to group by").text
        return A.When(pos=start, expr=expr, window=window, group_by=group)

    def expr(self):
        left = self.term()
        while self._is("OR"):
            op_tok = self.tok
            self.i += 1
            left = A.BinOp(pos=self._pos(op_tok), op="OR", left=left, right=self.term())
        return left

    def term(self):
        left = self.factor()
        while self._is("AND"):
            op_tok = self.tok
            self.i += 1
            left = A.BinOp(pos=self._pos(op_tok), op="AND", left=left, right=self.factor())
        return left

    def factor(self):
        if self._is("NOT"):
            start = self._pos()
            self.i += 1
            return A.Not(pos=start, operand=self.factor())
        if self._is("("):
            self.i += 1
            inner = self.expr()
            self._expect(")")
            return inner
        return self.compare()

    def compare(self) -> A.Compare:
        start = self._pos()
        fld = self.field()
        if self.tok.kind == "OP" and self.tok.text in COMPARE_OPS:
            op = self.tok.text
        elif self._is("IN"):
            op = "IN"
        else:
            raise self._error("a comparison operator (> >= < <= == != IN)")
        self.i += 1
        return A.Compare(pos=start, field=fld, op=op, value=self.value())

    def field(self) -> A.FieldRef:
        start = self._pos()
        source = self._ident("field such as auth.failed_logins").text
        self._expect(".")
        name = self._ident("field name after '.'").text
        return A.FieldRef(pos=start, source=source, name=name)

    def do(self) -> list[A.Action]:
        self._expect("DO")
        actions = [self.action()]
        while self._is(","):
            self.i += 1
            actions.append(self.action())
        return actions

    def action(self) -> A.Action:
        start = self._pos()
        name_tok = self._ident("action name")
        if name_tok.text not in ACTIONS:
            raise DSLError(name_tok.line, name_tok.col, "E_SYNTAX",
                           f"unknown action {name_tok.text!r}; expected one of {', '.join(sorted(ACTIONS))}")
        self._expect("(")
        args = []
        if not self._is(")"):
            args.append(self.arg())
            while self._is(","):
                self.i += 1
                args.append(self.arg())
        self._expect(")")
        return A.Action(pos=start, name=name_tok.text, args=args)

    def arg(self) -> A.Arg:
        start = self._pos()
        name = self._ident("argument name").text
        self._expect("=")
        return A.Arg(pos=start, name=name, value=self.value())

    def value(self):
        t, start = self.tok, self._pos()
        if t.kind == "NUMBER":
            return self.quantity()
        self.i += 1
        if t.kind in ("IP", "CIDR"):
            return A.LiteralValue(pos=start, kind=t.kind, value=t.text)
        if t.kind == "STRING":
            return A.LiteralValue(pos=start, kind="STRING", value=t.text[1:-1])
        if t.kind == "IDENT":
            if t.text in BOOLS:
                return A.LiteralValue(pos=start, kind="BOOL", value=BOOLS[t.text])
            if t.text in SEVERITIES:
                return A.LiteralValue(pos=start, kind="SEVERITY", value=t.text)
            return A.IdentRef(pos=start, name=t.text)
        self.i -= 1
        raise self._error("a value (number, IP, CIDR, string, true/false, severity or identifier)")

    def quantity(self) -> A.Quantity:
        start = self._pos()
        if self.tok.kind != "NUMBER":
            raise self._error("a number")
        value = float(self.tok.text)
        self.i += 1
        unit = None
        if self._is("["):
            self.i += 1
            u = self.tok
            if u.kind != "IDENT" or u.text not in UNITS:
                raise DSLError(u.line, u.col, "E_SYNTAX",
                               f"unknown unit {u.text!r}; expected one of count, s, min, h, B, KB, MB")
            unit = u.text
            self.i += 1
            self._expect("]")
        return A.Quantity(pos=start, value=value, unit=unit)


def parse(src: str) -> A.Program:
    return Parser(src).program()
