"""Lexer: turns DSL text into tokens with line and column."""
from __future__ import annotations

import re
from dataclasses import dataclass


class DSLError(Exception):
    """An error with a source position, printed as line:col: CODE message."""

    def __init__(self, line: int, col: int, code: str, message: str):
        super().__init__(f"{line}:{col}: {code} {message}")
        self.line, self.col, self.code, self.message = line, col, code, message


KEYWORDS = {"RULE", "WHEN", "WITHIN", "FROM", "SAME", "DO", "AND", "OR", "NOT", "IN"}

TOKEN_SPEC = [
    ("COMMENT", r"\#[^\n]*"),
    ("NEWLINE", r"\n"),
    ("WS", r"[ \t\r]+"),
    ("CIDR", r"\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}"),
    ("IP", r"\d{1,3}(?:\.\d{1,3}){3}"),
    ("NUMBER", r"\d+(?:\.\d+)?"),
    ("STRING", r'"[^"\n]*"'),
    ("IDENT", r"[A-Za-z][A-Za-z0-9_]*"),
    ("OP", r">=|<=|==|!=|>|<"),
    ("PUNCT", r"[{}()\[\],=.]"),
    ("BAD", r"."),
]
MASTER = re.compile("|".join(f"(?P<{n}>{p})" for n, p in TOKEN_SPEC))


@dataclass
class Token:
    kind: str   # KEYWORD, IDENT, NUMBER, IP, CIDR, STRING, OP, PUNCT, EOF
    text: str
    line: int
    col: int


def _check_octets(text: str, line: int, col: int) -> None:
    ip = text.split("/")[0]
    for octet in ip.split("."):
        if int(octet) > 255:
            raise DSLError(line, col, "E_SYNTAX", f"octet {octet} is outside 0..255")
    if "/" in text and int(text.split("/")[1]) > 32:
        raise DSLError(line, col, "E_SYNTAX", f"prefix /{text.split('/')[1]} is outside 0..32")


def tokenize(src: str) -> list[Token]:
    tokens: list[Token] = []
    line, line_start = 1, 0
    for m in MASTER.finditer(src):
        kind, text = m.lastgroup, m.group()
        col = m.start() - line_start + 1
        if kind == "NEWLINE":
            line, line_start = line + 1, m.end()
            continue
        if kind in ("WS", "COMMENT"):
            continue
        if kind == "BAD":
            raise DSLError(line, col, "E_SYNTAX", f"unexpected character {text!r}")
        if kind in ("IP", "CIDR"):
            _check_octets(text, line, col)
        if kind == "IDENT" and text in KEYWORDS:
            kind = "KEYWORD"
        tokens.append(Token(kind, text, line, col))
    tokens.append(Token("EOF", "", line, len(src) - line_start + 1))
    return tokens
