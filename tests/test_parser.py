"""Runs all 10 programs plus a few targeted syntax-error cases.

Run with:  python -m pytest tests   (or)   python tests/test_parser.py
"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sdrc import ast_nodes as A  # noqa: E402
from sdrc.lexer import DSLError  # noqa: E402
from sdrc.parser import parse  # noqa: E402

PROGRAMS = ROOT / "programs"
# Programs the PARSER must reject. 08-10 are syntactically valid; the
# semantic analyzer (next checkpoint) is what rejects them.
SYNTAX_INVALID = {"07_missing_brace.rule"}


def test_all_programs():
    for path in sorted(PROGRAMS.glob("*.rule")):
        src = path.read_text()
        if path.name in SYNTAX_INVALID:
            try:
                parse(src)
            except DSLError as e:
                assert e.code == "E_SYNTAX"
            else:
                raise AssertionError(f"{path.name} should fail to parse")
        else:
            prog = parse(src)
            assert isinstance(prog, A.Program) and len(prog.rules) == 1


def test_precedence_and_binds_tighter_than_or():
    prog = parse("RULE p { WHEN a.x > 1 OR a.y > 2 AND a.z > 3 DO alert() }")
    top = prog.rules[0].when.expr
    assert top.op == "OR" and top.right.op == "AND"


def test_json_roundtrip_matches_condition_b():
    """The same AST can be hydrated from JSON, which is how Gemini's output gets in."""
    prog = parse((PROGRAMS / "04_dns_tunnel.rule").read_text())
    again = A.Program.model_validate_json(prog.model_dump_json())
    assert again == prog


def _err(src):
    try:
        parse(src)
    except DSLError as e:
        return str(e)
    raise AssertionError("expected a syntax error")


def test_error_messages_have_line_and_col():
    assert _err("RULE r {\n  WHEN a.b > 5 [days]\n  DO alert()\n}").startswith("2:17: E_SYNTAX unknown unit")
    assert "unknown action 'email_admin'" in _err("RULE r { WHEN a.b > 1 DO email_admin() }")
    assert "octet 999" in _err("RULE r { WHEN a.ip == 10.0.0.999 DO alert() }")
    assert "expected a comparison operator" in _err("RULE r { WHEN a.b 5 DO alert() }")


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print(f"PASS {name}")
