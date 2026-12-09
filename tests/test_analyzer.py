"""Semantic analyzer + code generator tests.

Run with:  python -m pytest tests   (or)   python tests/test_analyzer.py
"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import yaml  # noqa: E402

from sdrc import ast_nodes as A  # noqa: E402
from sdrc.analyzer import check  # noqa: E402
from sdrc.codegen import compile_program, to_sigma  # noqa: E402
from sdrc.parser import parse  # noqa: E402

P = ROOT / "programs"
VALID = ["01_brute_force_ssh", "02_port_scan", "03_large_upload",
         "04_dns_tunnel", "05_admin_offsite", "06_known_malware"]


def prog(name):
    return parse((P / f"{name}.rule").read_text())


def codes(src, scopes=None):
    return [d.error_code for d in check(parse(src), scopes)]


def rule(when, do="alert(severity = low)"):
    return f"RULE r {{ WHEN {when} DO {do} }}"


# ---------- the 10 programs ----------
def test_valid_programs_pass():
    for name in VALID:
        assert check(prog(name)) == [], name


def test_08_unit_mismatch():
    d = check(prog("08_bytes_vs_minutes"))
    assert [x.error_code for x in d] == ["E_UNIT_MISMATCH"]
    assert (d[0].line, d[0].col) == (5, 24) and d[0].expected == "Bytes"


def test_09_permission_only_without_respond_scope():
    assert check(prog("09_disable_no_scope"), {"detect", "respond"}) == []
    assert [x.error_code for x in check(prog("09_disable_no_scope"), {"detect"})] == ["E_PERMISSION"]


def test_10_limits():
    d = check(prog("10_block_slash8"))
    assert [x.error_code for x in d] == ["E_LIMIT", "E_LIMIT", "E_LIMIT"]
    assert "wider than /24" in d[0].message and "48 [h]" in d[2].message


# ---------- each check on its own ----------
def test_scopes():
    assert codes(rule("auth.password == \"x\"")) == ["E_UNKNOWN_FIELD"]
    assert codes(rule("syslog.msg == \"x\"")) == ["E_UNKNOWN_SOURCE"]


def test_types_and_units():
    assert codes(rule("auth.failed_logins > 5")) == ["E_UNIT_MISSING"]
    assert codes(rule("auth.failed_logins > 5 [MB]")) == ["E_UNIT_MISMATCH"]
    assert codes(rule("dns.query_length > 100 [s]")) == ["E_UNIT_MISMATCH"]
    assert codes(rule("auth.src_ip == \"10.0.0.1\"")) == ["E_TYPE_MISMATCH"]
    assert codes(rule("auth.src_ip IN 10.0.0.1")) == ["E_TYPE_MISMATCH"]
    assert codes(rule("auth.success == 1")) == ["E_TYPE_MISMATCH"]
    assert codes(rule("auth.user > \"a\"")) == ["E_TYPE_MISMATCH"]


def test_limits():
    assert codes(rule("auth.failed_logins > 1 [count] WITHIN 1 [min]")) == ["E_LIMIT"]
    assert codes(rule("auth.failed_logins > 5 [count] WITHIN 2 [s]")) == ["E_LIMIT"]
    assert codes(rule("auth.failed_logins > 5 [count] WITHIN 2 [h] FROM SAME host")) == ["E_UNKNOWN_FIELD"]
    assert codes(rule("auth.user == \"a\"", "block(target = 10.10.0.5, duration = 1 [h])")) == ["E_LIMIT"]


def test_actions():
    assert codes(rule("auth.user == \"a\"", "alert()")) == ["E_BAD_ARG"]
    assert codes(rule("auth.user == \"a\"", "alert(severity = urgent)")) == ["E_TYPE_MISMATCH"]
    assert codes(rule("auth.user == \"a\"", "block(target = src_ip)")) == ["E_BAD_ARG"]
    assert codes(rule("auth.user == \"a\"", "quarantine(target = host)")) == ["E_UNKNOWN_FIELD"]


def test_condition_b_json_gets_the_same_checks():
    """An AST hydrated from JSON (Gemini, Condition B) is checked exactly like parsed text."""
    bad = parse((P / "08_bytes_vs_minutes.rule").read_text())
    again = A.Program.model_validate_json(bad.model_dump_json())
    assert [d.error_code for d in check(again)] == ["E_UNIT_MISMATCH"]


# ---------- code generation ----------
def test_all_valid_programs_compile_to_yaml():
    for name in VALID:
        out = compile_program(prog(name))
        docs = [d for d in yaml.safe_load_all(out.split("# ===== Response")[0]) if d]
        assert docs and all("title" in d for d in docs), name


def test_brute_force_becomes_event_count():
    base, corr = to_sigma(prog("01_brute_force_ssh").rules[0])
    c = corr["correlation"]
    assert c["type"] == "event_count" and c["rules"] == [base["name"]]
    assert c["group-by"] == ["src_ip"] and c["timespan"] == "10m" and c["condition"] == {"gt": 5}


def test_boolean_logic_compiles_to_sigma_condition():
    (doc,) = to_sigma(prog("04_dns_tunnel").rules[0])
    assert doc["detection"]["condition"] == "(sel1 or sel2) and not sel3"
    assert doc["detection"]["sel2"] == {"response_bytes|gt": 4096}


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print(f"PASS {name}")
