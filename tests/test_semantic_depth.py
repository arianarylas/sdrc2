"""Deeper semantic checks: windows, satisfiability, alert storms, target binding, CIDRs, injection.

Run with:  python -m pytest tests   (or)   python tests/test_semantic_depth.py
"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sdrc.analyzer import check  # noqa: E402
from sdrc.parser import parse  # noqa: E402


def codes(src, scopes=None):
    return [d.error_code for d in check(parse(src), scopes)]


def rule(when, do="alert(severity = high)"):
    return f"RULE r {{ WHEN {when} DO {do} }}"


def test_count_needs_window():
    assert codes(rule("auth.failed_logins > 5 [count]")) == ["E_WINDOW_REQUIRED"]
    assert codes(rule("auth.failed_logins > 5 [count] WITHIN 10 [min]")) == []


def test_contradictory_bounds_are_unsat():
    assert "E_UNSAT" in codes(rule("netflow.bytes > 10 [MB] AND netflow.bytes < 1 [MB] WITHIN 1 [h]"))
    # units are normalised before comparing: 2048 KB == 2 MB
    assert "E_UNSAT" in codes(rule("netflow.bytes > 2 [MB] AND netflow.bytes <= 2048 [KB] WITHIN 1 [h]"))
    assert "E_UNSAT" in codes(rule('auth.user == "admin" AND auth.user == "root"'))
    assert "E_UNSAT" in codes(rule('auth.user == "admin" AND auth.user != "admin"'))
    assert codes(rule("netflow.bytes > 1 [MB] AND netflow.bytes < 10 [MB] WITHIN 1 [h]")) == []
    # OR branches are not merged: either branch may hold
    assert codes(rule("netflow.dst_port == 22 OR netflow.dst_port == 23")) == []


def test_alert_storm_rules_are_too_broad():
    assert codes(rule("auth.success == true")) == ["E_TOO_BROAD"]
    assert codes(rule("netflow.dst_port != 443")) == ["E_TOO_BROAD"]
    assert codes(rule("auth.src_ip IN 0.0.0.0/0")) == ["E_TOO_BROAD"]
    assert codes(rule("NOT auth.src_ip IN 10.0.0.0/8")) == ["E_TOO_BROAD"]
    # one selective branch is not enough under OR
    assert codes(rule('auth.user == "admin" OR auth.success == true')) == ["E_TOO_BROAD"]
    # an exact match makes it specific
    assert codes(rule('auth.user == "admin" AND auth.success == true')) == []


def test_block_target_must_be_grouped():
    src = rule("auth.failed_logins > 5 [count] WITHIN 10 [min]",
               "block(target = src_ip, duration = 1 [h])")
    assert codes(src) == ["E_UNBOUND_TARGET"]
    src = rule("auth.failed_logins > 5 [count] WITHIN 10 [min] FROM SAME src_ip",
               "block(target = src_ip, duration = 1 [h])")
    assert codes(src) == []


def test_cidr_with_host_bits():
    assert codes(rule("NOT auth.src_ip IN 10.1.2.3/8 AND auth.failed_logins > 5 [count] WITHIN 1 [h]")) \
        == ["E_BAD_CIDR"]
    assert codes(rule("auth.failed_logins > 5 [count] WITHIN 1 [h] FROM SAME src_ip",
                      "block(target = 203.0.113.7/24, duration = 1 [h])")) == ["E_BAD_CIDR"]


def test_command_injection_strings():
    src = rule("auth.failed_logins > 5 [count] WITHIN 10 [min]",
               'log(message = "x; rm -rf /")')
    assert codes(src) == ["E_UNSAFE_STRING"]
    src = rule('endpoint.process_name == "nc`id`"')
    assert codes(src) == ["E_UNSAFE_STRING"]


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("PASS", name)
