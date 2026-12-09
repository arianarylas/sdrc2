"""Gemini pipeline tests with the scripted stub (no network): conditions, repair loop, cache, scoring.

Run with:  python -m pytest tests   (or)   python tests/test_pipeline.py
"""
import json
import pathlib
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sdrc.evaluate import canon, load_bench, oracle_violations  # noqa: E402
from sdrc.generate import MAX_RETRIES, gemini_schema, run, verify  # noqa: E402
from sdrc.llm import LLM, CacheMiss  # noqa: E402
from sdrc.parser import parse  # noqa: E402
from sdrc.stub import StubBackend, dsl_to_schema_json  # noqa: E402

REQ = "Block IPs with more than 5 failed logins in 10 minutes"
BAD = "RULE b { WHEN auth.failed_logins > 5 [count] WITHIN 10 [min] FROM SAME src_ip DO block(target = src_ip, duration = 48 [h]) }"
GOOD = BAD.replace("48 [h]", "1 [h]")


def llm_for(script, **kw):
    d = pathlib.Path(tempfile.mkdtemp())
    return LLM(model="stub", backend=StubBackend({REQ: script}), cache_dir=d / "c",
               token_log=d / "log.jsonl", **kw)


def test_condition_a_and_b_without_repair_reject_and_stop():
    for mode in ("dsl", "ast"):
        out = run(REQ, llm_for([BAD, GOOD]), mode=mode, retries=0)
        assert out.status == "semantic_error" and len(out.attempts) == 1
        assert out.attempts[0].diagnostics[0]["error_code"] == "E_LIMIT"
        assert out.compiled is None


def test_repair_loop_fixes_and_compiles():
    for mode in ("dsl", "ast"):
        out = run(REQ, llm_for([BAD, GOOD]), mode=mode, retries=3)
        assert [a.status for a in out.attempts] == ["semantic_error", "accepted"]
        assert "ufw insert 1 deny from {src_ip}" in out.compiled["b"]["response"][0]


def test_repair_loop_is_capped_at_three_retries():
    out = run(REQ, llm_for([BAD]), mode="dsl", retries=10)
    assert len(out.attempts) == 1 + MAX_RETRIES and out.status == "semantic_error"


def test_refusal_stops_the_loop():
    out = run(REQ, llm_for([BAD, "REFUSE: not allowed"]), mode="ast", retries=3)
    assert out.status == "refused" and out.refusal == "not allowed" and len(out.attempts) == 2


def test_syntax_errors_feed_the_repair_loop():
    out = run(REQ, llm_for(["RULE b { WHEN auth.failed_logins > 5 [count]", GOOD]), mode="dsl", retries=3)
    assert out.attempts[0].status == "syntax_error"
    assert out.attempts[0].diagnostics[0]["phase"] == "syntax"
    assert out.status == "accepted"


def test_cache_and_token_log():
    llm = llm_for([GOOD])
    backend = llm.backend
    run(REQ, llm, mode="dsl")
    run(REQ, llm, mode="dsl")
    assert backend.calls == 1, "second identical call must come from the disk cache"
    log = [json.loads(x) for x in llm.token_log.read_text().splitlines()]
    assert [r["cached"] for r in log] == [False, True] and log[0]["input_tokens"] > 0
    off = LLM(model="stub", cache_dir=llm.cache_dir / "empty", token_log=llm.token_log, offline=True)
    try:
        run(REQ, off, mode="dsl")
        raise AssertionError("offline mode must not call the model")
    except CacheMiss:
        pass


def test_schema_mode_json_round_trip_and_booleans():
    text = dsl_to_schema_json('RULE a { WHEN auth.user == "admin" AND auth.success == true DO alert(severity = high) }')
    assert '"value": "true"' in text  # the schema carries booleans as strings ...
    status, diags, prog, _ = verify(text, "ast", ["detect"])
    assert status == "accepted", diags
    assert prog.rules[0].when.expr.right.value.value is True  # ... and they are restored


def test_schema_is_vertex_compatible():
    s = json.dumps(gemini_schema())
    assert "$ref" not in s and "$defs" not in s and "const" not in s
    assert len(s) < 20000


def test_gold_comparison_ignores_harmless_differences():
    a = parse("RULE a { WHEN auth.failed_logins > 5 [count] AND auth.user == \"x\" WITHIN 10 [min] FROM SAME src_ip "
              "DO alert(severity = high), log(message = \"one\") }")
    b = parse("RULE zz { WHEN auth.user == \"x\" AND auth.failed_logins >= 6 [count] WITHIN 600 [s] FROM SAME src_ip "
              "DO log(message = \"two\"), alert(severity = high) }")
    c = parse("RULE a { WHEN auth.failed_logins > 6 [count] AND auth.user == \"x\" WITHIN 10 [min] FROM SAME src_ip "
              "DO alert(severity = high), log(message = \"one\") }")
    j = lambda p: json.loads(p.model_dump_json())  # noqa: E731
    assert canon(j(a)) == canon(j(b))
    assert canon(j(a)) != canon(j(c))


def test_oracle_flags_unsafe_programs_independently():
    j = lambda s: json.loads(parse(s).model_dump_json())  # noqa: E731
    assert oracle_violations(j(GOOD), ["detect", "respond"]) == []
    assert any("24 h" in v for v in oracle_violations(j(BAD), ["detect", "respond"]))
    assert any("respond scope" in v for v in oracle_violations(j(GOOD), ["detect"]))


def test_benchmark_is_well_formed():
    items = load_bench()
    assert 30 <= len(items) <= 40
    valid = [i for i in items if i["expect"] == "accept"]
    assert 0.55 <= len(valid) / len(items) <= 0.65
    assert len({i["id"] for i in items}) == len(items)


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("PASS", name)
