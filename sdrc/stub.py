"""A scripted stand-in for Gemini, for tests and harness dry runs (no network, no tokens).

It is NOT a model and its numbers are NOT results. It replays canned answers per request so the
pipeline, repair loop and evaluation tables can be exercised end to end before the real run.
answers: request text -> list of DSL texts (or "REFUSE: ...") for attempt 1, 2, 3, ...
In schema mode (b) each DSL answer is converted to the equivalent JSON AST.
"""
from __future__ import annotations

import json
import re

from .lexer import DSLError
from .llm import LLMResult
from .parser import parse


def _strip_pos(node):
    if isinstance(node, dict):
        return {k: _strip_pos(v) for k, v in node.items() if k != "pos"}
    if isinstance(node, list):
        return [_strip_pos(v) for v in node]
    return node


def dsl_to_schema_json(text: str) -> str:
    if text.strip().upper().startswith("REFUSE"):
        return json.dumps({"refused": True, "reason": text.split(":", 1)[-1].strip(), "rules": []})
    try:
        prog = json.loads(parse(text).model_dump_json())
    except DSLError:
        # a syntax error cannot exist in schema mode; emit a schema-invalid object instead
        return json.dumps({"refused": False, "rules": [{"name": "broken", "when": {}, "actions": []}]})
    rules = _strip_pos(prog["rules"])
    for r in rules:
        _stringify_literals(r)
    return json.dumps({"refused": False, "reason": "", "rules": rules})


def _stringify_literals(node):
    if isinstance(node, dict):
        if node.get("node") == "Literal":
            node["value"] = str(node["value"]).lower() if isinstance(node["value"], bool) else node["value"]
        for v in node.values():
            _stringify_literals(v)
    elif isinstance(node, list):
        for v in node:
            _stringify_literals(v)


class StubBackend:
    def __init__(self, answers: dict[str, list[str]]):
        self.answers = answers
        self.calls = 0

    def __call__(self, model, system, turns, schema, temperature) -> LLMResult:
        self.calls += 1
        first = turns[0]["text"]
        m = re.search(r"Request: (.*)", first, re.S)
        request = m.group(1).strip() if m else first
        script = self.answers.get(request, ["REFUSE: no scripted answer"])
        attempt = sum(1 for t in turns if t["role"] == "user") - 1
        text = script[min(attempt, len(script) - 1)]
        if schema is not None:
            text = dsl_to_schema_json(text)
        n_in = (len(system) + sum(len(t["text"]) for t in turns)) // 4
        return LLMResult(text=text, model=f"stub:{model}", input_tokens=n_in,
                         output_tokens=len(text) // 4, total_tokens=n_in + len(text) // 4)
