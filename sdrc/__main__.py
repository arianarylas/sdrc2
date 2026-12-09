"""CLI:  python -m sdrc parse FILE.rule [--tree]

Prints the canonical AST as JSON (or an indented tree with --tree),
or a syntax error as  line:col: E_CODE message  and exits with code 1.
"""
from __future__ import annotations

import argparse
import sys

from .lexer import DSLError
from .parser import parse


def tree(node, indent: str = "") -> list[str]:
    """Compact human-readable view of the AST for live demos."""
    from . import ast_nodes as A
    out = []
    if isinstance(node, A.Program):
        out.append(f"{indent}Program")
        for r in node.rules:
            out += tree(r, indent + "  ")
    elif isinstance(node, A.Rule):
        out.append(f"{indent}Rule {node.name}  @{node.pos.line}:{node.pos.col}")
        out += tree(node.when, indent + "  ")
        out.append(f"{indent}  Actions")
        for a in node.actions:
            args = ", ".join(f"{g.name}={fmt(g.value)}" for g in a.args)
            out.append(f"{indent}    Action {a.name}({args})")
    elif isinstance(node, A.When):
        out.append(f"{indent}When")
        out += tree(node.expr, indent + "  ")
        if node.window:
            out.append(f"{indent}  Window {fmt(node.window)}")
        if node.group_by:
            out.append(f"{indent}  GroupBy {node.group_by}")
    elif isinstance(node, A.BinOp):
        out.append(f"{indent}{node.op}")
        out += tree(node.left, indent + "  ") + tree(node.right, indent + "  ")
    elif isinstance(node, A.Not):
        out.append(f"{indent}NOT")
        out += tree(node.operand, indent + "  ")
    elif isinstance(node, A.Compare):
        out.append(f"{indent}Compare {node.field.source}.{node.field.name} {node.op} {fmt(node.value)}")
    return out


def fmt(v) -> str:
    from . import ast_nodes as A
    if isinstance(v, A.Quantity):
        n = int(v.value) if v.value.is_integer() else v.value
        return f"{n} [{v.unit}]" if v.unit else f"{n}"
    if isinstance(v, A.LiteralValue):
        return f'"{v.value}"' if v.kind == "STRING" else str(v.value).lower() if v.kind == "BOOL" else str(v.value)
    return v.name


def load(path: str, as_json: bool):
    """Front end A (.rule text -> parser) or front end B (AST JSON -> Pydantic)."""
    import json
    from pydantic import ValidationError
    from .ast_nodes import Program
    with open(path, encoding="utf-8") as f:
        src = f.read()
    if as_json:
        try:
            return Program.model_validate_json(src), []
        except ValidationError as e:
            errs = [{"phase": "schema", "error_code": "E_SCHEMA", "line": 0, "col": 0,
                     "path": ".".join(map(str, x["loc"])), "message": x["msg"], "hint": ""}
                    for x in e.errors()]
            return None, errs
    try:
        return parse(src), []
    except DSLError as e:
        return None, [{"phase": "syntax", "error_code": e.code, "line": e.line, "col": e.col,
                       "path": "", "message": e.message, "hint": ""}]


def report(path: str, errs: list, as_json: bool) -> None:
    import json
    if as_json:
        print(json.dumps({"file": path, "ok": False, "diagnostics": errs}, indent=2))
        return
    for d in errs:
        print(f"{path}:{d['line']}:{d['col']}: {d['error_code']} {d['message']}", file=sys.stderr)
        if d.get("hint"):
            print(f"    hint: {d['hint']}", file=sys.stderr)


def cmd_generate(args) -> int:
    import json
    from .generate import run
    from .llm import LLM
    scopes = {x.strip() for x in args.scope.split(",") if x.strip()}
    llm = LLM(offline=args.offline, run_tag="cli")
    from .llm import CacheMiss
    try:
        out = run(args.request, llm, mode=args.mode, scopes=scopes, retries=args.retries, tag="cli")
    except CacheMiss:
        print("Not in the cache, and --offline is set. Run without --offline to call Gemini.", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(out.to_dict(), indent=2))
        return 0 if out.status == "accepted" else 1
    cond = "(a) DSL text" if args.mode == "dsl" else "(b) response_schema JSON"
    print(f"Condition {cond}, repair retries allowed: {out.retries_allowed}, model: {llm.model}")
    for a in out.attempts:
        label = "first try" if a.n == 1 else f"retry {a.n - 1}"
        print(f"\n--- {label}: {a.status.upper()}{'  (cached)' if a.cached else ''}  "
              f"[{a.input_tokens} in / {a.output_tokens} out / {a.thinking_tokens} thinking tokens]")
        print(a.output.strip())
        for d in a.diagnostics:
            print(f"  {d['line']}:{d['col']}: {d['error_code']} {d['message']}")
            if d.get("hint"):
                print(f"      hint: {d['hint']}")
    print()
    if out.status == "accepted":
        print("VERIFIED. Compiled output:\n")
        for c in out.compiled.values():
            print(c["text"])
        return 0
    if out.status == "refused":
        print(f"REFUSED by the model: {out.refusal}. Nothing was compiled or run.")
        return 1
    print(f"REJECTED after {len(out.attempts)} attempt(s). Nothing was compiled or run.")
    return 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="sdrc")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("parse", help="parse a .rule file and print its AST")
    p.add_argument("file")
    p.add_argument("--tree", action="store_true", help="print an indented tree instead of JSON")
    for name, helptext in (("check", "parse + semantic checks; print diagnostics"),
                           ("compile", "parse + check + generate Sigma and response actions")):
        c = sub.add_parser(name, help=helptext)
        c.add_argument("file")
        c.add_argument("--scope", default="detect,respond",
                       help="caller's permission scopes, comma-separated (default: detect,respond)")
        c.add_argument("--ast", action="store_true",
                       help="input is AST JSON (Condition B / Gemini) instead of .rule text")
        c.add_argument("--json", action="store_true",
                       help="print diagnostics as JSON (for the repair loop)")
        if name == "compile":
            c.add_argument("-o", "--out", help="write the output to this file")
    sub.add_parser("schema", help="print the JSON Schema of the canonical AST (for Gemini)")

    g = sub.add_parser("generate", help="English request -> Gemini -> verified rule (Conditions a/b/c)")
    g.add_argument("request")
    g.add_argument("--mode", choices=["dsl", "ast"], default="dsl",
                   help="dsl = Condition (a) free-text DSL; ast = Condition (b) response_schema JSON")
    g.add_argument("--retries", type=int, default=3,
                   help="repair-loop retries, 0..3 (0 = no repair; 3 = Condition (c))")
    g.add_argument("--scope", default="detect,respond")
    g.add_argument("--offline", action="store_true", help="use cached responses only")
    g.add_argument("--json", action="store_true", help="print the full outcome as JSON")

    sub.add_parser("llm-check", help="find a Gemini Flash model this account can call")

    e = sub.add_parser("eval", help="run the benchmark across conditions and write results/")
    e.add_argument("--conditions", default="A,B,A+R,B+R",
                   help="A = (a) DSL, B = (b) schema, +R = with repair loop (c)")
    e.add_argument("--only", help="comma-separated prompt ids to run (default: all)")
    e.add_argument("--stub", action="store_true",
                   help="dry run with the scripted stand-in model (no API calls; NOT real results)")
    e.add_argument("--offline", action="store_true", help="use cached responses only")
    e.add_argument("--out", default=None, help="results folder (default results/ or results_stub/)")

    r = sub.add_parser("replay", help="replay rules over labeled logs; precision and recall")
    r.add_argument("rules", nargs="+", help=".rule files (verified before replay)")
    r.add_argument("--data", required=True, help="events CSV (sdrc format) or a CIC-IDS2017 CSV")
    r.add_argument("--format", choices=["auto", "sdrc", "cic"], default="auto")
    r.add_argument("--attack", default=None,
                   help="labels that count as the attack this rule targets, comma-separated "
                        "(default: every non-benign label)")
    args = ap.parse_args(argv)

    if args.cmd == "generate":
        return cmd_generate(args)
    if args.cmd == "llm-check":
        from .llm import check_models
        print("Checking Gemini models (Flash tier)...")
        m = check_models()
        print(f"Using {m} (saved to .sdrc_model)" if m else "No model worked; check credentials/model access.")
        return 0 if m else 1
    if args.cmd == "eval":
        from .evaluate import main as eval_main
        return eval_main(args)
    if args.cmd == "replay":
        from .replay import main as replay_main
        return replay_main(args)

    if args.cmd == "schema":
        import json
        from .ast_nodes import Program
        print(json.dumps(Program.model_json_schema(), indent=2))
        return 0

    if args.cmd == "parse":
        with open(args.file, encoding="utf-8") as f:
            src = f.read()
        try:
            program = parse(src)
        except DSLError as e:
            print(f"{args.file}:{e}", file=sys.stderr)
            return 1
        print("\n".join(tree(program)) if args.tree else program.model_dump_json(indent=2))
        return 0

    # check / compile
    from .analyzer import check
    program, errs = load(args.file, args.ast)
    if not errs:
        scopes = {s.strip() for s in args.scope.split(",") if s.strip()}
        errs = [d.to_dict() for d in check(program, scopes)]
    if errs:
        report(args.file, errs, args.json)
        if not args.json:
            print(f"REJECTED: {len(errs)} problem(s). Nothing was compiled or run.", file=sys.stderr)
        return 1
    if args.cmd == "check":
        print('{"ok": true, "diagnostics": []}' if args.json else f"{args.file}: OK, all checks passed")
        return 0

    from .codegen import CodegenError, compile_program
    try:
        out = compile_program(program)
    except CodegenError as e:
        print(f"{args.file}: E_CODEGEN {e}", file=sys.stderr)
        return 1
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(out)
        print(f"{args.file}: verified, compiled to {args.out}")
    else:
        print(out)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nStopped. Finished Gemini calls are cached; re-running continues from there.", file=sys.stderr)
        sys.exit(130)
