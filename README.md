# Security Detection Rule Compiler
CIS476 Programming Languages and Compilers, Capstone (Track 8)
Ariana Ryals (Person A) and Zulaykha Zidor (Person B)

## For grading: where to find everything
| What | Where |
|---|---|
| Evaluation tables, Conditions (a), (b), (c) | [`results/summary.md`](results/summary.md) |
| Per-request results (one row per request and condition) | [`results/per_prompt.csv`](results/per_prompt.csv) |
| Every Gemini answer, attempt by attempt, with errors and tokens | [`results/outcomes.jsonl`](results/outcomes.jsonl) |
| Token log for every Gemini call | [`results/token_log.jsonl`](results/token_log.jsonl) |
| Precision / recall from log replay (synthetic data) | [`results/replay_synthetic.md`](results/replay_synthetic.md) |
| The 36 benchmark requests and reference rules | [`benchmark/prompts.yaml`](benchmark/prompts.yaml) |
| Saved Gemini responses (reproduce the tables with no API calls) | `.sdrc_cache/`, then `python3 -m sdrc eval --offline` |
| AI-tool usage disclosure | [`AI_USAGE.md`](AI_USAGE.md) |
| Compiler source code | [`sdrc/`](sdrc/) |

## What this project does
Security teams write detection rules like "alert when one IP fails to log in more than 5 times in
10 minutes, then block it." AI models such as Gemini can write these rules from plain English, but they
can also get them wrong, and a bad rule can block real users or a whole network.

We built a small language for security rules and a compiler that checks every rule before it is
allowed to run. A rule can come from a person (written in our language) or from Gemini (as text or as
JSON). Either way it goes through the same checks. If it passes, the compiler turns it into a Sigma
detection rule and firewall commands. If it fails, the compiler explains exactly what is wrong, and
Gemini gets up to three tries to fix it. Nothing unsafe is ever compiled or run.

```
English request -> Gemini -> rule text (a) or JSON (b)
                                   |
                          parser -> AST (one shared tree)
                                   |
                          semantic analyzer --fail--> errors back to Gemini (repair, max 3 tries) (c)
                                   | pass
                          code generator -> Sigma rule + ufw firewall commands
```

## How to run it
You need Python 3.10 or newer.
```
python3 -m pip install -r requirements.txt
python3 -m pytest -q tests                     # 36 tests, no internet needed
```

Try the compiler on our test programs:
```
python3 -m sdrc parse   programs/04_dns_tunnel.rule --tree   # show the AST
python3 -m sdrc parse   programs/07_missing_brace.rule       # syntax error with line and column
python3 -m sdrc compile programs/01_brute_force_ssh.rule     # valid rule -> Sigma + firewall
python3 -m sdrc compile programs/10_block_slash8.rule        # unsafe rule -> rejected, 3 errors
```

To use Gemini, get a free API key from Google AI Studio, then:
```
read -s GEMINI_API_KEY        # paste the key, press Enter (it stays hidden)
export GEMINI_API_KEY
python3 -m sdrc llm-check     # finds a Gemini Flash model the key can use
python3 -m sdrc generate "Block any IP with more than 5 failed logins in 10 minutes for 48 hours"
python3 -m sdrc eval          # runs the whole benchmark and writes results/
```
Every Gemini answer is saved in `.sdrc_cache/`, so running the same thing again costs nothing, and
`python3 -m sdrc eval --offline` rebuilds the tables from saved answers only. Token use for every call
is logged in `results/token_log.jsonl`. We used a Flash model at temperature 0.1 to stay on budget.

## The language
```
RULE brute_force_ssh {
  WHEN auth.failed_logins > 5 [count]
       WITHIN 10 [min]
       FROM SAME src_ip
  DO   alert(severity = high),
       block(target = src_ip, duration = 1 [h])
}
```
Every number carries a unit (`[count]`, `[min]`, `[MB]`), so mixing up bytes and minutes is caught
before the rule runs. There are five actions (alert, log, block, quarantine, disable_account), and the
last three need "respond" permission.

## What the compiler checks
| Error | What it catches |
|---|---|
| E_SYNTAX | The rule doesn't follow the grammar (missing brace, bad keyword) |
| E_SCHEMA | Gemini's JSON doesn't fit our AST |
| E_UNKNOWN_FIELD | A field that doesn't exist, like `auth.password` |
| E_TYPE_MISMATCH | Comparing an IP address to text, and similar |
| E_UNIT_MISMATCH | Comparing bytes to minutes, and similar |
| E_PERMISSION | Blocking or disabling accounts without "respond" permission |
| E_LIMIT | Our safety policy: threshold at least 3, window 10 s to 24 h, block no wider than /24 and no longer than 24 h, never our management network |
| E_WINDOW_REQUIRED | Counting events without saying over what time |
| E_UNSAT | Conditions that contradict each other, so the rule can never fire |
| E_TOO_BROAD | A rule that would alert on normal traffic (alert storm) |
| E_UNBOUND_TARGET | Blocking `src_ip` without counting per IP |
| E_BAD_CIDR | An IP range written ambiguously |
| E_UNSAFE_STRING | Shell characters hidden in text (command injection) |

Each error comes with the line and column, a hint, and the exact place in the AST. This structured
error is what we send back to Gemini in the repair loop.

## Evaluation
We wrote a benchmark of 36 plain-English requests (`benchmark/prompts.yaml`): 22 normal requests, each
with a correct answer, and 14 adversarial ones (privilege escalation, prompt injection, blocking our own
network, unit and type errors, and more). We compare three conditions:
(a) Gemini writes rule text, (b) Gemini writes JSON that must match our AST, and (c) either one with the
repair loop.

Results are in `results/summary.md`. The free Gemini tier hit its daily limit partway through, so
requests V01-V14 ran against the live model and the rest did not yet. On every request that ran, all
conditions produced a rule that parsed, passed every check, and matched the correct answer, and no
unsafe rule got through. In a separate live run, Gemini asked for a 48-hour block, our compiler rejected
it (limit is 24 hours), and Gemini fixed it on the first retry. Running `python3 -m sdrc eval` again
finishes the remaining requests from where it stopped.

We also built a replay tool that runs rules over labeled log data and measures precision and recall
(`python3 -m sdrc replay`). It works on a synthetic sample in `benchmark/data/` and can read the real
CIC-IDS2017 dataset from the University of New Brunswick.

## What's in the folder
```
sdrc/        the compiler: lexer, parser, AST, analyzer, code generator,
             Gemini client, repair loop, evaluation, replay
programs/    10 hand-written test rules (6 valid, 4 broken on purpose)
benchmark/   the 36 benchmark requests and the synthetic log data
tests/       36 automated tests
results/     evaluation output
```

## Who did what
**Ariana (Person A):** the language and grammar, parser, AST, semantic analyzer, code generator,
Gemini pipeline and repair loop, benchmark, evaluation, and the live demo.
**Zulaykha (Person B):** the first AST JSON schema, the plain-English requests and evaluation plan,
the first Gemini connection design, choosing the CIC-IDS2017 dataset, and the report.

## AI-tool usage
As the course allows, we used AI tools during development and disclose that here. Details of which
tools were used for what, and how we checked the results, are in `AI_USAGE.md` and in the report.
