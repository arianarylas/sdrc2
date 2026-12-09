#!/usr/bin/env bash
# Reproduce the Dec 9 evaluation end to end.
#   1. unit tests (no network)
#   2. benchmark x 4 conditions on Gemini (cached; re-runs cost nothing)
#   3. log replay on the synthetic sample, and on CIC-IDS2017 if the CSVs are in data/cic/
set -euo pipefail
cd "$(dirname "$0")"
PY=${PYTHON:-python3}

echo "== 1. tests"
$PY -m pytest -q tests

echo "== 2. benchmark (Conditions a, b, c)"
$PY -m sdrc eval "$@"

echo "== 3. log replay: synthetic sample"
[ -f benchmark/data/synthetic_events.csv ] || $PY benchmark/data/make_synthetic.py
$PY -m sdrc replay programs/0[1-4]*.rule programs/replay/*.rule \
    --data benchmark/data/synthetic_events.csv | tee results/replay_synthetic.md

for f in data/cic/*.csv; do
  [ -e "$f" ] || continue
  echo "== 3b. log replay: $f"
  $PY -m sdrc replay programs/replay/*.rule --data "$f" | tee "results/replay_$(basename "$f" .csv).md"
done
