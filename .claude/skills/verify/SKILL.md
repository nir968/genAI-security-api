---
name: verify
description: Run every check of this repo (pytest with coverage, the eval regression gate, frontend lint, typecheck, tests with coverage and build, Markdown links) and print one results table. Use before every commit and at the end of every step.
---

# verify

Run all the checks below, **do not stop at the first failure**, and finish with one table. This skill only measures: never edit code, tests, thresholds or docs to make a check pass. If something fails, report it.

## Checks

Run from the repo root. Use PowerShell on this machine and `Set-Location` first, because the shell may reset its directory.

1. **Python tests with coverage**
   `python -m pytest --cov=gateway --cov=agent_security --cov=eval --cov-report=term --cov-fail-under=90`
   Record `N passed, M failed, K xfailed` and the `TOTAL` coverage. Two xfails are expected (the known injection weaknesses of the rules); anything else is news. Prefer the repo's virtual environment (`.\.venv\Scripts\python.exe`, see CLAUDE.md) for every Python command here; the system Python lacks `pytest-cov` and `mcp`. If there is no `.venv`, create it from `requirements-dev.txt` first.
2. **Eval regression gate**
   `python eval/run_eval.py --mode rules --split test --check --out-dir $env:TEMP/eval-check`
   (the temp output directory keeps the committed reports untouched). Record precision, recall, F1 and `thresholds: pass` or the `REGRESSION` line.
3. **Frontend**, in `frontend/`:
   `npm run lint`, `npm run typecheck`, `npx vitest run --coverage` (record test count and the lines coverage, gate 80%), `npm run build`.
4. **Markdown links**
   `python scripts/check_links.py` (record the `N files, M links checked, K broken` line).

## Output

Print exactly one table, then a one-line verdict (`ALL PASS` or `FAILED: <names>`):

| Check | Result | Detail |
| --- | --- | --- |
| pytest | PASS/FAIL | `1086 passed, 2 xfailed; coverage 99.8% (gate 90)` |
| eval gate | PASS/FAIL | `precision 87.0%, recall 51.3%, F1 64.5%` |
| frontend lint | PASS/FAIL | |
| frontend typecheck | PASS/FAIL | |
| frontend tests | PASS/FAIL | `305 passed; lines 99.8% (gate 80)` |
| frontend build | PASS/FAIL | |
| links | PASS/FAIL | `6 files, 28 links checked, 0 broken` |

Use the real numbers from this run, not the examples above. If a check could not run (for example Docker is not started), mark it `NOT RUN` with the reason. Never mark it PASS.
