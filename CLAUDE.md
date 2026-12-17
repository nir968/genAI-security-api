# CLAUDE.md

GenAI Security Gateway: a FastAPI gateway that scans prompts, model answers and AI-agent tool calls (DLP engine, prompt-injection checks, optional LLM arbitration for gray-zone prompts), with an MCP security proxy for agents, a React dashboard, and a labeled evaluation set with a regression gate. Details are in `README.md` and `docs/`.

| Folder | What it is |
| --- | --- |
| `gateway/` | FastAPI app (`main.py`), `detection.py` (rules), `dlp/` (detectors, policy), `injection.py`, `arbitration.py` (LLM arbiter), `mcp_security.py` (`/scan`, MCP events and approvals), `llm.py` |
| `agent_security/` | `mcp_proxy/` (the proxy), `demo_server/` (corp-docs MCP server), `demo_agent.py` (scripted agent) |
| `frontend/` | React + TypeScript + TanStack Query + Tailwind dashboard, served by nginx |
| `eval/` | `dataset.jsonl` (196 cases), `run_eval.py`, `thresholds.yaml` (the CI gate), `reports/` |
| `scripts/` | `seed_demo.py`, `check_links.py` |
| `docs/` | detailed docs and screenshots; `.claude/` holds the shared Claude Code config |

## Commands (Windows 11)

- Python tests, from the repo root: `python -m pytest`. With coverage: `python -m pytest --cov=gateway --cov=agent_security --cov=eval --cov-fail-under=90`. Setup that works here: `python -m venv .venv` then `.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt` (the pinned packages install on Python 3.13; CI uses 3.12), then run `.\.venv\Scripts\python.exe -m pytest ...`. The system Python lacks `pytest-cov` and `mcp`. `.venv/` is git-ignored. The config is in `pyproject.toml`; `gateway/`, `agent_security/` and `eval/` are source roots, so `import main`, `import mcp_proxy`, `import loader` work.
- Frontend, in `frontend/`: `npm run lint`, `npm run typecheck`, `npx vitest run --coverage`, `npm run build`. Run npm from PowerShell; Git Bash does not have node on its path.
- Docker: run `docker compose ...` from **PowerShell**. Git Bash fails on `docker-credential-desktop`. Docker Desktop must be running. `docker compose up --build -d`, then the dashboard is http://localhost:5001 and the gateway http://127.0.0.1:8000. Never use `docker compose down -v` unless asked: it wipes the audit database.
- Eval: `python eval/run_eval.py --mode rules --split test --check` (the gate), `--split dev` while tuning. LLM mode: `ollama pull llama3.2:3b`, then `python eval/run_eval.py --mode rules+llm --split dev --model llama3.2:3b --timeout 60`.
- Demo: copy `.env.example` to `.env` and set `MCP_PROXY_TOKEN` (`python -c "import secrets; print(secrets.token_urlsafe(32))"`), `python scripts/seed_demo.py`, `pip install -r agent_security/requirements.txt`, `python agent_security/demo_agent.py --auto-approve --rug-pull`.
- Markdown links: `python scripts/check_links.py` (README, docs, eval README).
- Shell quirks: PowerShell keeps its working directory between calls, so `Set-Location` back to the repo root after visiting `frontend/`. Long Bash heredocs that mix quote styles can fail: write the file with the Write tool instead. A command whose text contains `git push` is blocked by the project hook, even inside a string.

## Working rules

- One branch per step. Never commit to `main`. Conventional commits (`feat(scope): ...`, `fix`, `docs`, `chore`, `test`), each ending with the `Co-Authored-By` line from the session's attribution reminder.
- Commit locally and **never push**. The human pushes and opens the pull request.
- Coverage gates: Python total >= 90 (`--cov-fail-under=90`), frontend lines >= 80. Do not lower a gate or a threshold in `eval/thresholds.yaml` to make a build pass.
- **Never tune on the eval test split.** Tune rules, cue lists and prompts with `--split dev`; run `--split test` once at the end. Report results honestly, also when they are bad.
- Do not change runtime behavior, endpoints, response shapes or policies in a docs, config or cleanup step. If you find a real bug there, stop and describe it.
- Keep default behavior stable: arbitration is off unless `ARBITRATION_ENABLED=true`, and the default responses must stay byte-identical.
- Frontend: TypeScript strict, no `any`, no `dangerouslySetInnerHTML`, exact pinned versions, logic in `lib/` with unit tests, data through `src/api/`.

## Security rules of this codebase

- No literal secret-like strings in code, tests or data (GitHub push protection): build them at run time (`"ghp_" + random alphanumerics`), or use placeholders such as `{{GITHUB_TOKEN}}` in `eval/dataset.jsonl`. `.env` is git-ignored; never print or commit a token.
- Only masked data goes into logs and the database. The audit log, MCP events and approvals never hold raw values.
- Regexes must be linear time: bounded repetition, no nested quantifiers. Inputs of 100 KB must scan in well under a second.
- The MCP proxy fails closed: if the gateway is unreachable or errors, the call is refused.
- Hard DLP findings (card, IBAN, Israeli ID, AWS key, GitHub token, private key, JWT) are never weakened by the LLM; the LLM may only add a block. Text sent to the LLM is masked first and treated as data inside random delimiters.
- The gateway port stays bound to `127.0.0.1` in `docker-compose.yml`. The dashboard has no authentication yet; do not present it as secure for public exposure.
- Tests never call a real LLM or the real network.

## Skills and settings

`.claude/skills/verify` runs every check and prints one table; `ship-step` closes a step (never pushes); `explain-step` explains the branch for learning. `.claude/settings.json` allows read-only and test commands and denies `git push` in every form.

## Final summary after every step

1. **Commits**: the list (`git log --oneline`).
2. **Test results**: counts per suite with coverage (pytest, frontend, eval gate).
3. **Verification**: what was run and what it showed (stack up, demo agent, links), including anything not run.
4. **Design decisions not in the spec**: short and concrete.
5. **Things to know**: limitations, risks, caveats, anything that could not be done.
