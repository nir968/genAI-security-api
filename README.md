# GenAI Security Gateway

A security gateway that sits between applications and LLMs, and between AI agents and the tools they call. It scans prompts, model responses and agent tool calls for sensitive data and attacks, blocks or redacts what a policy says, and keeps a masked audit trail. A React dashboard shows what it did and lets a person approve risky agent actions.

![Approvals page: a pending send_email request with a countdown and masked arguments](docs/screenshots/approvals.png)

*A real pending approval from the demo agent, waiting for a person. More screenshots: [Overview](docs/screenshots/overview.png), [Agents](docs/screenshots/agents.png), [Playground](docs/screenshots/playground.png).*

## What it does

- **DLP engine.** Finds 11 data types (credit cards, IBANs, Israeli IDs, e-mails, Israeli phones, AWS keys, GitHub tokens, private keys, JWTs, credential assignments, high-entropy secrets) with *validated* detectors (Luhn, ID check digit, IBAN mod-97, JWT header decoding), and applies a YAML policy: block, redact or alert. It scans prompts going in and model answers coming out, and the audit log stores only masked text. → [docs/dlp.md](docs/dlp.md)
- **MCP security proxy.** Sits between an AI agent and its MCP servers: tool poisoning and "rug pulls" are caught by hashing tool definitions, indirect prompt injection is removed from tool results, tool arguments go through DLP, an allowlist hides other tools, and sensitive actions wait for a **human approval bound to the exact arguments**. It fails closed. → [docs/agent-security.md](docs/agent-security.md)
- **Dashboard.** React + TypeScript: overview charts, the event log, an agent-security view, a live approvals queue, and a playground. → [docs/frontend.md](docs/frontend.md)
- **Optional LLM arbitration.** For gray-zone prompts the rules cannot settle, an LLM gives a second opinion under strict limits (it can never weaken a hard DLP finding, sees only masked text, and any failure keeps the rules decision). Off by default. → [docs/arbitration.md](docs/arbitration.md)

## Results

Measured on the held-out **test split** (58 labeled prompts that were never used for tuning) with [`eval/run_eval.py`](eval/run_eval.py):

| | Precision | Recall | F1 | Benign false-positive rate | Sent to the LLM | p95 latency |
| --- | --- | --- | --- | --- | --- | --- |
| Rules only (the default) | 87.0% | 51.3% | 64.5% | 15.8% | 0% | 0.1 ms |
| Rules + LLM arbiter (`llama3.2:3b`) | **94.3%** | **84.6%** | **89.2%** | **10.5%** | 44.8% | 16.6 s |

The DLP engine reliably finds sensitive data, but keyword rules cannot read intent: they flag only 4 of the 14 test injections. The LLM arbiter catches most of the rest (recall 51% → 85%), at a price: 45% of this deliberately adversarial set goes to the model, each call takes about 16 s on a laptop CPU (Intel i5-1235U, 15.7 GB RAM, no GPU), and in the test run it let one real credential through, which is why it is optional and off by default. The set is small and self-written (196 cases) and the LLM result comes from one model; caveats and the full tables are in [docs/evaluation.md](docs/evaluation.md).

## Architecture

```mermaid
flowchart LR
    Client["Client / AI app"] -- "POST /inspect, /chat" --> Gateway
    Agent["AI agent"] -- "MCP (stdio)" --> Proxy["MCP security proxy"]
    Proxy -- "MCP (stdio)" --> Server["MCP server (untrusted)"]
    Proxy -- "/scan, /mcp/* + token" --> Gateway
    Browser["Browser"] -- ":5001" --> Nginx

    subgraph Docker network: app-net
        Nginx["frontend<br/>nginx :8080<br/>React SPA"] -- "/api/* (prefix stripped)" --> Gateway["gateway<br/>FastAPI :8000<br/>injection check + DLP engine"]
        Gateway --> DB[("SQLite<br/>volume: gateway-data → /data")]
    end

    Gateway -. "/chat (redacted input), arbitration (masked text)" .-> LLM["LLM provider<br/>mock / OpenAI-compatible / Ollama"]
    LLM -. "answer (scanned + redacted)" .-> Gateway
```

| Folder | What it is |
| --- | --- |
| [gateway/](gateway/) | FastAPI inspection API, DLP engine, audit log, LLM arbiter |
| [agent_security/](agent_security/) | MCP security proxy, demo MCP server, scripted demo agent |
| [frontend/](frontend/) | React dashboard served by nginx |
| [eval/](eval/) | Labeled evaluation set (196 cases), harness and regression gate |
| [scripts/](scripts/) | Demo data generator, Markdown link checker |

## Quick start

You need Docker and Python 3.10+.

```bash
git clone https://github.com/nir968/genAI-security-api.git && cd genAI-security-api
cp .env.example .env            # PowerShell: Copy-Item .env.example .env
python -c "import secrets; print(secrets.token_urlsafe(32))"   # paste it after MCP_PROXY_TOKEN= in .env

docker compose up --build -d    # dashboard: http://localhost:5001, API docs: http://localhost:8000/docs
python scripts/seed_demo.py     # fill the dashboard with demo requests

pip install -r agent_security/requirements.txt
python agent_security/demo_agent.py --auto-approve --rug-pull    # a scripted agent through the proxy
```

Open http://localhost:5001. Run the demo agent without `--auto-approve` and it waits at scenario G: approve it on the **Approvals** page. Environment variables, local development without Docker and CI are in [docs/configuration.md](docs/configuration.md).

## Tech stack

Python, FastAPI, SQLAlchemy, SQLite · React, TypeScript, TanStack Query, Tailwind CSS, Recharts · nginx · Docker Compose · pytest, Vitest, React Testing Library, MSW · GitHub Actions · MCP Python SDK · Ollama (optional, for the LLM arbiter).

## Quality

- **Tests:** 1,091 pytest tests (gateway 652, MCP proxy and demo 355, evaluation harness 84; two of them are expected failures that document known weaknesses of the rules) and 305 Vitest tests for the dashboard. No test calls a real LLM or the network.
- **Coverage gates:** Python total ≥ 90% (measured 99.8%), frontend lines ≥ 80% (measured 99.8%). CI fails below either.
- **Evaluation gate:** the rules must stay above the thresholds in [eval/thresholds.yaml](eval/thresholds.yaml) on the held-out test split.
- **CI** ([.github/workflows/main.yml](.github/workflows/main.yml)) runs four jobs on every pull request and every push to `main`: *Build & Check Code* (pytest + coverage), *Frontend* (lint, typecheck, tests, build), *Detection evaluation* (the gate, with the report on the run summary) and *Docker config & build*.

## Built with AI

This project was written with Claude Code. Each step started from a written spec, ran on its own branch, became its own pull request, was reviewed before merge, and was checked by the test suite, the evaluation gate and CI. The repo includes [CLAUDE.md](CLAUDE.md) (project facts and rules for the assistant) and project skills in [.claude/skills/](.claude/skills/): `verify` runs every check and prints one table, `ship-step` closes a step with local commits and never pushes, and `explain-step` explains a branch for learning. A project setting and a hook block `git push`, so publishing stays a human decision.

## Documentation

| Page | Contents |
| --- | --- |
| [docs/dlp.md](docs/dlp.md) | the 11 data types, the policy file, the audit log, chat with an LLM |
| [docs/agent-security.md](docs/agent-security.md) | threat model, the five controls, fail-closed, human approval flow, demo, connecting a real agent |
| [docs/arbitration.md](docs/arbitration.md) | how the LLM arbiter works, its limits, how to turn it on |
| [docs/evaluation.md](docs/evaluation.md) | labels, split, harness, regression gate, full results and limitations |
| [docs/frontend.md](docs/frontend.md) | dashboard pages, tests, screenshots |
| [docs/configuration.md](docs/configuration.md) | endpoints, Docker Compose, every environment variable, local development, CI |

## Known limitations

- **No dashboard authentication.** Anyone who can open the dashboard (port 5001) can approve an agent action. The gateway port is bound to `127.0.0.1`; keep the dashboard on localhost or a private network.
- **Injection detection is heuristic.** Keyword and pattern rules miss paraphrases; the optional LLM arbiter helps but is itself fallible.
- **The evaluation set is small and self-written** (196 cases), so differences of a few points are noise.
- **SQLite and a single instance.** Fine for a demo, not for a horizontally scaled deployment. Not deployed publicly.
