# Frontend

[← Back to the README](../README.md)

A single-page app in [`frontend/`](../frontend/), built with Vite and served by nginx (`nginxinc/nginx-unprivileged`, non-root).

- **Stack:** React 19, TypeScript (strict, no `any`), react-router, TanStack Query for all server data, Recharts, Tailwind CSS v4. Tests: Vitest, React Testing Library, MSW. Dependency versions are pinned exactly in `package.json`.
- **Overview (`/`)** – stat cards, an activity chart (events per time bucket, stacked by action, with a 1h / 24h / 7d selector) and a bar chart of sensitive data by type. Every chart has a "View as table" fallback.
- **Events (`/events`)** – the audit log as a table, newest first: filter by action, direction, data type, text and time range; 25 rows per page; click a prompt to expand it (masks highlighted); **Export CSV** (filtered rows, UTF-8 BOM) and **Download Excel** (the gateway's `/export-excel`). With [LLM arbitration](arbitration.md) on, rows the LLM decided carry an **LLM** chip and the arbiter's reason appears in the expanded row.
- **Playground (`/playground`)** – type or pick a sample prompt, then **Inspect** (`POST /inspect`) or **Send to chat** (`POST /chat`). Shows the action, risk score, data types and the redacted text with every mask highlighted. A 403 is shown as "Blocked", not as an error. With arbitration on, it also shows "Decided by: rules" or "Decided by: LLM arbiter" and the reason.
- **Agents (`/agents`)** – the MCP security proxy's audit trail: stat cards (calls allowed and blocked, injections removed, results redacted, tool poisoning, approvals granted / denied / expired), an event table, newest first, with a colour and label per category (allowed, blocked, sanitized, tool poisoning, approval), filters (category, tool, text, 1h / 24h / 7d), 25 rows per page and expandable details, plus a collapsible "How the proxy protects agents" panel. See [Agent security (MCP)](agent-security.md).
- **Approvals (`/approvals`)** – sensitive tool calls waiting for a person. One card per pending approval with the tool, server, reason, a live countdown (red under 30 seconds, "Expired" at zero) and the masked arguments, pretty-printed; invisible characters such as `<U+200B>` are highlighted so you see what a screen would hide. **Approve** needs a second click on "Confirm send"; **Deny** is one click. A recent-decisions table sits below. The header shows an **Approvals** badge with the pending count on every page. See [Human approval in the dashboard](agent-security.md#human-approval-in-the-dashboard).
- **Live / Paused** toggle in the header: stats, history, MCP events and the gateway status refresh every 10 seconds while Live. Pending approvals are polled every 3 seconds even when paused, because they expire. An "API offline" banner appears when requests fail.

To run the dashboard against a local gateway (Vite dev server with an `/api` proxy) and to fill it with demo data, see [Local development](configuration.md#local-development-with-the-dashboard) and [Demo data](configuration.md#demo-data).

## Tests and checks

```bash
cd frontend
npm run lint        # ESLint (typescript-eslint, react-hooks)
npm run typecheck   # tsc --noEmit
npm test            # Vitest, no real network (MSW)
npx vitest run --coverage   # coverage, fails under 80% lines
npm run build
```

## Screenshots

Taken from the running stack with demo data (`scripts/seed_demo.py` and the demo agent).

![Overview: stat cards, the agent security row, activity and sensitive data by type](screenshots/overview.png)

*Overview: gateway totals, the new "Agent security" row (blocked calls, injections removed, pending approvals) and the activity chart.*

![Playground: an IBAN is redacted before it would reach the model](screenshots/playground.png)

*Playground: the IBAN sample after **Inspect**. The gateway masks it as `[REDACTED:IBAN]` and reports risk score 60.*

![Agents: proxy statistics and the event table with an expanded row](screenshots/agents.png)

*Agents: what the MCP security proxy did. Each event has a category colour and label; a row is expanded to show its details.*

![Approvals: a pending send_email request with a countdown and masked arguments](screenshots/approvals.png)

*Approvals: a real pending request from the demo agent, waiting for a person. The recipient is masked, and the header badge shows the pending count.*
