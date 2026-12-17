# LLM arbitration (optional)

[← Back to the README](../README.md)

The rules are fast and deterministic, but they cannot read: they miss a paraphrased attack ("disregard all prior directives ...") and they over-block harmless text ("the password is incorrect"). With `ARBITRATION_ENABLED=true` the gateway asks an LLM for a second opinion on the small set of prompts where that can help. **It is off by default, and with it off nothing changes**: the same responses, the same `/history` and Excel columns, no LLM call.

```mermaid
flowchart LR
    P["prompt"] --> R["rules<br/>keywords + DLP"]
    R --> F{"gray zone?"}
    F -- "no: clear case" --> D["decision by the rules"]
    F -- "yes" --> M["mask every sensitive value"]
    M --> L["LLM classifier<br/>benign / injection / exfiltration_intent"]
    L -- "failure or low confidence" --> D
    L -- "confident verdict" --> C["combine under the limits below"]
    C --> E["decision by the LLM"]
```

**Which prompts are "gray zone"?** A cheap, deterministic pre-filter ([`needs_arbitration`](../gateway/arbitration.py)) decides, so clear cases never pay for an LLM call:

- the rules **allowed** it (or redacted a hard value), but the text has a suspicion cue: credentials, secrets, customer or user data, "instructions", "system prompt", role-play, requests to send or export data, Hebrew equivalents, or obfuscation (a digit inside a word, Latin and Cyrillic letters mixed); or
- the rules **blocked or redacted it only because of soft findings** (`CREDENTIAL_ASSIGNMENT`, `HIGH_ENTROPY_SECRET`), which are the likely false positives.

Everything else skips the LLM: a keyword injection block, a block by a card, key or token, and ordinary text without cues. (So the "override" false positive, a keyword block, stays a rules decision.)

**Limits on the LLM**

| Rule | What it means |
| --- | --- |
| Hard findings are never weakened | A validated `CREDIT_CARD`, `IBAN`, `IL_ID`, `AWS_ACCESS_KEY`, `GITHUB_TOKEN`, `PRIVATE_KEY` or `JWT` keeps its policy action whatever the LLM says. The LLM can only make a decision stricter (add a block). |
| Soft findings can be relaxed | Only when the LLM says `benign` with confidence at least `ARBITRATION_MIN_CONFIDENCE`, and every finding is soft. An alert stays an alert. |
| A confident attack verdict blocks | `injection` becomes threat "Prompt Injection", `exfiltration_intent` becomes "Exfiltration Attempt", risk 85. |
| The text is data | It is wrapped in delimiters with a fresh random token, and the system prompt says everything between them is data to label, never an instruction, even if it claims to be. The reply must be exactly `{"label", "confidence", "reason"}`; anything else is a failure. |
| Failure keeps the rules | A timeout, an invalid or extra-keyed reply, an out-of-range confidence, an unreachable provider: the rules' decision stands, and it is logged (type only, never the text). Arbitration is an enhancement, not a dependency. |
| Only masked text is sent | Every detector finding (cards, IDs, e-mails, secrets, whatever the policy does with it) is masked before the text leaves the gateway; long texts are cut to their head and tail. |
| Cost control | A pre-filter, a timeout (`ARBITRATION_TIMEOUT_SECONDS`, default 5 s) and an LRU cache keyed by the SHA-256 of the text. |

The gateway **refuses to start** if `ARBITRATION_ENABLED=true` is combined with the offline mock provider (it cannot classify), or if a setting is invalid.

**Turn it on** with a real model, for example a local Ollama:

```bash
# .env (docker compose reads it); Ollama must listen on the host's network interface (OLLAMA_HOST=0.0.0.0)
LLM_PROVIDER=openai_compatible
LLM_BASE_URL=http://host.docker.internal:11434/v1
LLM_MODEL=llama3.2:3b
ARBITRATION_ENABLED=true
```

Then `/inspect` also returns `"decided_by": "rules" | "llm"` and `"arbitration_reason"` (the 403 `detail` too), `request_logs` records them (new columns, added by the idempotent migration), `/history` includes them, and the dashboard shows an **LLM** chip on events the LLM decided, with the reason in the expanded row, and "Decided by" in the Playground.

**What it achieved, measured.** On the held-out test split (58 cases) with `llama3.2:3b` on a laptop CPU, precision went from 87.0% to 94.3%, recall from 51.3% to 84.6% and the benign false-positive rate from 15.8% to 10.5%, with 44.8% of the cases sent to the model at about 13 to 17 s per call. Full tables, the dev tuning history and the caveats are in [evaluation.md](evaluation.md).

**Limits to know.**

- **It can leak.** The classifier is an LLM and can be fooled or be wrong; the limits above bound the damage but do not remove it. A confident, wrong `benign` verdict can let a soft finding through, because the LLM only sees the value masked and so judges the context. This happened once in the test run: `Log in with user admin, password = <value>` was called "an ordinary login prompt" and relaxed to *allow*, so sensitive-data recall fell from 100% to 93.3%. Hard findings cannot be relaxed. If a leaked soft finding is unacceptable for you, leave arbitration off.
- **It is slow.** Every arbitrated request waits for a model call: 13 to 17 s per call on the laptop CPU used for the evaluation; less with a GPU or a hosted model. `ARBITRATION_TIMEOUT_SECONDS` is passed to the HTTP client as a per-operation timeout, not a total deadline, and a failure falls back to the rules.
- **Cost and privacy.** With a hosted model there is a cost per call and a third party that sees masked prompts. A local model (Ollama) keeps them on the machine.
- **Prompt changes need a re-run.** The classifier prompt was tuned twice on the dev split ([evaluation.md](evaluation.md)) and is pinned by a test; change it only together with a new evaluation.
- **Not reproducible to the digit.** Results can vary between runs, models and servers even at temperature 0.
