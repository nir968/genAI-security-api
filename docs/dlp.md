# DLP engine

[← Back to the README](../README.md)

Detection is deliberately not "keyword in text": each detector validates its candidates, so a random 16-digit number is not reported as a card and the sentence "I forgot my password" is not reported as a leak.

| Data type | How it is validated | Default action (risk) |
| --- | --- | --- |
| `CREDIT_CARD` | 13-19 digits (single space/dash separators) + Luhn checksum | block (80) |
| `IBAN` | country-specific length + ISO 13616 mod-97 | redact (60) |
| `IL_ID` | 9 digits + Israeli ID check digit; counted only with an ID keyword within 30 characters before it (e.g. `ת.ז`, `ID number`) | redact (60) |
| `EMAIL` | address syntax | alert (30) |
| `PHONE_IL` | `05X-XXXXXXX` and `+972 5X…` forms | alert (30) |
| `AWS_ACCESS_KEY` | `AKIA` / `ASIA` + 16 characters | block (90) |
| `GITHUB_TOKEN` | `ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_` + 36, or `github_pat_` + 82 | block (90) |
| `PRIVATE_KEY` | a PEM private-key header; the whole block is masked | block (90) |
| `JWT` | three base64url segments whose header decodes to JSON with `alg` | block (90) |
| `CREDENTIAL_ASSIGNMENT` | `password` / `passwd` / `pwd` / `secret` / `api_key` / `token` followed by `:`, `=` or ` is ` and a value of 4+ characters | block (90) |
| `HIGH_ENTROPY_SECRET` | 20+ character token with letters and digits and Shannon entropy ≥ 4.0, not explained by another detector | alert (40) |

Actions: `allow` ignores the finding, `alert` lets the text through but reports the data type, `redact` replaces the value with a mask (`****1111` for cards, `d***@example.com` for emails, `[REDACTED:TYPE]` otherwise), `block` rejects the request. The final action is the most severe one found. The prompt-injection check runs first and always wins.

The same policy is applied to **model answers** (`/chat`), except that `block` becomes `redact`: the user still gets a reply, minus the sensitive part.

## Policy file

[`gateway/dlp/policy.yaml`](../gateway/dlp/policy.yaml) maps every data type to an action, a risk score and the minimum confidence a finding needs to count. Point `DLP_POLICY_PATH` at your own copy to change it. The file is validated at startup; an unknown type, unknown action or missing field stops the app with a clear error.

```yaml
data_types:
  CREDIT_CARD: {action: block,  risk_score: 80, min_confidence: low}
  IBAN:        {action: redact, risk_score: 60, min_confidence: medium}
  EMAIL:       {action: alert,  risk_score: 30, min_confidence: medium}
  # ... every data type must be listed; use `action: allow` to switch one off
```

## Audit log

When the engine finds something, the audit log (`/history`, `/export-excel`, the database) stores the text with **every** finding masked, never the raw value. Each entry also records `action`, `direction` (`input` / `output`) and the `data_types` found. Existing databases are upgraded automatically at startup.

## Chat with an LLM

```bash
curl -X POST http://localhost:8000/chat -H "Content-Type: application/json" \
     -d '{"message": "leak demo"}'
```

The default `mock` provider needs no network. For `leak demo` it answers with sample sensitive data, and the gateway returns it redacted:

```json
{"response": "... card ****1111 and access key [REDACTED:AWS_ACCESS_KEY].",
 "input_action": "allow", "output_action": "redact",
 "data_types": {"input": [], "output": ["AWS_ACCESS_KEY", "CREDIT_CARD"]}}
```

**Switching to Ollama** (running on the host, default port):

```bash
LLM_PROVIDER=openai_compatible \
LLM_BASE_URL=http://host.docker.internal:11434/v1 \
LLM_MODEL=llama3.2 \
docker compose up --build
```

On Linux, add `extra_hosts: ["host.docker.internal:host-gateway"]` to the `gateway` service. The same three variables work for OpenAI (`https://api.openai.com/v1` plus `LLM_API_KEY`) and Groq or any other OpenAI-compatible server.
