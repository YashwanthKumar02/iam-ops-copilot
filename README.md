# iam-ops-copilot

AI-assisted operations for Identity and Access Management (IAM) platforms. It reads authentication
logs, finds anomalies, groups related alerts into one incident, retrieves the matching runbook
sections, has an LLM write a triage note, and files a ServiceNow incident. Dynatrace problems can
come in through a webhook and go through the same steps.

```
auth logs (SQLite) ──► detectors ──► correlation ──► runbook retrieval (BM25) ──► LLM triage ──► ITSM ticket
Dynatrace webhook ──┘   robust z-score   shared entity +    runbooks/*.md           Claude, JSON     ServiceNow Table API
TLS endpoints ──────┘   new-IP, age      15-min window                               schema, cited    or outbox/*.json
```

## Run it

```bash
py -3.12 -m venv .venv && .venv/Scripts/python -m pip install -e ".[dev]"
.venv/Scripts/python -m pytest -q
.venv/Scripts/python -m iam_copilot demo --check-cert github.com --check-cert expired.badssl.com
.venv/Scripts/python -m iam_copilot certs login.microsoftonline.com ldap.example.com:636
.venv/Scripts/python -m iam_copilot serve --port 8090      # POST /webhook/dynatrace, GET /incidents
powershell -File scripts/Get-ExpiringCerts.ps1 -Days 60    # Windows certificate store, as JSON
```

Triage uses Claude when credentials resolve (`ant auth login`, or set `ANTHROPIC_API_KEY`).
Without them, or with `IAM_COPILOT_OFFLINE=1`, it writes a rules-based note from the top runbook,
so the pipeline never stops because the LLM is down. Tickets go to `outbox/` unless `SN_INSTANCE`,
`SN_USER` and `SN_PASSWORD` are set.

## What the demo finds

`simulate.py` writes 24 hours of traffic for four IAM apps (~59k events) and injects three problems.
The detectors find exactly those three, with no false positives on the other apps (tested):

| Incident | Signals | Priority | Runbook |
|---|---|---|---|
| Password spray on sso-portal | failure spike (z≈158) + lockout surge, merged into one incident | P2 | password-spray |
| svc-hr-sync bound to LDAP from a new IP | service account from an IP never seen for it | P1 | service-account-anomaly |
| svc-backup credential 200 days old | rotation age over 90-day policy | P4 | credential-hygiene |
| expired.badssl.com | live TLS check: certificate expired | P1 | certificate-expiry |

## Design decisions

- **Robust z-score (median and MAD), not mean and standard deviation.** One earlier spike in the
  baseline would inflate the standard deviation and hide the next one.
- **Correlation by shared entity within 15 minutes.** Two alerts about the same app or account
  become one ticket, which is what cuts alert noise for on-call.
- **Stable incident key → ServiceNow `correlation_id`.** Re-running never opens a duplicate ticket.
- **The LLM recommends, a human acts.** No remediation is automated. Log fields are wrapped in
  `<incident>` and the system prompt says to treat them as data, because usernames and reasons in
  auth logs can be attacker-controlled (prompt injection).
- **Citations are checked.** Runbook ids the model returns that it was never shown are dropped and
  confidence is set to low.
- **Structured output** (`output_config.format` with a JSON schema), so the ticket body never
  depends on parsing free text.
- **Certificate thresholds as a share of lifetime.** Public TLS certificates are capped at 200 days
  since 15 March 2026, 100 days from 2027 and 47 days from 2029 (CA/B Forum SC-081v3); a fixed
  "30 days left" alert stops making sense.
- **BM25 instead of a vector database.** Five runbooks don't need embeddings. The upgrade path is
  in `runbooks.py`.

## What it covers

| Area | Where |
|---|---|
| LLM APIs, RAG, prompt engineering | `triage.py`, `runbooks.py` |
| Anomaly detection, event correlation, intelligent incident management | `detect.py`, `correlate.py` |
| Python, SQL, REST APIs | SQL detectors in `detect.py`; `server.py`; ServiceNow client in `itsm.py` |
| Monitoring + ITSM integration, webhooks | `server.py` (Dynatrace), `itsm.py` (ServiceNow) |
| Service accounts, certificates, credential lifecycle | `detect.stale_credentials`, `certs.py`, `scripts/Get-ExpiringCerts.ps1` |
| PowerShell | `scripts/Get-ExpiringCerts.ps1` |
| Git, CI/CD | `.github/workflows/ci.yml` |

## Limits

- The data is synthetic. Point `auth_events` at a real export (Okta System Log, Entra sign-in
  logs, AD event 4625/4740) before you quote any detection numbers.
- Not yet checked against a real ServiceNow instance or a live Dynatrace tenant. A free ServiceNow
  Personal Developer Instance is the next step.
- The LLM path was not run in this build (no API credentials on the build machine); the offline
  path and every other part are covered by tests.
