# Password spray / brute force against SSO

## Detection
An auth failure spike on the SSO portal from many accounts and a small set of source IPs or one
external range is a password spray (MITRE ATT&CK T1110.003). A lockout surge in the same window
confirms accounts are being hit at the lockout threshold.

## Triage steps
1. Pull the top source IPs and ASNs for failures in the spike window; confirm they are external.
2. Check whether any targeted account had a success from the same range after the failures.
3. Block the source range at the WAF or IdP network zone; do not block the whole country first.
4. Force password reset and session revocation for any account with a success from the range.
5. Unlock legitimate users who were locked out, after confirming with the service desk.
6. Raise to the security incident team if any success came from the spraying range.

## Rollback
Remove the network-zone block once failures from the range fall back to baseline for 24 hours.
