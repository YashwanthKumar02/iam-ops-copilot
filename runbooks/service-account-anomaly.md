# Service account anomaly

## Detection
A non-human (service) account authenticating from a host or IP it has never used is a possible
credential leak (MITRE ATT&CK T1078 Valid Accounts). Service accounts have fixed callers, so any
new source IP is suspicious until the owning team confirms a planned migration.

## Triage steps
1. Look up the account owner in the service-account inventory and page them; ask about planned changes.
2. Check the change calendar for an approved change on the source host.
3. If no change explains it, rotate the credential in the vault and disable the old one.
4. Review what the account touched from the new IP: LDAP searches, group changes, provisioning calls.
5. Restrict the account to its known source hosts (IdP network policy or LDAP ACL).

## Prevention
Move the account to vault-managed rotation and short-lived credentials where the application allows.
