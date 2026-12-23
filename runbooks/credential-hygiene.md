# Credential lifecycle and rotation

## Detection
A stale credential: a service account whose password or key was last rotated beyond the policy age (90 days) breaks
the credential-lifecycle control. Not vault-managed accounts are the highest risk.

## Remediation steps
1. Confirm the owner of the stale credential and every application that uses the credential (dependency list in the CMDB).
2. Open a standard change; schedule rotation in the application's maintenance window.
3. Rotate in the vault, deploy the new secret, then verify the application health check passes.
4. Revoke the old credential only after the health check has passed.
5. Onboard the account into vault-managed automatic rotation and record the evidence for audit.
