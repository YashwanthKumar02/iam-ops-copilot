# Monitoring problem on an IAM service

## Detection
A Dynatrace problem (availability, error rate or response time) on an IAM component such as the
IdP, directory, provisioning engine or PAM vault. Synthetic login monitor failures count here too.

## Triage steps
1. Open the problem's root-cause entity and check for a deployment or config change in the last hour.
2. Check the synthetic login monitor from more than one location to separate network from service faults.
3. Check dependencies: database connection pool, LDAP backend latency, certificate validity.
4. If a recent change is the cause, follow the change's rollback plan.
5. Post status to the incident channel every 30 minutes until resolved.
