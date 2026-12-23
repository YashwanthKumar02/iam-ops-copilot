# TLS certificate expiry

## Detection
Public TLS certificates are limited to 200 days from March 2026, 100 days from March 2027 and
47 days from March 2029. Alert when less than a third of the lifetime is left. An invalid or
expired certificate on the IdP, LDAPS or federation endpoint breaks SSO for everyone.

## Renewal steps
1. Identify the certificate owner and the endpoints that present it (load balancer, IdP, LDAPS).
2. Renew through the ACME client or the internal CA; keep the same key type and SANs.
3. Deploy to every endpoint in the inventory, then re-run the expiry check against each one.
4. For SAML signing certificates, publish new metadata and coordinate with service providers first.
5. Record the renewal in the change ticket and move the endpoint to automated renewal.
