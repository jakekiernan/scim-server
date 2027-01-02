# Security policy

## Supported versions

Security fixes land on `main`.

## Reporting a vulnerability

Use GitHub private vulnerability reporting on this repository if it is enabled. If it is not, open a private advisory request with the repository owner. Do not file a public issue for an unfixed vulnerability.

Include:

- A description of the issue and impact
- Steps to reproduce with synthetic data only
- Affected commit or version

Please do not include real directory data, production tokens, or employer systems.

## Security design

- IdP clients authenticate with a bearer token. Tokens are 256-bit random values, shown once, and stored as `HMAC-SHA-256(pepper, token)`.
- `SCIM_TOKEN_PEPPER` must be at least 32 characters and must not be committed.
- The process speaks HTTP. Terminate TLS in front of it before exposing `/scim/v2`.
- Logs omit `Authorization`, query strings, request bodies, and resource attributes.
- Filter SQL is compiled from an attribute allow-list and bound parameters.
- Optional SCIM `password` values are hashed with Argon2id and never returned.
- Cursor values are AES-256-GCM sealed. Forged or truncated cursors fail closed with `invalidCursor`. Possession of a cursor does not grant access; list requests still require a valid bearer token.

## Deliberate tradeoffs

- Static bearer tokens match Entra ID and common Okta app configurations. A leaked read-write token is full directory access. Give reporting tools a `--read-only` token, and set `--expires-in-days` where the IdP owner can renew it. Rotate by minting a replacement, updating the IdP, then revoking the old token id.
- HMAC is used for API tokens because they are high-entropy secrets, not user passwords.
- `If-Match` is enforced when present. A mismatch returns 412. IdPs usually omit it, and may not retry a 412, so the server reapplies such a PATCH to the newer version itself. Concurrent PATCH requests all take effect. For PUT without `If-Match`, the last write wins.
- Entra ID's default PATCH dialect is accepted: string booleans for `active`, and member removal with a value array. A literal RFC reading of that member-remove payload would wipe the group.
- Rate limiting is expected at the reverse proxy. The process enforces body, filter, page, member, and statement timeouts.

## Local compose secrets

`docker-compose.yml` contains local-only defaults, including a bootstrap token. Do not reuse those values outside a laptop demo.
