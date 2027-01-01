# scim-server

[![CI](https://github.com/jakekiernan/scim-server/actions/workflows/ci.yml/badge.svg)](https://github.com/jakekiernan/scim-server/actions/workflows/ci.yml)
[![Dependency audit](https://github.com/jakekiernan/scim-server/actions/workflows/audit.yml/badge.svg)](https://github.com/jakekiernan/scim-server/actions/workflows/audit.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

`scim-server` is a SCIM 2.0 service provider written in Rust. An identity provider such as Okta or Microsoft Entra ID can provision users and groups into it over HTTPS, using a bearer token and the standard `/Users` and `/Groups` resources.

This is a portfolio project. Documentation and tests use synthetic identities only (`*.example.test` addresses and generated UUIDs). Design notes live in [docs/plan.md](docs/plan.md). Security reporting and tradeoffs live in [SECURITY.md](SECURITY.md).

## Architecture

```
  Okta / Entra ID
        |  Authorization: Bearer <token>
        v
  TLS terminator / reverse proxy   (required in production)
        |
        v
  axum HTTP  -->  bearer auth (HMAC-SHA-256 + pepper)
        |         SCIM handlers, filter compiler, PATCH engine
        v
  PostgreSQL  (users, groups, memberships, hashed tokens)
```

The process is stateless. Durable state lives in Postgres. Health checks are unauthenticated; every `/scim/v2` route requires a valid token.

## Features

- RFC 7643 / 7644 Users and Groups
- Discovery: `/ServiceProviderConfig`, `/Schemas`, `/ResourceTypes`
- Filtering (`eq`, `ne`, `co`, `sw`, `ew`, `gt`, `ge`, `lt`, `le`, `pr`) with `and` / `or` / `not`
- Pagination and sorting
- PATCH `add` / `replace` / `remove`, including Okta and Entra ID quirks
- Weak ETags and `If-Match` / `If-None-Match`
- Bearer-token auth with HMAC-SHA-256 hashes and a server pepper
- Structured JSON logs that omit tokens, query strings, and resource attributes
- PostgreSQL persistence with sqlx migrations

The process speaks HTTP. Terminate TLS in front of it before exposing a provisioning endpoint.

## Quickstart with Docker Compose

```bash
docker compose up --build
```

The compose file starts Postgres and the server on [http://localhost:8080](http://localhost:8080). For local compose only, a bootstrap token is set:

```text
scim_local_dev_token_not_for_production_use_0001
```

Do not reuse that value outside a laptop demo.

```bash
export TOKEN='scim_local_dev_token_not_for_production_use_0001'
curl -sS -H "Authorization: Bearer $TOKEN" \
  -H "Accept: application/scim+json" \
  http://localhost:8080/scim/v2/ServiceProviderConfig
```

## Quickstart without Docker

Requirements: Rust 1.101, PostgreSQL 16.

```bash
export DATABASE_URL=postgres://scim:scim@localhost:5432/scim
export SCIM_TOKEN_PEPPER=replace-with-a-long-random-pepper-32b
export SCIM_BASE_URL=http://localhost:8080
export LOG_FORMAT=pretty

cargo run -- migrate
cargo run -- token create --name okta-dev
cargo run -- serve
```

`token create` prints the raw bearer token once. Store it in the IdP provisioning configuration. The database keeps only the hash. `SCIM_TOKEN_PEPPER` must be at least 32 characters.

## Example calls

Set `TOKEN` to a minted bearer token.

```bash
export TOKEN='scim_...'
export BASE=http://localhost:8080
```

Discovery:

```bash
curl -sS -H "Authorization: Bearer $TOKEN" \
  -H "Accept: application/scim+json" \
  "$BASE/scim/v2/ServiceProviderConfig"
```

Create a user:

```bash
curl -sS -X POST "$BASE/scim/v2/Users" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/scim+json" \
  -d '{
    "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
    "userName": "ada.lovelace@example.test",
    "name": { "givenName": "Ada", "familyName": "Lovelace" },
    "displayName": "Ada Lovelace",
    "emails": [{ "value": "ada.lovelace@example.test", "type": "work", "primary": true }],
    "active": true
  }'
```

Look the user up the way Okta does:

```bash
curl -sS -G "$BASE/scim/v2/Users" \
  -H "Authorization: Bearer $TOKEN" \
  --data-urlencode 'filter=userName eq "ada.lovelace@example.test"'
```

Deactivate with an Okta-style pathless PATCH (`USER_ID` from the create response):

```bash
curl -sS -X PATCH "$BASE/scim/v2/Users/$USER_ID" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/scim+json" \
  -d '{
    "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
    "Operations": [{ "op": "replace", "value": { "active": false } }]
  }'
```

Deactivate with the default Entra ID dialect:

```bash
curl -sS -X PATCH "$BASE/scim/v2/Users/$USER_ID" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/scim+json" \
  -d '{
    "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
    "Operations": [{ "op": "Replace", "path": "active", "value": "False" }]
  }'
```

Create a group and add a member:

```bash
curl -sS -X POST "$BASE/scim/v2/Groups" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/scim+json" \
  -d '{
    "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
    "displayName": "Engineering",
    "members": [{ "value": "'"$USER_ID"'" }]
  }'
```

Remove one group member using the Entra value-array form (this server removes only the listed members):

```bash
curl -sS -X PATCH "$BASE/scim/v2/Groups/$GROUP_ID" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/scim+json" \
  -d '{
    "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
    "Operations": [{
      "op": "Remove",
      "path": "members",
      "value": [{ "value": "'"$USER_ID"'" }]
    }]
  }'
```

Health checks do not require a token:

```bash
curl -sS "$BASE/healthz"
curl -sS "$BASE/readyz"
```

## Configuration

| Variable | Required | Purpose |
| --- | --- | --- |
| `DATABASE_URL` | yes | Postgres connection string |
| `SCIM_TOKEN_PEPPER` | yes | HMAC pepper for token hashes, at least 32 characters |
| `SCIM_BASE_URL` | no | Public base URL used in `meta.location` |
| `BIND_ADDR` | no | Listen address, default `0.0.0.0:8080` |
| `SCIM_BOOTSTRAP_TOKEN` | no | If set and no tokens exist, hash and store this token at startup |
| `LOG_FORMAT` | no | `json` (default) or `pretty` |
| `RUST_LOG` | no | Tracing filter, default `info` |

CLI:

```text
scim-server serve
scim-server migrate
scim-server token create --name <label>
scim-server token list
scim-server token revoke --id <uuid>
```

## Security notes

- Bearer tokens are 256-bit random values. They are stored as `HMAC-SHA-256(pepper, token)`. A database dump without the pepper is not enough to authenticate.
- Missing, unknown, and revoked tokens all return the same 401 body.
- The optional SCIM `password` attribute is hashed with Argon2id and never returned.
- Logs record request id, method, route, status, and latency. They do not record `Authorization`, query strings, or payloads, because those carry directory PII.
- Filter SQL is compiled through an attribute allow-list and bound parameters.
- Rotate a leaked token by minting a replacement, updating the IdP, then revoking the old token id.
- Put rate limits and TLS on the reverse proxy. This process does not terminate TLS.

## Tests

```bash
export DATABASE_URL=postgres://scim:scim@localhost:5432/scim
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets
```

Integration tests in `tests/api.rs` start the HTTP server and exercise the SCIM endpoints against Postgres, including negative authentication, payload, and injection cases.

## Deferred

`/Bulk`, `POST /.search`, `/Me`, OAuth authorization-server flows, multi-tenancy, and an admin UI are out of scope for this release.

## License

Apache-2.0. See [LICENSE](LICENSE).
