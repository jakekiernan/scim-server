# SCIM 2.0 service provider — implementation plan

Design for a SCIM 2.0 server that Okta or Entra ID can provision users and groups into. Written before the code so scope and tradeoffs stay explicit.

All example identities in this repository are synthetic (`*.example` addresses, generated UUIDs, placeholder tokens). No employer systems, tenants, or data are used.

## Goal

Ship a SCIM 2.0 service provider that:

- Implements RFC 7643 (core schema) and RFC 7644 (protocol) for Users and Groups.
- Survives the PATCH and filter dialects Okta and Entra ID actually send.
- Authenticates the IdP with bearer tokens stored only as hashes.
- Logs operational events without writing PII, secrets, or request bodies.
- Is runnable locally with Docker Compose and verified in CI against Postgres.

The server is a **service provider** (the app being provisioned into). It is not an identity provider and does not issue SSO assertions.

## Scope

### In scope

| Area | Decision |
| --- | --- |
| Protocol | SCIM 2.0 over HTTPS (TLS terminated by the operator or a reverse proxy). JSON payloads with `application/scim+json` (also accept `application/json`). |
| Resources | `/Users`, `/Groups`, `/ServiceProviderConfig`, `/Schemas`, `/ResourceTypes`. |
| User schema | Core User plus the Enterprise User extension (`urn:ietf:params:scim:schemas:extension:enterprise:2.0:User`). Unknown attributes are stored and echoed so IdP mappings round-trip. |
| Group schema | Core Group with `members` referencing Users or nested Groups. |
| Query | `filter`, `startIndex`, `count`, `cursor`, `sortBy`, `sortOrder`, `attributes`, `excludedAttributes`. Index pagination remains the default. Cursor pagination follows RFC 9865 and uses keyset seeks. |
| Filter operators | `eq`, `ne`, `co`, `sw`, `ew`, `gt`, `ge`, `lt`, `le`, `pr`, combined with `and` / `or` / `not` and parentheses. |
| PATCH | `add`, `replace`, `remove`, including path-less operations and Okta/Entra quirks listed below. |
| Concurrency | Weak ETags (`meta.version` / `ETag` / `If-Match` / `If-None-Match`). |
| Auth | Bearer tokens for the IdP client. Tokens hashed at rest. CLI to mint, list, and revoke tokens. |
| Persistence | PostgreSQL via sqlx, schema managed by sqlx migrations. |
| Ops | Structured JSON logs, `/healthz` and `/readyz`, request IDs, body-size and page-size limits. |
| Delivery | Dockerfile, docker-compose for local Postgres + server, GitHub Actions CI, README with curl examples. |

### Out of scope (deferred)

- `/Bulk` and `POST /.search` (neither Okta nor Entra require them for this use case).
- `/Me`.
- OAuth 2.0 authorization-code or client-credentials issuance. The IdP presents a pre-shared bearer token, which is what Entra and many Okta app configs use.
- Multi-tenant isolation (one deployment is one directory).
- SCIM eventing / outbound webhooks.
- Admin UI.
- Password-based end-user login. The optional SCIM `password` attribute is accepted, hashed, and never returned.
- Horizontal rate limiting across replicas (a reverse proxy or API gateway should enforce this in production).

### IdP compatibility requirements

These are treated as functional requirements, not optional polish:

1. **Okta user match.** `GET /Users?filter=userName eq "{userName}"` must work and be case-insensitive.
2. **Okta create.** `POST /Users` may include `password`, `groups: []`, and `active`. Duplicate `userName` returns **409** with `scimType: uniqueness`.
3. **Okta deactivate.** `PATCH` with `Operations: [{ "op": "replace", "value": { "active": false } }]` (no `path`).
4. **Okta group membership.** `add` on `members`, `remove` with `path: members[value eq "<id>"]`, and `replace` of the full `members` array.
5. **Entra deactivate.** `PATCH` with `"op": "Replace"`, `"path": "active"`, `"value": "False"` (capitalized op, string boolean).
6. **Entra group member removal.** `"op": "Remove"`, `"path": "members"`, `"value": [{ "value": "<id>" }]`. A literal RFC reading would wipe the group; this server removes only the listed members.
7. **Entra group create.** Accept the extra Microsoft schema URI on Group POST and ignore it.
8. **Soft disable.** `active=false` keeps the user GET-able. `DELETE` is a hard delete and returns 204.
9. **Discovery.** `/ServiceProviderConfig` advertises patch, filter, sort, etag, pagination (`cursor` and `index`, default `index`), and the lack of bulk/changePassword.

## Architecture

```
                    ┌─────────────────────────────────────────┐
  IdP (Okta/Entra)  │  TLS terminator / reverse proxy (ops)   │
  Authorization:    └──────────────────┬──────────────────────┘
  Bearer <token>                       │
                                       ▼
                    ┌─────────────────────────────────────────┐
                    │  axum HTTP layer                        │
                    │  - request id, body limit, tracing      │
                    │  - bearer auth middleware               │
                    │  - SCIM content type + error mapping    │
                    └──────────────────┬──────────────────────┘
                                       │
              ┌────────────────────────┼────────────────────────┐
              ▼                        ▼                        ▼
     discovery handlers        Users / Groups CRUD        health (no auth)
     SPC / Schemas /           filter → SQL               /healthz /readyz
     ResourceTypes             PATCH apply
                               ETag checks
                                       │
                                       ▼
                    ┌─────────────────────────────────────────┐
                    │  sqlx + PostgreSQL                      │
                    │  users, groups, memberships, tokens     │
                    └─────────────────────────────────────────┘
```

Crate layout:

- `src/main.rs` — CLI (`serve`, `migrate`, `token create|list|revoke`).
- `src/lib.rs` — library surface used by integration tests.
- `src/config.rs` — environment configuration with validation.
- `src/auth.rs` — token generation, hashing, verification.
- `src/error.rs` — SCIM error type and HTTP mapping.
- `src/telemetry.rs` — tracing setup and PII-safe request logging.
- `src/scim/` — schema types, filter parser, PATCH engine, discovery documents.
- `src/db/` — queries and transactions.
- `src/http/` — axum router and handlers.
- `migrations/` — SQL schema.
- `tests/` — unit tests in-module; integration tests against Postgres.

The HTTP server is stateless. All durable state lives in Postgres so multiple replicas can sit behind a load balancer. Token verification hits the database on each request (hashed lookup); `last_used_at` is updated asynchronously-best-effort and never blocks the response on failure.

### Request flow

1. Assign or accept `X-Request-Id`.
2. Enforce `Content-Length` / body limit (default 1 MiB).
3. Authenticate `/scim/v2/*`. Health endpoints stay unauthenticated.
4. Parse SCIM JSON. Reject unknown required schema mismatches with `invalidSyntax`.
5. Execute the handler inside a transaction for writes.
6. Return SCIM JSON, `ETag`, and `Location` on create.
7. Log method, route template, status, duration, request id, and token id. Do not log the query string, body, `Authorization` header, or resource attributes.

## Data model

### `api_tokens`

| Column | Type | Notes |
| --- | --- | --- |
| `id` | UUID PK | Safe to log. |
| `name` | TEXT | Operator label, e.g. `okta-prod`. |
| `token_prefix` | TEXT | First 8 characters of the public token, for operator identification. Not sufficient to authenticate. |
| `token_hash` | BYTEA UNIQUE | HMAC-SHA-256 of the token with a server pepper. |
| `created_at` | TIMESTAMPTZ | |
| `last_used_at` | TIMESTAMPTZ NULL | |
| `revoked_at` | TIMESTAMPTZ NULL | Revoked tokens fail closed. |

The raw token is shown once at creation and never stored.

### `users`

| Column | Type | Notes |
| --- | --- | --- |
| `id` | UUID PK | Server-assigned, returned as SCIM `id`. |
| `external_id` | TEXT NULL | IdP identifier. Unique when present. |
| `user_name` | TEXT | Original casing preserved. |
| `user_name_normalized` | TEXT UNIQUE | Lowercased for case-insensitive uniqueness and `eq` filters. |
| `display_name`, `nick_name`, `title`, `user_type`, `preferred_language`, `locale`, `timezone`, `profile_url` | TEXT NULL | Core singular attributes. |
| `active` | BOOLEAN | Default `true`. |
| `name` | JSONB | `formatted`, `familyName`, `givenName`, `middleName`, `honorificPrefix`, `honorificSuffix`. |
| `emails`, `phone_numbers`, `ims`, `photos`, `addresses`, `groups_unused` | JSONB | Multi-valued complex attributes. `groups` on User is computed, read-only. |
| `entitlements`, `roles`, `x509_certificates` | JSONB | Stored for round-trip. |
| `enterprise` | JSONB | Enterprise User extension. |
| `extra` | JSONB | Unknown attributes, echoed on read. |
| `password_hash` | TEXT NULL | Argon2id. Never returned (`returned: never`). |
| `version` | BIGINT | Incremented on every successful write. |
| `created_at`, `updated_at` | TIMESTAMPTZ | Mapped to `meta.created` / `meta.lastModified`. |

Indexes: unique `user_name_normalized`, unique `external_id` where not null, GIN on `emails` for `emails.value` filters.

### `groups`

| Column | Type | Notes |
| --- | --- | --- |
| `id` | UUID PK | |
| `external_id` | TEXT NULL | Unique when present. |
| `display_name` | TEXT | |
| `display_name_normalized` | TEXT UNIQUE | Entra requires unique group `displayName`. |
| `extra` | JSONB | Unknown attributes. |
| `version` | BIGINT | |
| `created_at`, `updated_at` | TIMESTAMPTZ | |

### `group_members`

| Column | Type | Notes |
| --- | --- | --- |
| `group_id` | UUID FK → groups ON DELETE CASCADE | |
| `member_id` | UUID | User or Group id. |
| `member_type` | TEXT | `User` or `Group`. |
| `display` | TEXT NULL | Optional display hint from the IdP. |

Primary key `(group_id, member_id)`. Nested groups are allowed; membership writes reject cycles.

### Versioning

Every successful POST/PUT/PATCH increments `version`. Responses set:

- `meta.version`: `W/"{version}"`
- `ETag`: the same weak validator

`If-Match` that does not match the current version yields **412**. `If-None-Match` on GET that matches yields **304**. Missing `If-Match` is allowed because Okta and Entra typically omit it; when present it is enforced.

## Endpoint list

Base path: `/scim/v2`.

| Method | Path | Auth | Success |
| --- | --- | --- | --- |
| GET | `/healthz` | no | 200 |
| GET | `/readyz` | no | 200 if Postgres is reachable |
| GET | `/scim/v2/ServiceProviderConfig` | bearer | 200 |
| GET | `/scim/v2/Schemas` | bearer | 200 ListResponse |
| GET | `/scim/v2/Schemas/{id}` | bearer | 200 |
| GET | `/scim/v2/ResourceTypes` | bearer | 200 ListResponse |
| GET | `/scim/v2/ResourceTypes/{name}` | bearer | 200 |
| GET | `/scim/v2/Users` | bearer | 200 ListResponse |
| POST | `/scim/v2/Users` | bearer | 201 + Location |
| GET | `/scim/v2/Users/{id}` | bearer | 200 |
| PUT | `/scim/v2/Users/{id}` | bearer | 200 |
| PATCH | `/scim/v2/Users/{id}` | bearer | 200 |
| DELETE | `/scim/v2/Users/{id}` | bearer | 204 |
| GET | `/scim/v2/Groups` | bearer | 200 ListResponse |
| POST | `/scim/v2/Groups` | bearer | 201 + Location |
| GET | `/scim/v2/Groups/{id}` | bearer | 200 |
| PUT | `/scim/v2/Groups/{id}` | bearer | 200 |
| PATCH | `/scim/v2/Groups/{id}` | bearer | 200 |
| DELETE | `/scim/v2/Groups/{id}` | bearer | 204 |

List query parameters: `filter`, `startIndex` (1-based, values `< 1` become 1), `count` (negative becomes 0; capped by `maxResults`), `cursor` (RFC 9865; empty on the first cursor page), `sortBy`, `sortOrder` (`ascending` default, or `descending`), `attributes`, `excludedAttributes`.

When `cursor` is present, the response omits `startIndex` and includes `nextCursor` until the last page. `previousCursor` is returned after the first page. Cursors are AES-256-GCM sealed with a key derived from `SCIM_TOKEN_PEPPER`, bound to the resource type, filter, sort, and count, and expire after `SCIM_CURSOR_TIMEOUT_SECS` (default 3600). Malformed or tampered cursors return `invalidCursor`; expired cursors return `expiredCursor`; a later request whose `count` differs from the cursor returns `invalidCount`. Cursor pages use keyset seeks on the sort column and `id`, not `OFFSET`. Combining `cursor` with `startIndex` is rejected.

Default page size is 100. Maximum is 200, advertised as `filter.maxResults` and `pagination.maxPageSize`.

### Error responses

Every SCIM error uses:

```json
{
  "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
  "status": "409",
  "scimType": "uniqueness",
  "detail": "userName already exists"
}
```

| Condition | HTTP | scimType |
| --- | --- | --- |
| Malformed JSON or schema | 400 | `invalidSyntax` |
| Bad filter | 400 | `invalidFilter` |
| Malformed or tampered cursor | 400 | `invalidCursor` |
| Expired cursor | 400 | `expiredCursor` |
| Cursor `count` mismatch | 400 | `invalidCount` |
| Bad PATCH path | 400 | `invalidPath` |
| PATCH remove with no path | 400 | `noTarget` |
| Invalid attribute value | 400 | `invalidValue` |
| Read-only / immutable write | 400 | `mutability` |
| Missing/invalid bearer token | 401 | — |
| Unknown resource | 404 | — |
| Duplicate userName / displayName / externalId | 409 | `uniqueness` |
| If-Match mismatch | 412 | — |
| Body too large | 413 | — |

`detail` strings are generic. They never include stored emails, names, or token material.

## Auth model

### IdP client authentication

- Scheme: HTTP Bearer, advertised in `/ServiceProviderConfig`.
- Token format: `scim_` + 32 bytes of CSPRNG, base64url-encoded.
- Storage: `HMAC-SHA-256(pepper, token)`. The pepper comes from `SCIM_TOKEN_PEPPER` and never leaves the process environment.
- Lookup: hash the presented token, then `SELECT` by `token_hash`. Compare with a constant-time equality check as defense in depth. Missing, unknown, and revoked tokens all return 401 with the same body.
- TLS: the process speaks HTTP. Production **must** terminate TLS in front of it. Bearer tokens in cleartext HTTP are only acceptable on a trusted local compose network.

Why HMAC-SHA-256 rather than Argon2 for API tokens: these tokens are 256-bit random values, not user-chosen passwords. A slow password hash would add latency to every SCIM call (Okta expects responses well under 60 seconds, but provisioning bursts are chatty) without a meaningful increase in resistance to offline cracking. The pepper still protects a stolen database dump if the pepper is stored separately.

### Token lifecycle

CLI (requires `DATABASE_URL`):

```text
scim-server token create --name okta-dev
scim-server token list
scim-server token revoke --id <uuid>
```

Optional bootstrap: if `SCIM_BOOTSTRAP_TOKEN` is set and no tokens exist, the server hashes and stores that token at startup. This exists for local compose and first boot. Production should mint tokens with the CLI and leave the bootstrap variable unset.

There is a single privilege level: a valid token can call every SCIM endpoint. That matches how Okta and Entra configure a provisioning app (one secret, full directory access). Operators who need separation run separate deployments.

### Password attribute

If a client sends `password` on User create/replace, the value is hashed with Argon2id and stored. It is never included in GET/List responses, never logged, and is not used for authentication to this server.

## Input validation and limits

- `userName` required on User create; `displayName` required on Group create.
- Attribute strings capped (default 1024 characters; `userName` 256).
- Multi-valued attributes capped (default 100 values).
- Filter expression capped (default 8 KiB) and nesting depth capped.
- PATCH `Operations` capped (default 100).
- Request body capped at 1 MiB (`ServiceProviderConfig.bulk.maxPayloadSize` is advertised even though bulk is unsupported, as a payload ceiling).
- Unknown filter attributes are rejected with `invalidFilter` rather than ignored, so a typo cannot silently return the whole directory.
- SQL is built only through bound parameters. Filter compilation maps attribute names through an allow-list.

## Logging and PII

Structured JSON logs via `tracing`.

Logged: timestamp, level, request id, method, matched route, status, latency, token id, error class.

Not logged: `Authorization`, raw tokens, query strings (filters contain `userName` and emails), request/response bodies, `userName`, emails, names, `externalId`, passwords.

Health checks are logged at debug to avoid noise.

## Testing strategy

### Unit tests

- Filter lexer/parser: operators, precedence, parentheses, quoted strings, case-insensitive attribute names, rejection of invalid input.
- Filter-to-SQL compilation uses only bound parameters (assert no interpolated literals).
- PATCH engine: add/replace/remove, path-less replace, `members[value eq "..."]`, Entra string booleans, Entra member-remove value arrays, case-insensitive `op`.
- ETag parsing and `If-Match` comparison.
- Token hashing round-trip and rejection of truncated tokens.
- SCIM error serialization (`status` as a string).

### Integration tests

A test binary starts the axum app against Postgres (`DATABASE_URL`), applies migrations, mints a token, and exercises HTTP with `reqwest`:

- Discovery documents.
- User CRUD, uniqueness 409, `active=false` still GET-able, DELETE 404 afterwards.
- `filter=userName eq "..."` including case differences.
- `co` / `sw` / `pr`, `and` / `or`, index pagination, cursor pagination (forward, backward, insert stability, malformed/expired cursors), sorting.
- PATCH quirks for Okta and Entra.
- Group CRUD and membership add/remove/replace, including the Entra wipe-trap payload.
- ETag / If-Match 412 / If-None-Match 304.
- 401 without a token, 401 with a revoked token.
- `excludedAttributes=members`.
- Response `Content-Type` is `application/scim+json`.

CI runs `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test` with a Postgres service container.

### Manual IdP checks (documented, not automated here)

After deploy, an operator can point an Okta or Entra provisioning app at the server using a minted token and a synthetic test user. That step needs a real IdP tenant and is outside this repository.

## Security tradeoffs

| Choice | Benefit | Cost / residual risk |
| --- | --- | --- |
| Static bearer tokens | Matches Entra and common Okta configs; simple to operate. | Long-lived secrets. Mitigate with TLS, hashed storage, revocation, and rotation via mint-new / revoke-old. |
| HMAC-SHA-256 + pepper | Fast verification, dump of DB alone is not enough to forge tokens. | Pepper must be managed as a secret; rotating it invalidates all tokens. |
| Single privilege level | Matches IdP provisioning apps. | A leaked token is full directory access. Treat tokens like production credentials. |
| Honor Entra's non-compliant member remove | Prevents accidental group wipe. | Slightly diverges from a literal RFC `remove` with no filter. Documented; RFC-compliant filtered removes still work. |
| Coerce `"True"` / `"False"` strings | Entra deactivation actually deactivates. | Slightly looser than strict JSON boolean typing. Other strings are rejected. |
| Allow writes without `If-Match` | IdPs do not send it. | Writes still compare against the version read at request start, so a concurrent update returns 412. |
| Store unknown attributes | IdP custom mappings survive GET/PUT. | Larger rows; values are still size-limited. |
| HTTP in-process | Simple container. | Operator must provide TLS. README states this. |
| No in-process global rate limit | Avoids a false sense of safety in multi-replica deploys. | Put rate limits on the reverse proxy. |

## Milestones

1. **Plan** — this document, committed first.
2. **Skeleton** — crate, config, migrations, docker-compose, health checks, CI.
3. **Auth and discovery** — hashed tokens, CLI, ServiceProviderConfig / Schemas / ResourceTypes.
4. **Users** — CRUD, uniqueness, password hashing, ETags.
5. **Query** — filter parser, pagination, sorting, sparse attributes.
6. **PATCH** — RFC operations plus Okta/Entra quirks.
7. **Groups** — CRUD, membership, nested-group cycle checks.
8. **Hardening** — limits, PII-safe logs, error mapping, Dockerfile, README.
9. **Verification** — fmt, clippy `-D warnings`, unit + integration tests, CI green on the pull request.

Milestones 2–9 land in the implementation pull request that follows the plan commit.

## Local runtime

- Postgres 16 via docker-compose.
- Server reads `DATABASE_URL`, `SCIM_TOKEN_PEPPER`, `SCIM_BASE_URL`, optional `SCIM_BOOTSTRAP_TOKEN`.
- Migrations run on startup and via `scim-server migrate`.

## References

- RFC 7643 — SCIM Core Schema
- RFC 7644 — SCIM Protocol
- RFC 9865 — Cursor-Based Pagination of SCIM Resources
- Okta SCIM 2.0 reference (userName filter, PATCH deactivate, group membership)
- Microsoft Entra ID SCIM compatibility known issues (`active: "False"`, member remove value arrays)
