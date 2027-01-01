# Contributing

This is a personal portfolio repository. Issues and pull requests are welcome if they stay within the project scope: a SCIM 2.0 service provider for Users and Groups.

## Ground rules

- Use synthetic data only. Do not add employer names, tenants, configs, or production identities.
- Keep the public API SCIM 2.0 compatible with RFC 7643 and RFC 7644, including the documented Okta and Entra ID PATCH dialects.
- Do not log tokens, passwords, query strings, or directory attributes.
- Add or update tests for behavior changes, including negative cases.

## Development

```bash
export DATABASE_URL=postgres://scim:scim@localhost:5432/scim
export SCIM_TOKEN_PEPPER=replace-with-a-long-random-pepper-32b
cargo fmt --all
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets
```

GitHub Actions must stay pinned by full commit SHA, with least-privilege `permissions`.

## Pull requests

Describe the user-visible change, the security impact, and how it was tested. CI must pass before merge.
