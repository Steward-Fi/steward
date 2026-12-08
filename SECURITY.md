# Security Policy

## Supported versions

Security fixes are applied to the latest code on `develop` and promoted to
`main` after validation. Older commits, forks, and unpublished builds are not
maintained security releases. Operators should run the latest promoted
`main` revision and apply security updates promptly.

## Reporting a vulnerability

Do not open a public issue or discussion for a suspected vulnerability.
Use GitHub's private vulnerability reporting form in this repository's
**Security** tab so maintainers can investigate without exposing users before
a fix is available:

https://github.com/Steward-Fi/steward/security/advisories/new

Include, when possible:

- the affected revision, package, route, or deployment mode;
- reproduction steps or a minimal proof of concept;
- the expected and observed security behavior;
- impact, prerequisites, and whether exploitation was observed; and
- any suggested remediation or regression test.

Never include real production credentials, private keys, personal data, or
funds in a report. Use clearly fake canaries and redact logs before attaching
them.

Maintainers will coordinate disclosure and credit through the private advisory.
Please allow time for triage, a tested fix, and downstream deployment before
publishing details.

## Scope notes

Reports about authentication, authorization, tenant isolation, policy bypass,
credential handling, signing or custody, replay/idempotency, SSRF, webhook
integrity, supply-chain controls, and sensitive-data leakage are in scope.
Operational questions and non-security bugs should use the normal issue
tracker.

## Security model

Steward is a self-hostable custody, policy, and credential-injection service.
Its security rests on these boundaries; reports that break any of them are in
scope:

- **Tenant isolation.** Every tenant-scoped row is protected by application
  predicates and, once activated, PostgreSQL `FORCE ROW LEVEL SECURITY` under a
  least-privileged runtime role. See `docs/security/database-rls-rollout.mdx`.
- **Root secrets.** The master key and KDF salt wrap locally encrypted keys and
  credentials. Production refuses development fallbacks, and external KMS/HSM
  custody is supported. See `docs/security/custody-posture.md`.
- **Token verification.** Steward-issued JWTs pin their algorithm, issuer, and
  audience. Relying parties verify them with the fail-closed
  `createStewardJwtVerifier` in `@stwd/sdk`, which rejects `none`, algorithm
  confusion, header-supplied keys, wrong issuer/audience/tenant, expired
  tokens, and JWKS failures.
- **Policy before signing.** Signing and governed provider dispatch pass
  through the policy engine, approvals, and the tamper-evident audit chain.
- **Fail closed.** Missing or ambiguous configuration denies rather than
  degrades. `steward doctor --strict` and `steward doctor --institutional`
  verify these invariants before and after deploy.

Operators are responsible for host hardening, TLS termination, secret-manager
hygiene, network isolation of PostgreSQL and Redis, and encrypted backups. The
institutional self-hosting runbook
(`docs/runbooks/institutional-self-hosting.md`) describes a reference
configuration.
