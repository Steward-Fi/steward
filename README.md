# Steward

**Delegated authority with receipts.** Open source, self-hosted, vendor neutral.

- Steward sits between agents and the keys and credentials they act with. It decides who may act for whom, within what limits, and with whose approval.
- You run it. You hold the root secrets and choose your own database, identity provider, custodian, and mail relay.
- Its guarantees are meant to be checkable: protocol models replayed against the real code in CI, and signed records that verify offline.

[![npm](https://img.shields.io/npm/v/@stwd/sdk)](https://www.npmjs.com/package/@stwd/sdk)
[![MIT License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Formal Invariants](https://github.com/Steward-Fi/steward/actions/workflows/formal-invariants.yml/badge.svg?branch=develop)](https://github.com/Steward-Fi/steward/actions/workflows/formal-invariants.yml)

Read the [thesis](docs/THESIS.md) for who this is for and what it will not be. This README states what the code does today. Where a goal is not met yet, it says so.

## How it works

```text
agent runtime            Steward                          target systems
+--------------+      +-----------------------------+     +-------------------+
| scoped token | ---> | authenticate the principal  | --> | provider APIs     |
| no raw keys  |      | check grant and policy      |     | chains            |
| no API keys  |      | hold for approval if needed |     | KMS or custodian  |
+--------------+      | sign or inject at the edge  |     +-------------------+
                      | record evidence             |
                      +-----------------------------+
```

The agent gets a Steward URL and a scoped token. The secret stays in Steward. Coverage is per route: a path is governed only if it is enrolled and listed. See [Scope and trust limits](#scope-and-trust-limits).

## Five-minute local path

This is an evaluation path. It uses embedded PGLite, local key custody, and development settings. Do not expose it to a network. It was run end to end against `develop` at `9172115c`.

Requirements: [Bun](https://bun.sh) and `openssl`.

```bash
git clone https://github.com/Steward-Fi/steward.git && cd steward
bun install

export NODE_ENV=development
export STEWARD_AUDIT_HMAC_KEY="$(openssl rand -hex 32)"
export STEWARD_PLATFORM_KEYS="$(openssl rand -hex 24)"
export STEWARD_PLATFORM_KEY_SCOPES="{\"$STEWARD_PLATFORM_KEYS\":[\"platform:*\"]}"

bun run start:local
```

The first start builds workspace packages and applies migrations, so it takes longer than later starts. Data is stored in `~/.steward/data/`.

In a second shell, with the same `STEWARD_PLATFORM_KEYS` value exported, create a tenant. The response includes the tenant API key once.

```bash
curl -s http://127.0.0.1:3200/ready

curl -s -X POST http://127.0.0.1:3200/platform/tenants \
  -H "Content-Type: application/json" \
  -H "X-Steward-Platform-Key: $STEWARD_PLATFORM_KEYS" \
  -d '{"id":"acme","name":"Acme"}'
```

Create an agent with a wallet:

```typescript
import { StewardClient } from "@stwd/sdk";

const steward = new StewardClient({
  baseUrl: "http://127.0.0.1:3200",
  apiKey: process.env.STEWARD_TENANT_KEY!,
  tenantId: "acme",
});

const agent = await steward.createWallet("operations-bot", "Operations Bot");
console.log(agent.id, agent.walletAddresses);
```

Three things to know before going further:

- All four variables matter. Without `NODE_ENV=development` the API answers every request with `429`, because the global rate limit expects Redis outside development. Without `STEWARD_AUDIT_HMAC_KEY`, tenant creation fails with a `500`.
- The tenant id `default` is reserved. Pick another id.
- A tenant API key cannot sign. Signing needs an owner or admin session with recent MFA, or a signer credential that such a session created. A tenant API key also cannot replace an agent's policies unless you opt in with `STEWARD_ALLOW_API_KEY_ADMIN_MUTATIONS=true`.

The [quickstart](docs/quickstart.mdx) continues from here. For Docker, PostgreSQL, the full configuration inventory, and the list of things that are harder than they should be, read [docs/SELF-HOSTING.md](docs/SELF-HOSTING.md).

## What is checked formally

Steward keeps [Quint](https://quint-lang.org) models of its core state machines in [`packages/invariants/quint/`](packages/invariants/quint/). Each model names the source files it covers and the commit it was last checked against.

| Model | Protocol | Replayed against real code |
|---|---|---|
| `policy_approval_lifecycle` | Policy evaluation, manual approval queue, single-use authorization | Yes |
| `credential_proxy_capability` | Host-bound request signature, grant ownership and expiry, quota reservation, no secret read-back | Yes |
| `trading_session_policy` | Session caps, atomic spend reservation, kill switch | Yes |
| `auth_session_tenant_switch` | Step-up, tenant switch, refresh rotation, first passkey enrollment | No |
| `onchain_protected_signer` | Proposal, read-back, officer approvals, sign once, broadcast once | No |

The gate in [`.github/workflows/formal-invariants.yml`](.github/workflows/formal-invariants.yml) runs six steps and fails closed: repository hygiene, a drift and vacuity check, Quint simulation and witness tests, trace replay against real code, a mutant run that must fail, and a trace checker over the gate's own receipt.

Current state, 2026-12-12: **the gate is red on `develop`.** Simulation, replay, and the mutant run pass. The drift check fails because two models (`auth_session_tenant_switch`, `onchain_protected_signer`) no longer match the code they cover, and `policy_approval_lifecycle` carries a commit pin CI cannot resolve. `trading_session_policy` was re-pinned, but its settlement remodel is still pending. There is no allowlist, so it stays red until the models are redone. See [`packages/invariants/DRIFT.md`](packages/invariants/DRIFT.md).

What this is not: the models are checked by randomized simulation, not exhaustive model checking, and nothing here is a proof. Replay does not exercise route authentication, MFA, custody identity, or database locking.

## Security posture

- **Fail closed by default.** An empty policy set is a deny. In production, Steward refuses to start in local custody mode without an explicit acknowledgement, refuses console email delivery, and refuses to serve when the durable rate limiter is unavailable.
- **Root secrets stay with the operator.** `STEWARD_MASTER_PASSWORD` wraps locally encrypted keys. `STEWARD_JWT_SECRET` signs sessions and must be at least 32 characters in production, server-side only, and separate from the master password. Audit keys, execution authorization keys, and database role passwords are each distinct. There is no recovery if the master password is lost.
- **Tenant isolation in the database.** Production PostgreSQL uses forced row-level security with separate administrator, migration, application, and platform roles. Embedded PGLite relies on the service layer.
- **Step-up for sensitive actions.** Wallet signing by a human session, key export, tenant switching, and account unlinking require recent MFA. The default window is five minutes.
- **Custody is stated, not implied.** Local and KMS envelope modes hold the plaintext key in process memory at sign time. Only external custody keeps it out. See [custody posture](docs/security/custody-posture.md).
- **Trust is written down.** [docs/security/TRUST-MODEL.md](docs/security/TRUST-MODEL.md) lists each outside party, what it could do if malicious, and what is not mitigated yet. The [threat model](docs/security/threat-model.mdx) covers adversaries.

One item deserves a direct statement. Email sign-in has one production delivery integration today, and whoever delivers a sign-in email can use it to sign in as that address. Tenants can turn email sign-in off now. The plan to make passkeys the primary authenticator and remove the required vendor is in [ADR-0005](docs/adrs/0005-email-trust-and-passkey-native-auth.md).

## Status

**Shipped** means the code path is on `develop`. **In progress** means partly landed or in an open pull request. **Planned** means no code yet. File paths for each row are in the [thesis](docs/THESIS.md#honest-scope).

| Area | Status | Notes |
|---|---|---|
| Credential proxy with server-side injection | Shipped | Configured routes only. |
| Provider grants, workspaces, budgets, exact-request approval | Shipped | Provider actions only. |
| Wallet policy engine and approval queue | Shipped | Deny on empty policy set. |
| Execution authorization before raw signing | Shipped, partial | 2 of 8 listed EVM transaction routes. |
| Audit chain, signed evidence bundles, offline verifier | Shipped | Not operator-proof. Match the bundled key out of band. |
| Receipt format and offline verifier | Shipped | Execution routes do not issue receipts yet. |
| Delegation grants with attenuation | Shipped | Not consulted by execution paths yet. |
| Passkeys, TOTP, recovery codes, SIWE, OIDC, SAML | Shipped | |
| Per-tenant login-method policy | Shipped | Opt-in. Email is on unless a tenant turns it off. |
| Local, KMS envelope, and AWS KMS external custody | Shipped | Plaintext at sign time in local and envelope modes. |
| Forced row-level security on PostgreSQL | Shipped | |
| Embedded local mode | Shipped | Needs the settings above to be usable. |
| Docker self-hosting | Shipped, rough | See the gap list in [SELF-HOSTING.md](docs/SELF-HOSTING.md). |
| Formal gate | In progress | Red on `develop`. Two models flagged for drift, one unresolvable pin, one settlement remodel pending. |
| Protected signing with officer quorum | In progress | Quorum claim redesign in `docs/design/`. |
| Post-quantum crypto agility | In progress | Open draft pull request. Nothing on `develop`. |
| Receipts issued by execution routes | Planned | |
| Delegation enforced at execution | Planned | |
| Passkey-native sign-in, vendor-neutral email, recovery without email | Planned | ADR-0005. |

## Scope and trust limits

- Steward governs configured routes and supported signing paths. It does not govern arbitrary agent network egress or every action in the product.
- It does not claim MPC custody, native HSM signing, non-custodial operation, or that keys never enter application memory.
- Evidence is tamper-evident once the bundled public key is matched to a key you trust. It is not operator-proof when the operator controls the audit and signing keys.
- It does not prove that a policy-allowed action is legitimate or safe from prompt injection.
- Network support differs by route, operation, custody backend, and deployment. Wallet primitives cover Ethereum and several EVM chains, Solana, Bitcoin, and Monero. That list is not a claim that every network shares the same enforcement boundary.

## Packages

| Package | Description |
|---|---|
| [`@stwd/sdk`](https://www.npmjs.com/package/@stwd/sdk) | TypeScript client, token verifier, and receipt verifier. |
| [`@stwd/react`](https://www.npmjs.com/package/@stwd/react) | React components for sign-in, wallets, policies, and approvals. |
| [`@stwd/eliza-plugin`](https://www.npmjs.com/package/@stwd/eliza-plugin) | ElizaOS integration. |
| [`@stwd/mcp`](https://www.npmjs.com/package/@stwd/mcp) | MCP tools for Steward-authorized wallet and provider capabilities. |
| `@stwd/api` | Authorization, approval, execution, and evidence API. |
| `@stwd/proxy` | Credential-injecting proxy for configured routes. |
| `@stwd/vault` | Key storage, custody backends, and signing primitives. |
| `@stwd/policy-engine` | Policy decisions for wallet actions and provider capabilities. |
| `@stwd/auth` | Passkeys, TOTP, recovery codes, email, SIWE, OIDC, SAML. |
| `@stwd/invariants` | Quint models, trace replay, and trace checks. |
| `@stwd/cli` | `steward init`, `steward doctor`, and operator commands. |

## Documentation

- [Thesis](docs/THESIS.md)
- [Self-hosting](docs/SELF-HOSTING.md)
- [Trust model](docs/security/TRUST-MODEL.md) and [threat model](docs/security/threat-model.mdx)
- [Architecture decision records](docs/adrs/README.md)
- [Quickstart](docs/quickstart.mdx)
- [Institutional self-hosting runbook](docs/runbooks/institutional-self-hosting.md)
- [Formal verification playbook](docs/playbooks/formal-verification.md)

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup and pull-request guidelines. Report security issues as described in [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
