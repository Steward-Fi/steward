# Steward thesis

Status: working thesis, 2026-12-12. Checked against `develop` at `9172115c`.

This page says what Steward is for, who it is for, and what it will not be. It separates what the code does today from what is in progress and what is only planned. Every "shipped" line names a file you can read. If this page and the code disagree, the code is right.

## In three lines

1. Steward is the open-source authority layer between agents and the keys and credentials they act with. It decides who may act for whom, within what limits, and with whose approval, and it keeps a record that can be checked later.
2. It is self-hosted and vendor neutral by design. The institution runs it, holds the root secrets, and chooses its own database, identity provider, custodian, and mail relay.
3. Its guarantees are meant to be checkable instead of promised: protocol models replayed against the real code in CI, signed records that verify offline, and cryptography that can be swapped as standards change.

Category line: **delegated authority with receipts.**

## Who it is for

- **Institutions that move value for others.** Funds, treasuries, transfer agents, and operations teams that need separation of duties, approvals bound to an exact request, and an evidence trail an auditor can verify without trusting the running service.
- **Agent platforms and frameworks.** Teams that need a remote, policy-gated signer and credential broker so the agent process never holds a private key or an API secret.
- **Self-hosters.** A person or small team running their own agents who want one place for every agent's credentials, with limits and a log, on their own machine.

## The problem

An agent that does real work acts on someone's behalf: a person's API keys, a company's wallet, a client's account. Today that authority is usually handed over as a raw secret in an environment variable. Any code in that process can read it. Nothing records who granted it, what it was allowed to do, or who approved a given action. Rotation means touching every process that received the secret.

Hosted wallet and auth products solve part of this by holding the keys for you. That moves the trust to a vendor: their operators, their enclave claims, their uptime, their mail provider, their terms. For institutional money that is often the wrong trade. The party that is accountable for the assets should be the party that holds the roots.

## What Steward does about it

One question, answered at the boundary where the secret is used:

> May this principal perform this exact action, against this scoped resource, using this credential or wallet, under the applicable policy and approval, right now?

Five parts:

1. **Principal.** A human, an agent, or an application, in a tenant.
2. **Delegation.** A scoped, time-boxed, revocable grant of authority over specific resources.
3. **Limit.** Operations, amounts, rates, time windows, hosts, chains. A missing policy is a deny.
4. **Approval.** Where policy requires it, the right humans approve the exact request, not a reusable permission.
5. **Receipt.** A signed record tying the request, the grant, the policy decision, the approvals, and the outcome together, verifiable offline.

## Why open source, self-hosted, and vendor neutral is the point

These are not distribution choices. They are the security model.

- **Open source** means the enforcement code, the models, and the verifier can be read and re-run by the party relying on them. A security claim you cannot inspect is a vendor promise.
- **Self-hosted** means the accountable party holds the master key, the audit keys, the database, and the logs. No third-party operator can sign, read, or freeze on their own.
- **Vendor neutral** means no single outside company sits in a position where it can impersonate your users or halt your operations. Steward should run with your Postgres, your KMS or HSM, your identity provider, your RPC nodes, and your mail relay.

That last point is not fully true today. Email sign-in has exactly one production delivery integration, and whoever delivers a sign-in email can use it. See [ADR-0005](adrs/0005-email-trust-and-passkey-native-auth.md) and the [trust model](security/TRUST-MODEL.md). We would rather publish the gap than describe the goal as done.

The same goes for ease of setup. The target is that anyone can bring Steward up with a few settings. The current state, including where it falls short, is in [SELF-HOSTING.md](SELF-HOSTING.md).

## Why provable matters

Policy engines and wallet APIs are easy to describe and hard to trust. Three things make Steward's claims checkable. Each is at a different stage.

**Protocol models tied to the code.** Steward keeps Quint models of its core state machines in `packages/invariants/quint/`. Each model names the source files it covers and the commit it was last checked against. CI fails when a covered file changes without the model being re-verified. Traces generated from the models are replayed against the real policy, capability, and trading code, and injected bugs must make the replay fail. The limits are stated plainly below.

**Signed receipts that verify offline.** A receipt format, an offline verifier, and a command-line verifier exist. A verifier needs only the receipt and the issuer's public key. No network call, no trust in the running service.

**Cryptographic agility.** Signature and encryption schemes should be named, versioned, and replaceable, so a deployment can move to post-quantum schemes without a rewrite. This work is in an open draft pull request and is not on `develop`.

## Honest scope

Labels: **Shipped** means the code path is on `develop` today. **In progress** means partly landed or in an open pull request. **Planned** means no code yet.

### Shipped

| Capability | Where | Limits |
|---|---|---|
| Credential proxy with server-side injection | `packages/proxy/`, `packages/plugin-capabilities/src/invoke.ts` | Covers configured routes only. It does not govern arbitrary network egress. |
| Workspaces, provider accounts, role bindings, grants, budgets | `packages/api/src/routes/provider-authority.ts` (`/v2/...`) | Provider actions only. Wallets use a separate policy model. |
| Exact-request approval and governed execution for provider actions | `packages/api/src/routes/provider-actions.ts`, `packages/proxy/src/handlers/governed-execution.ts` | Outcome can be `outcome_unknown`. Never retried blindly. |
| Wallet policy engine, deny on empty policy set | `packages/policy-engine/src/engine.ts` | Policies bound the envelope. They do not judge intent inside it. |
| Execution authorization before raw signing | `packages/api/src/services/execution-authorization.ts`, `packages/vault/src/governed-vault.ts` | 2 of the 8 EVM transaction routes listed in `packages/shared/src/security-surface.ts` are marked `gatewayMigrated: true`. The other 6 rely on route-local policy. |
| Tenant audit chain, signed checkpoints, evidence bundles, offline verifier | `packages/db/src/audit-chain.ts`, `packages/api/src/services/audit-checkpoint.ts`, `scripts/verify-evidence-bundle.mjs` | The bundle carries its own public key. Compare it to a key you trust out of band. An operator who holds every key can fabricate a consistent history. |
| Receipt format and offline verifier | `packages/shared/src/receipt.ts`, `packages/sdk/src/receipt-verifier.ts`, `packages/sdk/src/verify-receipt-cli.ts` | Format, verifier, and builder helpers only. See "Planned" for issuance. |
| Delegation grants with attenuation checks | `packages/shared/src/delegation.ts`, `packages/api/src/routes/delegations.ts` | Grants can be created, narrowed, revoked, and budgeted. See "Planned" for enforcement. |
| Passkeys, TOTP, recovery codes, SIWE, OIDC, SAML | `packages/auth/src/` | Passkeys require user verification. Attestation is not requested. |
| Per-tenant login-method policy | `packages/api/src/services/auth-abuse.ts`, `requireTenantLoginMethodAllowed` in `packages/api/src/routes/auth.ts` | Opt-in. With no policy set, every method is allowed. |
| Custody modes: local, KMS envelope, AWS KMS external signing | `packages/vault/src/keystore.ts`, `packages/vault/src/keystore-kms.ts`, `packages/vault/src/aws-kms-external-custody.ts`, `packages/api/src/services/vault-factory.ts` | Local and envelope modes hold the plaintext key in process memory at sign time. Only external custody keeps it out. See `docs/security/custody-posture.md`. |
| Safe multisig orchestration | `packages/vault/src/safe-orchestrator.ts`, `packages/api/src/routes/safe.ts` | Pure helpers plus routes. Steward does not hold every owner key. |
| Forced row-level security on PostgreSQL | `scripts/postgres/rls-activate.sql`, `docs/security/database-rls-rollout.mdx` | Embedded PGLite relies on the service layer instead. |
| `steward init` and `steward doctor` | `packages/cli/src/init.ts`, `packages/cli/src/doctor.ts`, `packages/cli/src/institutional.ts` | See [SELF-HOSTING.md](SELF-HOSTING.md) for where `init` and the compose files disagree. |
| Formal harness and fail-closed gate | `packages/invariants/`, `scripts/gate.ts`, `scripts/check-formal-vacuity.ts`, `.github/workflows/formal-invariants.yml` | See the next section. |
| Attestation provider interface with a dstack TDX backend | `packages/attestation/src/` | The default provider is `noop-dev`, which never reports verified without two explicit development opt-ins. |

### In progress

| Work | State |
|---|---|
| Formal gate on `develop` | Red on 2026-12-12. The Quint checks, trace replay, and mutant runs pass. The drift check fails: two of five models (`auth_session_tenant_switch`, `onchain_protected_signer`) no longer match the code they cover, and `policy_approval_lifecycle` carries a commit pin CI cannot resolve. `trading_session_policy` was re-pinned, but it still needs its settlement remodel. The gate has no allowlist, so it stays red until the models are redone. Details in `packages/invariants/DRIFT.md`. |
| Protected signing with officer quorum | Core rules are in `packages/vault/src/protected-signer.ts` with an attended approval CLI in `packages/sdk/src/approve-cli.ts`. The way a quorum decision is committed and claimed is being redesigned in `docs/design/protected-agent-quorum-claim.md`. Do not treat it as production custody until that lands and its model is redone. |
| Post-quantum crypto agility | Open draft pull request. Nothing on `develop`. Receipts sign with Ed25519 or P-256 today. |

### Planned

| Work | Why it matters |
|---|---|
| Receipts issued by execution routes | The receipt builder in `packages/api/src/services/receipt-builder.ts` is not called by any route yet. Until it is, "receipts" means the format and verifier, plus the older audit evidence bundle. |
| Delegation grants enforced at execution | The delegation service is used only by its own routes. Provider actions and wallet signing do not consult it yet. |
| One authority model across wallets and provider actions | Today these are two systems side by side. |
| Passkey-native sign-in with email demoted to a contact channel | See [ADR-0005](adrs/0005-email-trust-and-passkey-native-auth.md). |
| Vendor-neutral email delivery | Same ADR. |
| Account recovery that does not route through email alone | Same ADR. |

## What "formally verified" means here, exactly

We use the phrase carefully.

- The models are checked by randomized simulation and witness tests (`check:quint` in `packages/invariants/package.json`). That is not exhaustive model checking and it is not a proof.
- Trace replay runs against the real code for three of the five models: policy and approval, trading session caps, and the credential proxy. The auth and protected-signer models are not replayed against real code yet.
- Replay calls the real policy engine but simulates approval orchestration. It does not exercise route authentication, MFA, custody identity, or database locking. `packages/invariants/DRIFT.md` says this in its own words.
- A model that has drifted from its code certifies nothing, which is why the gate fails instead of passing on stale models.

What this buys today: a small set of protocol rules with executable models, a mechanical link from those models to the files they describe, and a CI gate that cannot be made green by ignoring drift. What it does not buy yet: proofs, or coverage of authentication and custody.

## What Steward will not be

- **Not a custodian.** It runs in your infrastructure. It does not claim MPC custody or native HSM signing. Where stronger custody is needed, it should call your KMS, HSM, or custodian.
- **Not a hosted control plane you must use.** Nothing in the security model should depend on a service we operate.
- **Not a replacement for your identity provider.** Institutions should sign in through their own IdP. Steward's built-in sign-in exists so small deployments work on day one.
- **Not a general authorization engine.** It enforces, injects, signs, and records for its supported surfaces. It can take decisions from other engines.
- **Not operator-proof.** An operator who holds every root secret can do anything, including forging history. Evidence is tamper-evident against everyone else, and against the operator only when anchored outside their control.
- **Not a judge of intent.** A policy-allowed action that is a bad idea still passes. Limits and approvals reduce the blast radius of prompt injection. They do not detect it.
- **Not universal coverage.** A path is governed only if it is enrolled, tested, and listed. An unlisted path is not covered.

## Related

- [Self-hosting](SELF-HOSTING.md): the short path, the configuration inventory, and the gap list.
- [Trust model](security/TRUST-MODEL.md): who you have to trust for what.
- [Threat model](security/threat-model.mdx): adversaries and what is and is not defended.
- [ADR-0005](adrs/0005-email-trust-and-passkey-native-auth.md): email trust and passkey-native sign-in.
