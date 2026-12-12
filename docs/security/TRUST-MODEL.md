# Trust model

Status: checked against `develop` at `9172115c` on 2026-12-12.

This page answers one question for each party a Steward deployment depends on: what could they do if they were malicious or compromised, what limits that today, and what is still open. It complements the [threat model](threat-model.mdx), which is organized by attacker capability instead of by party.

Steward's position is that the institution running it should be the only party that can act on its users' behalf. Every row below where an outside party can do that is a gap, and it is listed as one.

## Summary

| Party | Can they act as a user or sign? | Today's main control | Biggest open gap |
|---|---|---|---|
| Operator (root secrets) | Yes, fully | Separation of secrets, audit chain, external anchoring | Evidence is not operator-proof unless anchored outside the operator |
| Database | No keys without the master secrets | Encryption at rest, forced RLS | Operational metadata is plaintext |
| KMS or HSM | Can sign with keys it holds | External custody mode keeps keys out of Steward | Local and envelope modes expose plaintext keys at sign time |
| Email delivery provider | **Yes, for any email-only account** | Tenant can disable email sign-in | No SMTP option; email is a full sign-in factor by default |
| SMS provider | Can pass an SMS second factor | SMS is a second factor, not a sole sign-in for MFA users | SMS can also be a sign-in method |
| OIDC or SAML identity provider | Yes, for users mapped to it | Per-tenant configuration, signed assertions | SAML first sign-in links by email address |
| RPC providers | Cannot sign; can lie about chain state | Explicit per-chain endpoints, fee ceilings | Default public endpoints |
| Price source | Can skew USD limits | Fail closed when unavailable | Hard-coded public source |
| Attestation verifier | Can approve a bad measurement | No green result without a configured verifier | Single verifier is the whole trust decision |
| Time stamping authority | Can misstate checkpoint time | Local CA pin, freshness bounds | Optional, off by default |

## Operator

The operator holds `STEWARD_MASTER_PASSWORD`, `STEWARD_KDF_SALT`, `STEWARD_JWT_SECRET`, `STEWARD_EXECUTION_AUTH_SECRET`, the audit keys, the platform keys, and the database administrator credentials.

**If malicious.** Can decrypt every locally held key, mint any session, sign anything, and rewrite the database. With the audit HMAC key and the checkpoint signing key, can produce a self-consistent false history.

**Today.** Each root secret is a separate variable with its own purpose and length checks (`packages/auth/src/jwt.ts`, `packages/db/src/audit-chain.ts`, `packages/api/src/services/vault-factory.ts`). Audit events commit in the same transaction as the change they describe. Checkpoints are signed with Ed25519 and can be time stamped by an RFC 3161 authority (`packages/api/src/services/audit-checkpoint-anchor.ts`). Retention archives require a durability acknowledgement signed by a separate storage service before events are pruned. Platform keys are deny by default and scoped (`STEWARD_PLATFORM_KEY_SCOPES`).

**Gap.** Nothing in Steward stops an operator who holds all roots. Evidence is tamper-evident against everyone else, and against the operator only when checkpoints are anchored to something they do not control, which is off by default. There is no split-knowledge or quorum control over the root secrets themselves.

## Database (PostgreSQL)

**If malicious or dumped.** Sees encrypted key and secret blobs, plus plaintext operational data: users, emails, agents, policies, transactions, approvals, audit events. Can delete or alter rows.

**Today.** Keys and secrets are AES-256-GCM with scrypt-derived keys bound to their context (`packages/vault/src/keystore.ts`, [ADR-0001](../adrs/0001-crypto-choices.mdx)). Production uses forced row-level security with four separate roles, and startup fails if the expected roles or policies drift ([RLS rollout](database-rls-rollout.mdx)). The audit chain is keyed by a secret that does not live in the database, so silent edits to audit rows are detectable.

**Gap.** Operational metadata is plaintext by design. A database administrator can delete data or roll back state, and detecting a rollback needs an external anchor. Embedded PGLite has no role separation.

## KMS, HSM, and external custody

**If malicious.** Can sign anything with keys it holds, refuse to sign, or (in envelope mode) return a data key to whoever asks with the right credentials.

**Today.** Three modes, stated honestly in [custody posture](custody-posture.md):

- Local: keys are encrypted at rest under the master secret and decrypted in the API process to sign.
- KMS envelope (`STEWARD_KMS_PROVIDER=aws` or `pkcs11`): the KMS or HSM wraps a data key, but the private key is still decrypted in the API process to sign.
- External signing (`STEWARD_EXTERNAL_CUSTODY_PROVIDER=aws-kms`): the private key never enters Steward. Steward sends a digest, checks the returned signature recovers to the registered address, and enforces gas and fee ceilings (`packages/vault/src/aws-kms-external-custody.ts`).

Production refuses to start in local mode without an explicit acknowledgement.

**Gap.** Only one external signing backend is wired into the server (AWS KMS, EVM only). PKCS#11 and threshold signers exist as adapters but are not selectable by configuration. Threshold signing (`packages/signer-frost`) is a prototype with development keys.

## Email delivery provider

This is the most important outside party today. [ADR-0005](../adrs/0005-email-trust-and-passkey-native-auth.md) has the full analysis and the decision.

**If malicious or compromised.** Email sign-in sends a link and a six-digit code to the user's address. Whoever delivers that email sees both. Anyone can ask Steward to send a sign-in email for any address. So the delivery provider, or anyone with access to its logs or the sending account, can start a sign-in for any address and complete it. That gives a full session for any account where email alone is enough, and it can also create accounts. A verified email code also grants the right to register the first passkey on a bare account.

**Today.** The only production delivery integration is Resend (`packages/auth/src/email-provider.ts`), configured globally (`RESEND_API_KEY`) or per tenant. Controls that help:

- Tenants can disable email sign-in entirely with `loginMethods.email = false` (`packages/api/src/services/auth-abuse.ts`). Every email sign-in route checks it.
- If a user has TOTP or SMS enrolled, an email sign-in still has to pass that second factor (`buildAuthOrMfaResponse` in `packages/api/src/routes/auth.ts`).
- Domains marked SSO-required cannot use email sign-in.
- Adding a new factor to an account that already has one needs recent MFA or a passkey session.
- Links are single use, expire in ten minutes, and are rate limited per address.

**Gap.**

- Email sign-in is on by default for every tenant.
- A passkey does not make email a second factor. An account with only a passkey can still be entered with email alone.
- There is no SMTP or self-hosted delivery option, so using email at all means trusting a third party with sign-in.
- No account recovery path avoids email.
- Binding the link to the browser that requested it would not help, because the attacker is the one who requests it.

## SMS and WhatsApp provider (Twilio)

**If malicious.** Sees or controls one-time codes. With Twilio Verify, the provider also decides whether a code is valid.

**Today.** SMS can be a second factor or a sign-in method, per tenant (`loginMethods.sms`, `loginMethods.whatsapp`). The mock provider is refused in production. Verification failures never expose provider data (`packages/auth/src/sms-provider.ts`).

**Gap.** SMS is weak as a factor regardless of provider (SIM swap, interception). It can satisfy step-up MFA for sensitive actions. There is no tenant setting to require a phishing-resistant factor for step-up.

## OIDC and SAML identity providers

**If malicious.** Can assert any identity it is configured to vouch for, and so sign in as any user mapped to it.

**Today.** Providers are configured per tenant. OIDC uses PKCE, pinned public endpoints, and a bounded JWKS cache (`packages/auth/src/oidc.ts`). SAML checks the signed assertion against pinned certificates and the expected request id (`packages/auth/src/saml.ts`). Just-in-time provisioning is opt-in. This is the right model for institutions: the trust sits with their own IdP.

**Gap.** When a SAML identity is first seen with just-in-time provisioning on, it is linked to an existing account with the same email address. A SAML IdP that can assert an arbitrary email can attach to an account it should not own. OIDC first sign-in creates a new user instead. Steward does not read the IdP's authentication strength (OIDC `amr` or `acr`, SAML authentication context), so an SSO session cannot satisfy or require phishing-resistant MFA on its own terms.

## RPC providers

**If malicious.** Cannot sign or move funds. Can report false balances, nonces, gas prices, and receipts, censor broadcasts, and learn which addresses you operate.

**Today.** Explicit per-chain endpoints (`STEWARD_EVM_RPC_URL_<chainId>`) and a setting that forbids public fallbacks for listed chains (`STEWARD_REQUIRE_EXPLICIT_RPC_CHAIN_IDS`), checked before any key is decrypted. External custody enforces fee ceilings so a lying endpoint cannot inflate fees. Endpoint URLs are redacted from errors. Contract wallet sign-in has no public fallback in production.

**Gap.** Without configuration, built-in public endpoints are used. Receipts and confirmations are taken from a single endpoint, with no cross-checking.

## Price source

**If malicious.** Can skew USD-denominated limits up or down.

**Today.** USD rules fail closed when no price is available (`packages/policy-engine/src/evaluators.ts`). Native-unit limits do not depend on prices.

**Gap.** The source is a hard-coded public API (`packages/shared/src/price-oracle.ts`) with no way to substitute your own or require agreement between sources.

## Attestation verifier

**If malicious.** Can approve a measurement that should fail.

**Today.** The interface is vendor neutral, with a dstack TDX backend (`packages/attestation/src/`, [ATTESTATION.md](../ATTESTATION.md)). Without a configured verifier, results are reported as not verified. The development provider never reports verified without two explicit opt-ins and is refused in production.

**Gap.** The external verifier service is the entire trust decision. Only one hardware backend exists.

## Time stamping authority

**If malicious.** Can misstate when a checkpoint existed.

**Today.** Optional RFC 3161 anchoring, verified against a locally pinned CA, with freshness bounds ([checkpoint anchoring](audit-checkpoint-anchoring.md)).

**Gap.** Off by default. A single authority. No public transparency log option.

## Steward's own project and supply chain

**If malicious.** A compromised dependency or release could do anything the API process can do.

**Today.** The code is MIT licensed and public. CI pins actions by commit. Container base images are pinned by digest. The institutional runbook requires deploying by image digest ([immutable releases](../runbooks/immutable-releases.md)).

**Gap.** Published images (`ghcr.io/steward-fi/steward`, built by `.github/workflows/docker.yml`) carry build provenance and an SBOM but are not signed, and builds are not reproducible. The root and enterprise reference compose files build from source instead of pulling a pinned digest, so operators must review what they build.

## Related

- [Threat model](threat-model.mdx)
- [Custody posture](custody-posture.md)
- [ADR-0005: email trust and passkey-native sign-in](../adrs/0005-email-trust-and-passkey-native-auth.md)
- [Thesis](../THESIS.md)
