# @stwd/sdk Changelog

## Unreleased

### Internal
- Restore the original `window` and `navigator` property descriptors after the auth refresh proxy tests so later passkey tests can install their browser shim. No runtime or published API change.
- Restore browser global property descriptors after passkey, email OTP, and OAuth tests. No runtime or published API change.

### Added
- Generated API types include `SPEND_ATTEMPT_LINKED` in 409 responses for replacement and lifecycle requests.
- Generated API types include a `503 REVOCATION_UNAVAILABLE` response for bearer authentication, refresh rotation and platform membership changes when shared token revocation is unavailable.
- Generated API types now admit `503 REVOCATION_UNAVAILABLE` on the 11 bearer operations that already documented their own `503`: `POST /auth/mfa/sms/send`, `POST /auth/mfa/sms/enroll`, `POST /user/me/accounts/phone/whatsapp/verify`, `POST /vault/{agentId}/approve/{txId}`, `POST /vault/{agentId}/actions/transfer`, `POST /vault/{agentId}/actions/transfer/quote`, `POST /vault/{agentId}/actions/send-calls`, `POST /safe/accounts`, `POST /safe/accounts/{id}/refresh`, `POST /safe/accounts/{id}/proposals` and `POST /safe/proposals/{proposalId}/execution-payload`. Each `503` body is now a union of the handler's existing shape and the new `RevocationUnavailable` schema component. The `RevocationUnavailable` response component now references that schema. No runtime change.
- Generated API types describe the full `POST /safe/proposals/{proposalId}/signatures` and `POST /safe/proposals/{proposalId}/readiness` 200 bodies: the proposal fields plus `readiness`, typed as the new `SafeProposalReadiness` component. Its `violations` entries use the new `SafeReadinessViolation` component (`code`, `message`, optional `subjects`) instead of an untyped object. The signature response was previously an open object.
- Generated API types include an optional `identityToken` on MFA step-up and passkey MFA completion responses. When asymmetric identity signing is configured, this signed identity JWT carries the Steward factor name in `amr` and the original verification time in epoch milliseconds in `mfaVerifiedAt`.

### Fixed
- `client.safe.submitSignature` no longer promotes a signature set it did not evaluate. If the submission's live governance check succeeds but another signature committed during it and the proposal is still pending, the submitted signature stays committed and the result is `status: "pending"` with `readiness: { ready: false, reason: "signatures_changed" }`. If the submission's live check succeeds and the concurrent signature already made the proposal ready, the result reports `ready: true`. If the submission's own live check fails, the result is the pending proposal as this submission committed it, with `ready: false` and the preflight reason, even when a concurrent signature has since made it ready. Call `client.safe.recheckReadiness(proposalId)` to evaluate the full set and read the current state. Generated API types document this on `POST /safe/proposals/{proposalId}/signatures` and `SafeProposalReadiness.reason`. No SDK type change.
- Type-only correction: `SafeProposalReadiness.violations` (returned as `readiness` by `client.safe.submitSignature`) is now `SafeReadinessViolation[]` (`{ code: string; message: string; subjects?: string[] }`) instead of `string[]`, matching the structured signer-independence violations the API already returns. `RecheckSafeReadinessResult` uses the same exported type. No runtime change; code that treated these entries as strings must read `code` or `message` instead.

## 0.12.0 - 2026-12-15

### Internal
- Type-check test files in CI through a test-only `tsconfig.test.json`. No runtime or published API change.

### Added
- Document in generated API types that `POST /auth/oidc/token` re-checks the client's current tenant binding. A code issued before an operator re-binds the client to another tenant is now refused with `400 invalid_grant` and stays consumed.
- Retry Safe proposal readiness with `client.safe.recheckReadiness(proposalId)` after a transient preflight failure, without resubmitting signatures. Generated types include `POST /safe/proposals/{proposalId}/readiness`.
- Delegation grant responses now carry `grantorType` (`agent`, `api-key`, `user`, or `system`) next to `grantorId` in generated API types. An agent may revoke a grant directly as its issuer only when `grantorType` is `agent`; an agent whose id merely equals `api-key` or a user id no longer inherits revoke rights over that principal's grants.
- Caller-chosen agent ids on `POST /agents/protected`, `POST /platform/tenants/:id/agents` and its batch route now return `400` with code `AGENT_ID_RESERVED` for the reserved principal names `api-key`, `system`, `platform` and `user` (any case) and for uuid-shaped ids, which are reserved for user ids. Server-generated ids are unaffected.
- Document the shared TOTP and recovery-code budget in generated API types. The fifth invalid code now returns `429` with `mfa_challenge_exhausted` instead of `401`. SMS exhaustion also directs users to restart login.
- Document the two `409` refusals on the vault transaction lifecycle route in generated API types: `Confirmed transactions cannot be relabeled as failed` and `txHash does not match transaction`. Failure-class lifecycle events (`transaction.failed`, `transaction.provider_error`, `transaction.execution_reverted`) are now refused on an already confirmed transaction or with a conflicting `txHash`.
- Expose `StewardApiError.code` from `verifyUserPhoneAccountLinkOtp` when phone link verification attempts are exhausted.
- Expose `StewardApiError.code` for OTP and MFA verification errors and document challenge versus temporary attempt exhaustion in generated API types.
- Document digest-bound officer vote results, embedded execution refusal and non-retryable `outcome_unknown` in generated vault approval types.
- Add offline JWKS and JWT verification helpers (`verifyStewardToken`, `createJwksVerifier`) for institutional self-hosted deployments.
- Add attended officer approval CLI (`steward-approve`) for digest-bound protected-signer approvals.
- Offline-verifiable receipts (`steward.receipt.v1`): `signStewardReceipt` (EdDSA/Ed25519 or ES256/P-256 detached JWS over canonical payload bytes), `verifyStewardReceipt`, and `verifyStewardReceiptBundle`. They verify against a caller-supplied JWK, JWKS, or pinned PEM with zero network calls and fail closed on unknown schema, a tampered field or digest, an unknown/ambiguous `kid`, a wrong key, unexpected JWS header members, a key outside its validity window at `verifyAt`, duplicate approvers, approvals bound to a different request digest, an unmet quorum, a cyclic authority chain, or a mismatched RFC 3161 imprint. Also adds `attachRfc3161Checkpoint`, `buildStewardReceiptBundle`, and the shared receipt types and redaction helpers.
- `steward-verify-receipt` bin: `--receipt <path> --jwks <path> [--json] [--strict-quorum <n>] [--verify-at <iso>]`. Exits 0 when valid, 1 when invalid, 2 on a usage or input error.
- `createStewardAuth()` / `stewardAuth()`: drop-in, runtime-neutral (Fetch + WebCrypto + `jose`, no `node:*`) OIDC relying-party helpers for Cloudflare Workers, Bun, Node 20+, and Hono. Includes `generatePkcePair()` (S256 only), `buildAuthorizationUrl()`, `exchangeCode()` (state + nonce checks), `verifyIdToken()` with bounded JWKS caching and a single rate-limited refresh on an unknown `kid` (seamless overlapping key rotation), strict `iss` and `aud === clientId` enforcement, `authenticateRequest(Request)`, and the `withStewardAuth()` Fetch-handler wrapper.
- `jose` moves from devDependencies to dependencies (used at runtime by the receipt verifier and OIDC middleware).

### Security (BREAKING)
- `authProxyUrl` now enforces its documented same-origin, credential-free URL contract, refuses redirects, and rejects protocol-relative/query/fragment destinations before any refresh token can be deposited.
- Production auth-proxy custody now uses a `__Host-` refresh cookie, preventing sibling subdomains from shadowing the host-only session with a parent-domain cookie.
- SDK HTTP clients now refuse redirects rather than replaying Steward bearer,
  API-key, app-secret, or request-signature headers to a `Location` selected by
  an intermediary or compromised endpoint. Configure the canonical API URL;
  redirect aliases are no longer followed.
- Approval-list requests now support stable cursor pagination and an optional server-enforced agent filter, preventing concurrent queue mutations from shifting or leaking items across pages.
- `StewardClient`, `StewardAuth`, and `AgentClient` constructors now REJECT a plaintext non-loopback `baseUrl` (fail closed, SEC-048). These clients transmit platform keys, app secrets, bearer tokens, and HMAC-signed credentials, which must never travel cleartext off-loopback — the CLI has always enforced this. `http://localhost`/`127.0.0.1`/`[::1]` stay allowed for local development; operators on trusted private networks can opt out with the new `allowInsecureBaseUrl: true` config (warns loudly at construction). Previously-working insecure configs must pass the flag or switch to HTTPS.
- `/accounts` and `/global-wallet` mutations are now HMAC-signed when `requestSigningSecret` is configured, aligning the request-signing prefix list with all eight other SDKs (SEC-049). Servers that enforce signatures on these routes previously saw unsigned mutations from this SDK.
### Added
- Add typed institutional client namespaces on `StewardClient` (`safe`, `protectedSigners`, `applicationPrincipals`, and `hostedWallets`) plus `executionRef` / EIP-1559 custody extensions on `signTransaction`, `signTypedData`, and `signMessage`, with full bigint-safe JSON serialization and zero Node.js runtime imports.
- Generated API types now include the `/v2/delegations` hierarchical delegation chain endpoints (create, list, get with effective chain, cascade revoke, budget reserve/settle/release).
- Add the public `listAgentsPage({ limit, offset })` API with typed
  `{ agents, limit, offset }` metadata. The historical `listAgents()` and
  `getTransactionHistory()` array APIs now exhaust stable, bounded server pages
  and fail closed on malformed offsets, non-progressing pages, or duplicate
  agent/transaction identities; transaction-history ordering is stabilized by
  `createdAt` then `id` for deterministic offset traversal.
- Expose typed linked-account unlink and transfer failure evidence when the irreversible session-revocation cutoff succeeds but the following database/audit transaction fails, so clients can require reauthentication without claiming the account mutation committed.
- Add the typed signed-artifact retirement endpoint and evidence-bound transaction fields for audited EVM and Solana offline-signature lifecycle handling.
- Expose the SigV4 secret-route strategy/config fields in generated API types for governed, region-bound AWS EC2 operations.
- Add `approveVaultTransaction()` and its typed result so SDK consumers can execute an approved vault transaction through the policy-revalidating vault route.
- `StewardAuthConfig.authProxyUrl`: optional same-origin auth proxy prefix (e.g. `/api/auth`) that keeps the long-lived refresh token in an HttpOnly, SameSite=Strict cookie instead of JS-readable storage (SEC-018). When set, sign-in deposits the refresh token with the proxy (failing closed if the deposit cannot be completed), and refresh / revoke / tenant-switch calls go through the proxy — only the short-lived access token is kept in `storage`. Unset keeps the previous behavior unchanged.
- Preserve the honest `outcome_unknown` transfer and transaction status when an external broadcast may have succeeded but no receipt is available yet.
- Add scoped upstream credential lease issuance, explicit delivery acknowledgement, and revocation to `AgentClient`, with idempotency, expiry, bounded authenticated responses, redirects disabled, and the shared HTTPS-by-default base URL policy.
- Add shared magic-link + six-digit companion-code login helpers: `verifyEmailSignInCode()` and status-only `pollEmailSignInStatus()`. `signInWithEmail()` now returns opaque polling credentials.
- `BridgeHandoff` type and `BridgeBuildResult = AdapterUnsignedIntent | BridgeHandoff` union. `buildBridgeIntent()` now returns either an unsigned transaction intent or a non-signable external handoff (for providers like wxmr.io that require an interactive wallet and expose no safe transaction-building API). Bridge quote/session types gain optional `direction`, `executionMode`, `handoffUrl`, `feeScope`, `notices`, and `recipientSensitive` metadata. Additive and backward compatible.
- Add typed provider-action lifecycle states and complete provider-case evidence contracts.

### Fixed
- Passkey sign-in no longer treats a login-options `404` as proof of account
  state or silently starts registration; callers must use `addPasskey` only
  after an authenticated session or verified-email grant.
- Use the SimpleWebAuthn v13 `optionsJSON` call contract for passkey login,
  registration, and MFA ceremonies.
- In auth-proxy mode, persist an issued access token only after the HttpOnly refresh-token handoff succeeds, so a failed handoff cannot leave a partially authenticated local session.

### Docs
- Point example `baseUrl` values at a self-hosted instance (`http://localhost:3200`) instead of a hosted `api.steward.fi` URL. Steward is self-host-first today; there is no shared hosted API. JSDoc/README/test-fixture only, no runtime or API change (the SDK `baseUrl` remains a required field with no default).
- Describe agent bootstrap and custody invariants without repository-internal lane, pillar, or review-history labels. Documentation and comments only; no runtime or API change.

### Tests
- Replace the JavaScript source inventory for Flutter parity with executable Dart wire-contract coverage for recovery, wallet external IDs, accounts, and global-wallet helpers; no JavaScript SDK runtime behavior changes.

## 0.10.1

- chainId threaded through SIWE/SIWS sign-in (signInWithSIWE/signInWithSolana accept the connected chain).
- Security audit hardening release.

- Expands Hyperliquid trade asset types to include NEAR, HYPE, ZEC, XMR.
- Expands Hyperliquid trade asset types to include BNB, SOL, AVAX, ARB, and OP.
- Documents the optional per-selector `maxNativeValueWei` contract policy field used by governed EVM swap preparation.

## 0.10.0

BREAKING-CHANGES:
- Adds the Sprint 4 trade API surface under `StewardClient.tradeSessions` and `StewardClient.trade.hyperliquid`.
- Consumers that pin exact SDK versions should upgrade to `0.10.0` before using trade session or Hyperliquid order helpers.
