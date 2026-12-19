# @stwd/shared Changelog

## Unreleased

### Added
- `redactedThrownDiagnostics` preserves fixed RLS deployment and readiness codes without logging error messages.
- `redactedThrownDiagnostics` preserves the fixed migration readiness config sub-codes (`RLS_READINESS_MIGRATION_CONFIG_MODE_REQUIRED`, `_MODE_INVALID`, `_SCHEMA_REQUIRED`).
- `steward.receipt.v1` offline-verifiable receipt format (`receipt.ts`): strict types and structural validation for `wallet_sign`, `safe_multisig`, and `provider_action` receipts; deterministic canonical JSON (`canonicalizeReceiptPayload`) and WebCrypto SHA-256 payload digests (`computeReceiptPayloadDigest`); pure semantic checks (distinct officer approvals bound to the request digest, quorum, authority-chain acyclicity, RFC 3161 imprint binding); and `redactReceiptForAudit`, which pseudonymizes emails, IPs, raw headers, bearer/secret/JWT patterns, credential-named fields, and free-form metadata. Digests and proof provenance are left intact. The module imports nothing.
- `delegation` module: pure helpers for hierarchical delegation chains. `assertAttenuatedScope` enforces monotonic attenuation (operations/resources/hosts/chains subsets, expiry, budget, and maxDepth never widen, `canDelegate` required, depth bounded by `MAX_DELEGATION_DEPTH = 8`); `walkDelegationChain` / `assertValidDelegationChain` reject cycles, missing, cross-tenant, revoked, and expired ancestors; `resolveEffectiveFromChain` computes the approval-obligation union (any `approvalRequired`, max `approvalQuorum`); `assertChainBudgetHeadroom` checks shared ancestor budgets with exact BigInt atomic amounts.
