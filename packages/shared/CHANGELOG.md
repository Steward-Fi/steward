# @stwd/shared Changelog

## Unreleased

### Added
- `steward.receipt.v1` offline-verifiable receipt format (`receipt.ts`): strict types and structural validation for `wallet_sign`, `safe_multisig`, and `provider_action` receipts; deterministic canonical JSON (`canonicalizeReceiptPayload`) and WebCrypto SHA-256 payload digests (`computeReceiptPayloadDigest`); pure semantic checks (distinct officer approvals bound to the request digest, quorum, authority-chain acyclicity, RFC 3161 imprint binding); and `redactReceiptForAudit`, which pseudonymizes emails, IPs, raw headers, bearer/secret/JWT patterns, credential-named fields, and free-form metadata. Digests and proof provenance are left intact. The module imports nothing.
