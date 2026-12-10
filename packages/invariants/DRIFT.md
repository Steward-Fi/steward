# Open model drift at 42c535d0

The following models still have their old freshness headers intentionally. Passing
Quint simulations or replaying the existing adapters does not resolve these differences.

- **Tenant switch:** `packages/api/src/routes/auth.ts` checks recent MFA and the
  destination login policy before cross-tenant refresh rotation, then strips
  tenant-scoped claims. The model uses the same `stepUp` bit for admission and
  for authority after the switch. Separate admission evidence, destination
  claims and token generations before certifying the passkey and reuse witnesses.
- **Protected signing:** `packages/vault/src/protected-signer.ts` checks officer
  eligibility and each vote's digest against the current configuration, with a
  configured threshold and pinned admin per chain. A proposer read-back followed
  by two distinct votes does not model those checks. Include the signer core in
  coverage when remodeling the voting and execution transitions.
- **Trade settlement:** `TradeSessionManager.reserveSpend` still gates new spend
  atomically, but its submission fence releases the database lock before venue
  I/O. `packages/plugin-trading/src/routes/trade.ts` distinguishes a pre-submit
  failure (release) from an unknown venue outcome (retain spend), and audits a
  successful submission observed after revoke. The model's `settle` instead
  releases every pending order after revoke. Model in-flight venue outcomes and
  replay the settlement path, not only the local admission decision.
