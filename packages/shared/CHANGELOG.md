# @stwd/shared Changelog

## Unreleased

### Added
- `delegation` module: pure helpers for hierarchical delegation chains. `assertAttenuatedScope` enforces monotonic attenuation (operations/resources/hosts/chains subsets, expiry, budget, and maxDepth never widen, `canDelegate` required, depth bounded by `MAX_DELEGATION_DEPTH = 8`); `walkDelegationChain` / `assertValidDelegationChain` reject cycles, missing, cross-tenant, revoked, and expired ancestors; `resolveEffectiveFromChain` computes the approval-obligation union (any `approvalRequired`, max `approvalQuorum`); `assertChainBudgetHeadroom` checks shared ancestor budgets with exact BigInt atomic amounts.
