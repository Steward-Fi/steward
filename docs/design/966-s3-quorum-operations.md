# Protected quorum operations

A deciding vote buys **at most one signer call**, not one guaranteed signature.
Drain older approvers before enabling this protocol. A historical approved but
unconsumed row requires a fresh submission, not a repair that sets its claim.

## What an observer can rely on

- The request transaction (R) authenticates a human and checks recent MFA. A
  random request-lifetime advisory key denotes that worker, not the agent or
  the proposal. No domain writer waits on it. A recovery worker can only try
  it to establish that no live request holds the attempt.
- The independent, tenant/user-bound unit (I) insists on READ COMMITTED. It
  locks the active user, deletion fence, parent, membership, spend, authority,
  agent, linked transaction and unique queue row, in that order. R does not
  hold any of those locks on I's behalf. Partial votes change only the vote
  list and required audit. The deciding CAS writes the vote list, resolution
  and consumption together. The reservation, minted and consumed nonce and
  required audit share its rollback boundary. No signing takes place on I.
- A successful commit acknowledgment, not a database read, issues the private
  permit. The governed gateway synchronously removes it from a private registry.
  A second private handoff is consumed by the raw vault. The binding includes
  both row identities, tenant, agent generation, review and execution digests,
  sealed local key fingerprint or provider identity, policy revision, request
  ID, authorization ID and consumed nonce row PK. The raw signature uses
  material captured on the re-locked generation. The snapshot backend tries
  the private worker key and refuses a free key. Dispatch also requires the
  same in-process request scope that observed the commit. The venue address assertion
  does not decrypt ahead of that check. JSON, structured clones, fixture
  registries and historical approvals cannot supply a production permit.
- Signed-only evidence and broadcast checkpoints use fresh claim-aware units.
  A prepared hash can be visible on a still-pending transaction. Only a
  verified pre-dispatch refusal writes `failed`; ambiguity leaves the claim
  spent. A same-proposal officer request after a worker crash can settle the
  pending transaction as `outcome_unknown`, but cannot sign. A recorded
  broadcast hash can be returned without dispatch. Signed-only bytes are not
  reconstructed from an evidence digest.
- A held spend reservation lives in the linked row's `action_payload`, tied
  to the consumed queue row. It retains the amount and chain even across
  status changes or rolling-window boundaries. Only the claim-aware finalizer
  releases on verified refusal or settles a known signature/broadcast. Unknown
  attempts remain charged. Redis-dependent aggregate decisions additionally
  refuse while an earlier debit is unresolved. Broadcast accounting uses the
  existing idempotent accounting intent. On `outcome_unknown`, reconcile by
  stored hash, artifact evidence or provider records; do not clear the marker,
  recycle votes, or create another proposal for the same unresolved call.

## Admission and transport

The protected unit admits at most four concurrent second-slot acquisitions
per process with a 1,000 ms entry deadline. A driver checkout that settles
after denial is fenced before domain work; it retains its admission slot
until drained. A transport-independent saturation measurement with five
simultaneous blocked requests observed four outstanding checkouts, five denials
in 1,001 ms and zero late domain calls. This measures admission, **not**
PostgreSQL connections. Ambient PGlite permits a partial vote but refuses the
deciding vote before signing or changing the deciding voter's list.

Budget **two** simultaneous PG backends for an ordinary protected vote or
unscoped execution: R plus one independent unit. A venue-asserted signer can
need **three** during checkpoint/finalization: R, its dedicated session custody
lock (S), and a fresh result unit. S uses a tenant-bound transaction for its
snapshot and releases the row before external I/O. Protected S acquisition
fails closed when its four dedicated slots are exhausted. Size total server
capacity for both pools and other requests; the caps are per process, not a
distributed global limit.

The named `Protected deciding vote and single dispatch` CI step is required.
Its isolated restricted-role fixture measures actual backend high water via
`pg_stat_activity` and held advisory locks, emits `observed_peak`, and expects
2 (unscoped) and 3 (venue). An embedded run is not that measurement. The job
also checks real authentication, lock edges, atomic visibility, audit/nonce
rollback, a dead worker on either side of provider acceptance, spend retention,
expiry, generation/binding changes, and no cross-tenant dispatch. Do not enable
without a passing real-PG receipt and independent review.
