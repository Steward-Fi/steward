# Principles

## 1. Fail closed

Steward holds signing authority and credentials for agents. Every ambiguity resolves toward less authority.

- An empty or fully disabled policy set denies. It never auto-approves.
- A hard policy failure is a deny. Only an explicit soft signal (above the auto-approve threshold, or a rule that sets `requiresManualApproval`) may route to the manual-approval queue.
- Unknown policy types, malformed config, missing oracle prices, and unparseable values deny.
- Approvals bind to the exact request digest and re-evaluate the current policy set at approval time.
- An authorization is consumed once.

## 2. Evidence before visibility

A state change that needs an audit event commits that event in the same transaction (`withTenantAuditedTransaction`). If the audit write fails, the change does not happen. The per-tenant HMAC chain (`audit_events`, `audit_chain_heads`) must stay verifiable: `seq` is contiguous and every `prev_hash` matches the previous row's `hmac`.

## 3. A check that did not run is not a pass

- Gate targets are listed explicitly (`expectedTargets`). A missing, duplicate, skipped, timed-out, or crashed target fails the gate.
- Only passing results are cached. Failures, infra failures, and tool-missing skips are always re-run.
- CI uses `--strict-tools`: a missing prover is an infrastructure failure, not a skip.

## 4. Models track code

Formal specs declare the files they model (`// covered_files:`) and the commit they were last checked against (`// last_checked_sha:`). `scripts/check-formal-vacuity.ts` fails when a covered file changed after that commit without the spec changing in the same commit. Re-verify, then bump the sha.

## 5. Tests prove they can fail

Replay harnesses and adversarial fixtures exist to show a check can go red. A mutant that survives means the check is too weak; strengthen the check, never delete the mutant.

## 6. Keep the public repository clean

No private business names, local home paths, internal channel tags, internal tooling names, or AI co-author trailers. `scripts/check-hygiene.ts` enforces this on every gate run; use `--diff <base>` to scan only your changes.
