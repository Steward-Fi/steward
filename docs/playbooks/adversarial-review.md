# Adversarial review

Review as the attacker, then as the operator at 3am. Assume the author's tests pass and look for what they do not cover.

## Pass 1: authority

- Can any input path grant more authority than before? Look for new defaults, optional fields that widen scope, and `?? true` / `|| allow` patterns.
- Does every deny path stay a deny under malformed, missing, or duplicated input?
- Are approvals still bound to the exact request digest, and is the current policy set re-evaluated at approval time?
- Can an authorization, refresh token, nonce, or execution reference be used twice, including under concurrency?
- Tenant scoping: does every query filter by tenant and run under the tenant's RLS context?

## Pass 2: evidence

- Does every state change that needs an audit event commit it in the same transaction?
- Could the change break the audit HMAC chain (non-canonical metadata, reordered writes, deletes)?
- Run `bun packages/invariants/src/trace-checker.ts audit <export.jsonl>` on any exported trace the PR produces.

## Pass 3: checks that cannot fail

- For each new test, ask what code change would make it fail. If none, it is not a test.
- Look for weakened assertions, broadened mocks, deleted cases, `skip`, raised timeouts, and catch-alls that turn errors into passes.
- If protocol logic changed, did the Quint spec and replay adapter change with it? Did `last_checked_sha` move?
- Run the mutant replay: `REPLAY_MUTANT=1 bun packages/invariants/src/replay/itf-replay.ts` must exit 1.

## Pass 4: hygiene and operations

- `bun scripts/check-hygiene.ts --diff origin/develop` is clean.
- Secrets stay out of logs, errors, and audit metadata (`redactWebhookSecrets` covers known keys; new secret-bearing fields need adding).
- Migrations are new numbered files, never edits to applied ones.

## Reporting

List findings by severity with file and line, the concrete exploit or failure, and the smallest fix. State what you verified by running it versus by reading it.
