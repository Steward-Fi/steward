# Repository operating guide

This file is a router. Task-specific procedures live in [`docs/playbooks/`](docs/playbooks/README.md); read the one that matches the work before starting.

| Task | Playbook |
| --- | --- |
| Any change (defaults, fail-closed rules) | [principles](docs/playbooks/principles.md) |
| Protocol, policy, auth, signing, or trading logic | [formal-verification](docs/playbooks/formal-verification.md) |
| Reviewing a PR or your own diff | [adversarial-review](docs/playbooks/adversarial-review.md) |
| Porting a fix or feature from upstream or a fork | [upstream-port](docs/playbooks/upstream-port.md) |

## Fail-closed rules

- Missing, empty, malformed, or unknown input is a deny. No silent defaults that widen authority.
- A check that did not run is not a pass. A skipped tool, a timeout, or a crashed step is a failure.
- Never weaken a test, invariant, or gate to make a change pass. Fix the code or document the accepted risk in review.
- When a covered file changes (see `// covered_files:` in `packages/invariants/quint/*.qnt` and `packages/invariants/dafny/*.dfy`), re-verify the spec and bump `// last_checked_sha:` in the same commit.

## Verification gate

- `bun run scripts/gate.ts --strict-tools` runs the formal gate DAG: `hygiene`, `formal-vacuity`, `dafny-verify`, `dafny-audit`, `quint-check`, `itf-replay`, `itf-mutant`, `trace-checker`. Receipts land in `.runs/gates/` (ignored).
- `bun run scripts/gate.ts --target <name>` runs one target and its dependencies; add `--require-clean` before tagging a release and `--no-cache` to force a re-run.
- `bun scripts/check-hygiene.ts --diff origin/develop` scans only your changes for private or internal leaks.

## Setup

- Use Bun 1.3 or newer and install dependencies with `bun install --frozen-lockfile`.
- Target `develop`. Refresh `origin/develop` before final review, and preserve unrelated changes in shared or dirty worktrees.
- Keep secrets in ignored environment files. Start from `.env.example`; never commit real keys, tokens, passwords, recovery material, or production identifiers.

## Validation

- Run the smallest relevant package tests while iterating, then run `bun run lint`, `bun run typecheck`, and the affected test suites.
- `bun run verify` is the deterministic root validation contract. API and proxy E2E commands require the services provisioned in CI; browser suites under `web/e2e` use their own Playwright command.
- Treat a result as current only when it ran against the exact commit being reviewed. Rerun affected checks after rebases, conflict resolution, generated-file updates, or fixups.
- Report local validation, merge state, deployment, and external verification separately.

## Generated files

- Run `cd packages/api && bun run openapi` (or the root wrapper `bun scripts/generate-openapi.ts`, which delegates to it) to refresh `docs/openapi.json`, `docs/api-reference/openapi.json`, and `packages/sdk/src/generated/api-types.ts` from the runtime contract. Commit every generated output with its source change.
- Do not hand-edit lockfiles or generated API outputs; use the owning generator or package manager.

## Database migrations

- Add immutable numbered SQL migrations under `packages/db/drizzle/` and register them in `packages/db/drizzle/meta/_journal.json` through the repository migration workflow.
- Never rewrite an applied migration or add an unnumbered duplicate. Use a new migration for follow-up schema changes.

## Documentation and comments

- Describe current behavior and trust boundaries. Keep change history, PR rationale, and superseded plans in Git history or a clearly historical archive.
- Keep README files, deployment instructions, package manifests, generated contracts, and examples synchronized with the code. Verify relative links when moving documentation.
