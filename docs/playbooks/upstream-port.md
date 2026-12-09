# Upstream port

Use this when bringing a change from an upstream dependency, a fork, or an older branch into Steward.

## Before porting

1. Identify the exact source commit(s) and record them in the PR description.
2. Read the change in full. Note every behaviour change, not just the headline fix.
3. Check licence compatibility for any copied code.

## Porting

- Port the behaviour, not the surrounding scaffolding. Do not copy names, identifiers, paths, comments, or branding that belong to the source project.
- Keep Steward's fail-closed defaults even if the source is more permissive. Document deliberate divergences in the PR.
- If the change touches a file listed in any spec's `// covered_files:`, follow [formal-verification.md](formal-verification.md): update the model and replay adapter if the protocol changed, then bump `last_checked_sha`.
- Bring the upstream tests where they apply, and add an adversarial case for the bug being fixed.

## Before requesting review

```sh
bun scripts/check-hygiene.ts --diff origin/develop
bun run scripts/gate.ts --strict-tools
bun run lint
bun run typecheck
```

Run the affected package tests, then go through [adversarial-review.md](adversarial-review.md) on your own diff.
