# Playbooks

Short, task-scoped procedures for contributors and coding agents. [`AGENTS.md`](../../AGENTS.md) routes to these; each playbook is self-contained.

| Playbook | Use it when |
| --- | --- |
| [principles.md](principles.md) | Always. The defaults every change must respect. |
| [formal-verification.md](formal-verification.md) | You touch policy evaluation, approvals, sessions, credential proxying, signing, or trading caps. |
| [adversarial-review.md](adversarial-review.md) | You review a PR, including your own before requesting review. |
| [upstream-port.md](upstream-port.md) | You bring a change in from an upstream project, fork, or older branch. |

## Gate quick reference

```sh
bun run scripts/gate.ts --strict-tools          # full formal gate (CI runs this)
bun run scripts/gate.ts --target itf-replay     # one target plus its dependencies
bun run scripts/gate.ts --no-cache --json       # force re-run, print the receipt
bun test packages/invariants scripts/__tests__/formal-gate.test.ts
```

Every gate run writes a JSON receipt to `.runs/gates/receipt-<timestamp>-<target>.json` and `.runs/gates/latest.json`. Quote the receipt, not your memory of it, when reporting results.
