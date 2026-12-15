# Formal verification

`packages/invariants` holds Dafny proofs of pure decisions, Quint models of Steward's security-critical protocols, a model-based replay harness that drives real workspace code with Quint traces, and an offline checker for audit-log and gate-receipt traces.

## Dafny proofs

`packages/invariants/dafny/delegation_attenuation.dfy` proves scope and limit
narrowing for `assertAttenuatedScope` on parsed inputs, including transitivity
along a chain. The corresponding `delegation-attenuation.test.ts` exercises
its witnesses against the real helper. This is not a proof of input parsing,
ancestor liveness, or budget reservation.

Install Dafny 4.11.0 on `PATH` (see the pinned Linux archive and checksum in
`.github/workflows/formal-invariants.yml`). To check drift and verify all proofs:

```sh
bun run scripts/gate.ts --target dafny-verify --strict-tools --no-cache
```

Use the same drift headers as Quint, substantive postconditions, and concrete
acceptance and rejection witnesses. Do not disable verification or termination
checking, introduce axioms, or assume proof obligations.

### Three layers against unproved facts

A proof file must not be able to state `false` and still pass. Three gate steps
check that independently:

1. `dafny-verify` runs `dafny verify` with warnings as errors (never
   `--allow-warnings` or `--allow-axioms`).
2. `formal-vacuity` tokenizes the source (comments, strings, verbatim strings,
   character literals, primed identifiers, following the Dafny 4.11 lexical
   grammar) and rejects bypass constructs. Text it cannot tokenize is itself a
   finding (`unlexable-dafny`), so a literal the scanner would read differently
   from Dafny cannot hide code.
3. `dafny-audit` (`scripts/check-dafny-soundness.ts`) does not read the source
   text at all. It requires zero `dafny audit` findings, then reads the program
   `dafny resolve --rprint` prints and requires a body on every lemma, method,
   function, predicate, constructor and iterator, with no axiom, no
   `abstract`/`replaceable` module and no `witness *`. The only exemption is the
   contract-free `reveal_` lemma Dafny generates for an `opaque` function.

The verifier's own logs cannot serve as layer 3: `--log-format csv` lists only
what was verified, and a declaration without a body is simply absent from it.
The resolved program is the one output of 4.11 that lists every declaration.

Measured with Dafny 4.11.0 by appending each construct to the real proof.
"Silent" means `dafny verify` exits 0 with no warning.

| Construct without a proof | `dafny verify` | `dafny audit` | Source scan | Resolved audit |
| --- | --- | --- | --- | --- |
| `@Axiom` or `{:axiom}` lemma | silent | reports | `no-unproved-axiom` | `no-unproved-axiom` |
| `@Axiom` after the char literal `'\"'` | silent | reports | `no-unproved-axiom` | `no-unproved-axiom` |
| `assume {:axiom} false` | silent | reports | `no-assume` | `no-unproved-axiom` |
| bodyless lemma or function in a `replaceable module` | silent | **silent** | `no-replaceable-module` | `require-body` |
| `replaces` module | warns | reports | `no-replaceable-module` | fails |
| bodyless lemma in an `abstract module`, used through `import X : A` | silent | **silent** | `no-abstract-module` | `require-body` |
| bodyless lemma in an `abstract module`, used through `refines` | warns | reports | `no-abstract-module` | fails |
| bodyless instance lemma or function in a `trait` | silent | reports | `no-trait` | `require-body` |
| `iterator` (generated members are axioms) | silent | reports | `no-iterator` | `require-body` |
| `witness *` on a subset type or newtype | silent | **silent** | `no-unchecked-witness` | `no-unchecked-witness` |
| bodyless lemma or function returning a `witness *` type | silent | reports | `no-unchecked-witness` | `require-body` |
| bodyless function or method with no postcondition | silent | **silent** | not flagged | `require-body` |
| `include` of a file holding an axiom | silent | **silent** | `no-include` | `no-unproved-axiom` |
| `decreases *` | silent | reports | `no-decreases-star` | not flagged |
| bodyless `lemma`, `least lemma`, `twostate lemma`, `ghost method`, `method`, `function`, `ghost function`, `predicate`, `opaque` function with `ensures` | warns | reports | not flagged | fails |
| the same as a static or instance member of a class, datatype, newtype or abstract type; a bodyless constructor; a static trait member | warns | reports | not flagged (`no-trait` for traits) | fails |
| the same in a nested module, the default module, behind `export provides`/`reveals`, or in a plain module that is then refined | warns | reports | not flagged | fails |
| `forall` statement or `while` loop without a body | warns | reports | not flagged | fails |
| `{:extern}`, `{:verify false}`, `assume false` | warns | reports | flagged | fails |
| `refines` with `...` strengthening a postcondition | proof fails | silent | not flagged | not flagged |
| `ghost const c: int`, `type T(00)`, `ghost witness 1` (controls) | silent | silent | allowed | allowed |

"Fails" in the last column means `dafny resolve` itself exits non-zero on the
warning, which the step treats as a finding. Every row except the controls and
the `...` refinement (which Dafny proves or rejects on its own) fails the gate,
and every row that is silent in both Dafny columns is caught by two layers,
except a bodyless declaration with no postcondition, which only the resolved
audit rejects (it asserts nothing by itself).

`{:fuel}` and `@Fuel` stay banned although they only affect completeness: no
proof here needs them. Classes remain allowed because Dafny warns about every
bodyless class member.

## Quint specs

| Spec | Protocol | Covered code |
| --- | --- | --- |
| `policy_approval_lifecycle.qnt` | Policy evaluation, manual-approval queue, digest-bound approval, single-use execution | `packages/policy-engine` |
| `auth_session_tenant_switch.qnt` | Step-up MFA, tenant switching, refresh rotation, first-passkey enrollment | `packages/auth`, `packages/api/src/routes/auth.ts` |
| `credential_proxy_capability.qnt` | Signed proxy requests, capability grants, quota, zero secret readback | `packages/proxy`, `packages/plugin-capabilities` |
| `onchain_protected_signer.qnt` | Maker/checker approvals, idempotent signing, single broadcast | `packages/vault`, `packages/api/src/routes/vault.ts` |
| `trading_session_policy.qnt` | Session allowlist, per-order and rolling daily caps, kill switch | `packages/trade-sessions`, `packages/policy-engine` |

Each spec must contain:

1. `// covered_files: <repo paths>` and `// last_checked_sha: <commit>` in the first 20 lines.
2. A safety invariant `val inv` that is not a tautology.
3. A reachability witness `run <name>ReachableTest` and an adversarial witness `run <name>RejectTest`, each asserting `inv` along the path.
4. No `assume`.

`scripts/check-formal-vacuity.ts` enforces all four and the drift rule.

## Commands

```sh
bun run --cwd packages/invariants check:quint     # typecheck + simulate with --invariant=inv + quint test
bun packages/invariants/src/replay/itf-replay.ts  # live MBT replay against real code
REPLAY_MUTANT=1 bun packages/invariants/src/replay/itf-replay.ts   # must exit 1 (all mutants killed)
bun packages/invariants/src/trace-checker.ts audit export.jsonl    # STEWARD_AUDIT_HMAC_KEY enables HMAC check
bun packages/invariants/src/trace-checker.ts gate .runs/gates/latest.json
```

## ITF replay

`itf-replay.ts` runs `quint run --mbt --out-itf=...`, which records the action taken and every nondeterministic pick per state, then replays each step against:

- `policy_approval_lifecycle` through `PolicyEngine.evaluate` with real `approved-addresses` and `auto-approve-threshold` rules.
- `trading_session_policy` through `checkOrderAllowed` from `@stwd/trade-sessions`.

After every step the adapter compares the full model state (status, counters, grants, ledger, last outcome) with the implementation. A clean replay must also exercise a required set of outcomes (for example `approve:reeval_denied`, `reserve:daily-cap-exceeded`), so a corpus that never reaches the interesting paths fails instead of passing vacuously.

### Mutants

`REPLAY_MUTANT=1` (or a comma-separated list of names) injects protocol bugs into the adapter's orchestration layer:

| Mutant | Bug |
| --- | --- |
| `policy_hard_fail_queued` | A hard policy failure is upgraded to "needs manual approval" |
| `policy_skip_reeval` | Approval does not re-evaluate the current policy set |
| `policy_double_execute` | A consumed authorization can execute again |
| `trading_ignore_revoke` | The kill switch is not reflected in session status |
| `trading_release_leak` | A failed venue submission keeps its reservation |

Only a `ReplayDivergence` counts as a kill; any other error is an infrastructure failure. Exit codes: `0` clean pass, `1` every mutant killed, `2` infrastructure error, `3` at least one mutant survived. The gate's `itf-mutant` target requires exit `1`.

## Changing covered code

1. Change the code.
2. If the protocol changed, update the spec, its witnesses, and the replay adapter.
3. Run `bun run scripts/gate.ts --strict-tools`.
4. Bump `// last_checked_sha:` in every affected spec, in the same commit as the code change or a follow-up commit that touches the spec.

PR checks run `bun scripts/check-formal-vacuity.ts --pr-range <base>..<head>`, which fails a PR that changes a covered file without touching the covering spec. For a pin left unreachable by a squash or rebase, `--suggest-remap <spec>` reports a candidate without editing anything. See `packages/invariants/DRIFT.md` ("Drift guards and pin remaps").

## Adding a spec

Copy the header and witness shape from an existing spec, add it to the table above, and if it models pure logic that can be called without a database, add a replay adapter plus at least one mutant.
