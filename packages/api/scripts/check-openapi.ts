import { $ } from "bun";

const artifacts = [
  "../../docs/openapi.json",
  "../../docs/api-reference/openapi.json",
  "../sdk/src/generated/api-types.ts",
];

// Git diff ignores untracked files. Reject missing entries before regenerating
// them, and catch local edits before the generators can overwrite them.
await $`git ls-files --error-unmatch -- ${artifacts}`;
await $`git diff --exit-code -- ${artifacts}`;
await $`bun run openapi`;
await $`git diff --exit-code -- ${artifacts}`;
