import { expect, it } from "bun:test";
import { ReplayDivergence } from "../replay/itf";
import { noteReplayStep, replayProgress, sanitizeErrorMessage } from "../replay/replay-diagnostics";

it("reports the replay step and status divergence without arbitrary stack or cause text", () => {
  const cursor: { location?: string } = {};
  const state = { index: 24, vars: { secret: "canary" } };
  replayProgress.run(cursor, () =>
    noteReplayStep("spend_recovery", { source: "trace_26.itf.json", states: [state] }, state),
  );
  expect(cursor.location).toBe("spend_recovery trace_26.itf.json step 24");
  const cause = new ReplayDivergence(
    "[spend_recovery] divergence in trace_26.itf.json at state 24 (operatorRelabel): row.status model=failed code=confirmed",
  );
  const error = new Error("Bearer canary", { cause });
  error.stack =
    "Error: canary\n    at canary (/private/canary/packages/invariants/src/replay/itf.ts:11:4)";
  const text = sanitizeErrorMessage(error);
  expect(text).toContain("at packages/invariants/src/replay/itf.ts:11:4");
  expect(text).toContain("Caused by:");
  expect(text).toContain(cause.message);
  expect(text).not.toContain("canary");
});

it("bounds cyclic causes and tolerates hostile thrown values", () => {
  const error = new Error("canary");
  error.cause = error;
  expect(sanitizeErrorMessage(error)).not.toContain("canary");
  const hostile = new Proxy(error, {
    get() {
      throw new Error("canary");
    },
  });
  expect(sanitizeErrorMessage(hostile)).toBe("Error");
  expect(sanitizeErrorMessage("canary")).toBe("string");
});
