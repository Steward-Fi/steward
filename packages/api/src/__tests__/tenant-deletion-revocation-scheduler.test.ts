import { afterEach, expect, test } from "bun:test";
import { withRuntimeEnvironment } from "@stwd/shared/runtime-env";
import { startTenantDeletionRevocationScheduler } from "../services/tenant-deletion-revocation-scheduler";
import { runWorkerTenantDeletionRevocationSweep } from "../worker";

const FLAG = "STEWARD_TENANT_DELETION_REVOCATION_SWEEPER";
const original = process.env[FLAG];

afterEach(() => {
  if (original === undefined) delete process.env[FLAG];
  else process.env[FLAG] = original;
});

function startWith(value: string | undefined): number {
  if (value === undefined) delete process.env[FLAG];
  else process.env[FLAG] = value;
  let calls = 0;
  const cancel = startTenantDeletionRevocationScheduler({
    intervalMs: 60_000,
    sweep: async () => {
      calls += 1;
      return [];
    },
  });
  cancel();
  return calls;
}

test("the tenant deletion revocation scheduler starts when the opt-out is unset", () => {
  expect(startWith(undefined)).toBe(1);
});

test("the tenant deletion revocation scheduler does not start when the opt-out is false", () => {
  expect(startWith("false")).toBe(0);
});

test("only the exact value false disables the scheduler, like its sibling workers", () => {
  for (const value of ["true", "", "0", "FALSE", "False", "no", " false"]) {
    expect({ value, calls: startWith(value) }).toEqual({ value, calls: 1 });
  }
});

test("the Worker cron honours the same tenant deletion revocation opt-out", async () => {
  let calls = 0;
  const sweep = async () => {
    calls += 1;
    return [];
  };
  const disabled = await withRuntimeEnvironment(
    { STEWARD_RUNTIME: "workers", [FLAG]: "false" },
    () =>
      runWorkerTenantDeletionRevocationSweep(
        { DATABASE_URL: "postgresql://worker.invalid/steward", [FLAG]: "false" },
        { sweep },
      ),
  );
  const enabled = await withRuntimeEnvironment({ STEWARD_RUNTIME: "workers" }, () =>
    runWorkerTenantDeletionRevocationSweep(
      { DATABASE_URL: "postgresql://worker.invalid/steward" },
      { sweep },
    ),
  );

  expect(disabled).toBeNull();
  expect(enabled).toEqual([]);
  expect(calls).toBe(1);
});
