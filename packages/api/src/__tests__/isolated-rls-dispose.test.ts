import { describe, expect, test } from "bun:test";
import { disposeIsolatedRlsDatabase, isolatedRlsNames } from "./isolated-rls-database";

const { database, roles } = isolatedRlsNames("dispose_probe", "0123456789abcdef");

function fakeControl({ failOn, endError }: { failOn?: string; endError?: Error } = {}) {
  const dropError = new Error(`fake failure: ${failOn}`);
  const calls: string[] = [];
  return {
    calls,
    dropError,
    async unsafe(query: string) {
      calls.push(query);
      if (failOn && query.startsWith(failOn)) throw dropError;
    },
    async end() {
      calls.push("end");
      if (endError) throw endError;
    },
  };
}

const EXPECTED_TEARDOWN = [
  `drop database ${database} with (force)`,
  `drop role if exists ${roles.app}`,
  `drop role if exists ${roles.platform}`,
  `drop role if exists ${roles.migration}`,
  `drop role if exists ${roles.bootstrap}`,
  "end",
];

describe("isolated RLS fixture dispose", () => {
  test("closes clients, drops the database then every role, then ends control", async () => {
    const control = fakeControl();
    const order: string[] = [];
    await disposeIsolatedRlsDatabase(control, {
      database,
      roles,
      createdDatabase: true,
      closeClients: async () => {
        order.push("close");
        expect(control.calls).toEqual([]);
      },
    });
    expect(order).toEqual(["close"]);
    expect(control.calls).toEqual(EXPECTED_TEARDOWN);
  });

  test("still drops the database and roles when closing a client fails, then rethrows", async () => {
    const control = fakeControl();
    const closeError = new Error("client end rejected");
    const result = disposeIsolatedRlsDatabase(control, {
      database,
      roles,
      createdDatabase: true,
      closeClients: () => Promise.reject(closeError),
    });
    await expect(result).rejects.toBe(closeError);
    expect(control.calls).toEqual(EXPECTED_TEARDOWN);
  });

  test("aggregates a close failure with a drop failure and still ends control", async () => {
    const control = fakeControl({ failOn: "drop database" });
    const closeError = new Error("client end rejected");
    let thrown: unknown;
    try {
      await disposeIsolatedRlsDatabase(control, {
        database,
        roles,
        createdDatabase: true,
        closeClients: () => Promise.reject(closeError),
      });
    } catch (error) {
      thrown = error;
    }
    expect(thrown).toBeInstanceOf(AggregateError);
    const errors = (thrown as AggregateError).errors;
    expect(errors[0]).toBe(closeError);
    expect((errors[1] as Error).message).toBe("fake failure: drop database");
    expect(control.calls).toEqual([`drop database ${database} with (force)`, "end"]);
  });

  test("rethrows a drop failure unchanged when the clients closed cleanly", async () => {
    const control = fakeControl({ failOn: "drop role" });
    await expect(
      disposeIsolatedRlsDatabase(control, {
        database,
        roles,
        createdDatabase: true,
        closeClients: async () => {},
      }),
    ).rejects.toThrow("fake failure: drop role");
    expect(control.calls).toEqual([
      `drop database ${database} with (force)`,
      `drop role if exists ${roles.app}`,
      "end",
    ]);
  });

  test("skips the drop when the database was never created", async () => {
    const control = fakeControl();
    const closeError = new Error("client end rejected");
    await expect(
      disposeIsolatedRlsDatabase(control, {
        database,
        roles,
        createdDatabase: false,
        closeClients: () => Promise.reject(closeError),
      }),
    ).rejects.toBe(closeError);
    expect(control.calls).toEqual(["end"]);
  });

  test("rethrows a control end failure unchanged after successful cleanup", async () => {
    const endError = new Error("control end rejected");
    const control = fakeControl({ endError });
    await expect(
      disposeIsolatedRlsDatabase(control, {
        database,
        roles,
        createdDatabase: true,
        closeClients: async () => control.calls.push("close"),
      }),
    ).rejects.toBe(endError);
    expect(control.calls).toEqual(["close", ...EXPECTED_TEARDOWN]);
  });

  for (const { name, close, drop, createdDatabase } of [
    { name: "close and end", close: true, drop: false, createdDatabase: true },
    { name: "drop and end", close: false, drop: true, createdDatabase: true },
    { name: "close, drop and end", close: true, drop: true, createdDatabase: true },
    { name: "close and end without creation", close: true, drop: false, createdDatabase: false },
  ]) {
    test(`reports ${name} failures in operation order`, async () => {
      const closeError = new Error("client end rejected");
      const endError = new Error("control end rejected");
      const control = fakeControl({ failOn: drop ? "drop database" : undefined, endError });
      const thrown: unknown = await disposeIsolatedRlsDatabase(control, {
        database,
        roles,
        createdDatabase,
        closeClients: async () => {
          control.calls.push("close");
          if (close) throw closeError;
        },
      }).catch((error: unknown) => error);
      const teardown = drop ? [EXPECTED_TEARDOWN[0], "end"] : EXPECTED_TEARDOWN;
      expect(control.calls).toEqual(createdDatabase ? ["close", ...teardown] : ["close", "end"]);
      expect(thrown).toBeInstanceOf(AggregateError);
      const errors = (thrown as AggregateError).errors;
      const expected = [
        ...(close ? [closeError] : []),
        ...(drop ? [control.dropError] : []),
        endError,
      ];
      expect(errors).toHaveLength(expected.length);
      expected.forEach((error, index) => expect(errors[index]).toBe(error));
    });
  }
});
