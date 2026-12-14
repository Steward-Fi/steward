import { describe, expect, test } from "bun:test";
import { disposeIsolatedRlsDatabase, isolatedRlsNames } from "./isolated-rls-database";

const { database, roles } = isolatedRlsNames("dispose_probe", "0123456789abcdef");

const CLOSE_AND_DROP_MESSAGE =
  "Closing isolated RLS clients and dropping the isolated database both failed";
const DROP_ONLY_MESSAGE = "Dropping the isolated RLS database and roles failed";
const END_MESSAGE = "Ending the isolated RLS control connection and earlier cleanup failed";

/** Each query starting with a `failOn` prefix throws its own error, recorded in `dropErrors`. */
function fakeControl({ failOn = [], endError }: { failOn?: string[]; endError?: Error } = {}) {
  const dropErrors: Error[] = [];
  const calls: string[] = [];
  return {
    calls,
    dropErrors,
    async unsafe(query: string) {
      calls.push(query);
      if (failOn.some((prefix) => query.startsWith(prefix))) {
        const error = new Error(`fake failure: ${query}`);
        dropErrors.push(error);
        throw error;
      }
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
    const control = fakeControl({ failOn: ["drop database"] });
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
    expect((thrown as AggregateError).message).toBe(CLOSE_AND_DROP_MESSAGE);
    const errors = (thrown as AggregateError).errors;
    expect(errors).toHaveLength(2);
    expect(errors[0]).toBe(closeError);
    expect(errors[1]).toBe(control.dropErrors[0]);
    expect((errors[1] as Error).message).toBe(
      `fake failure: drop database ${database} with (force)`,
    );
    expect(control.calls).toEqual(EXPECTED_TEARDOWN);
  });

  test("rethrows a single role drop failure unchanged and still attempts every later role", async () => {
    const control = fakeControl({ failOn: [`drop role if exists ${roles.app}`] });
    const thrown: unknown = await disposeIsolatedRlsDatabase(control, {
      database,
      roles,
      createdDatabase: true,
      closeClients: async () => {},
    }).catch((error: unknown) => error);
    expect(control.dropErrors).toHaveLength(1);
    expect(thrown).toBe(control.dropErrors[0]);
    expect(control.calls).toEqual(EXPECTED_TEARDOWN);
  });

  test("aggregates two role drop failures in order and still attempts every role", async () => {
    const control = fakeControl({
      failOn: [`drop role if exists ${roles.app}`, `drop role if exists ${roles.migration}`],
    });
    let thrown: unknown;
    try {
      await disposeIsolatedRlsDatabase(control, {
        database,
        roles,
        createdDatabase: true,
        closeClients: async () => {},
      });
    } catch (error) {
      thrown = error;
    }
    expect(thrown).toBeInstanceOf(AggregateError);
    expect((thrown as AggregateError).message).toBe(DROP_ONLY_MESSAGE);
    const errors = (thrown as AggregateError).errors;
    expect(errors).toHaveLength(2);
    expect((errors[0] as Error).message).toBe(`fake failure: drop role if exists ${roles.app}`);
    expect((errors[1] as Error).message).toBe(
      `fake failure: drop role if exists ${roles.migration}`,
    );
    expect(errors[0]).toBe(control.dropErrors[0]);
    expect(errors[1]).toBe(control.dropErrors[1]);
    expect(control.calls).toEqual(EXPECTED_TEARDOWN);
  });

  test("still attempts every role drop when the database drop fails", async () => {
    const control = fakeControl({ failOn: ["drop database"] });
    const thrown: unknown = await disposeIsolatedRlsDatabase(control, {
      database,
      roles,
      createdDatabase: true,
      closeClients: async () => {},
    }).catch((error: unknown) => error);
    expect(control.dropErrors).toHaveLength(1);
    expect(thrown).toBe(control.dropErrors[0]);
    expect(control.calls).toEqual(EXPECTED_TEARDOWN);
  });

  test("aggregates database and role drop failures in the order attempted", async () => {
    const control = fakeControl({
      failOn: ["drop database", `drop role if exists ${roles.bootstrap}`],
    });
    const thrown: unknown = await disposeIsolatedRlsDatabase(control, {
      database,
      roles,
      createdDatabase: true,
    }).catch((error: unknown) => error);
    expect(thrown).toBeInstanceOf(AggregateError);
    expect((thrown as AggregateError).message).toBe(DROP_ONLY_MESSAGE);
    expect((thrown as AggregateError).errors).toEqual(control.dropErrors);
    expect((control.dropErrors[0] as Error).message).toBe(
      `fake failure: drop database ${database} with (force)`,
    );
    expect(control.calls).toEqual(EXPECTED_TEARDOWN);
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
      const control = fakeControl({ failOn: drop ? ["drop database"] : [], endError });
      const thrown: unknown = await disposeIsolatedRlsDatabase(control, {
        database,
        roles,
        createdDatabase,
        closeClients: async () => {
          control.calls.push("close");
          if (close) throw closeError;
        },
      }).catch((error: unknown) => error);
      expect(control.calls).toEqual(
        createdDatabase ? ["close", ...EXPECTED_TEARDOWN] : ["close", "end"],
      );
      expect(thrown).toBeInstanceOf(AggregateError);
      expect((thrown as AggregateError).message).toBe(END_MESSAGE);
      const errors = (thrown as AggregateError).errors;
      const expected = [
        ...(close ? [closeError] : []),
        ...(drop ? [control.dropErrors[0]] : []),
        endError,
      ];
      expect(errors).toHaveLength(expected.length);
      expected.forEach((error, index) => expect(errors[index]).toBe(error));
    });
  }
});
