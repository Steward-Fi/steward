import { afterEach, describe, expect, test } from "bun:test";
import { PGlite } from "@electric-sql/pglite";
import { live } from "@electric-sql/pglite/live";
import { eq, sql } from "drizzle-orm";
import { drizzle } from "drizzle-orm/pglite";
import {
  afterTenantTransactionCommit,
  closeDb,
  getDb,
  getSql,
  hasTenantTransactionDatabase,
  setPGLiteOverride,
  waitUntilRequestDatabaseTask,
  withIndependentDatabase,
  withRequestDatabase,
  withTenantTransactionDatabase,
  withTenantTransactionDatabaseDeadline,
} from "../client";
import { createPGLiteDb } from "../pglite";
import { tenants } from "../schema";

const originalDriver = process.env.DATABASE_DRIVER;

afterEach(async () => {
  await closeDb();
  if (originalDriver === undefined) delete process.env.DATABASE_DRIVER;
  else process.env.DATABASE_DRIVER = originalDriver;
});

function deferred() {
  let resolve!: () => void;
  const promise = new Promise<void>((done) => {
    resolve = done;
  });
  return { promise, resolve };
}

describe("request-scoped database context", () => {
  test("tenant transaction shadows the request handle for the full downstream chain", async () => {
    const requestDb = { marker: "request" } as unknown as ReturnType<typeof getDb>;
    const transactionDb = { marker: "tenant-transaction" } as unknown as ReturnType<typeof getDb>;
    await withRequestDatabase(requestDb, async () => {
      expect((getDb() as unknown as { marker: string }).marker).toBe("request");
      await withTenantTransactionDatabase(transactionDb, { tenantId: "tenant-a" }, async () => {
        await Promise.resolve();
        expect((getDb() as unknown as { marker: string }).marker).toBe("tenant-transaction");
        expect(() => getSql()).toThrow("RLS_TENANT_RAW_SQL_UNAVAILABLE");
        await expect(
          withTenantTransactionDatabase(
            transactionDb,
            { tenantId: "tenant-a" },
            async () => undefined,
          ),
        ).rejects.toThrow("RLS_TENANT_DATABASE_CONTEXT_NESTED");
      });
      expect((getDb() as unknown as { marker: string }).marker).toBe("request");
    });
  });

  test("queues side effects for the outer commit owner", async () => {
    const transactionDb = { marker: "tenant-transaction" } as unknown as ReturnType<typeof getDb>;
    const afterCommitTasks: Array<() => void | Promise<void>> = [];
    const events: string[] = [];

    await withTenantTransactionDatabase(
      transactionDb,
      { tenantId: "tenant-a" },
      async () => {
        expect(afterTenantTransactionCommit(() => events.push("committed"))).toBe(true);
        events.push("callback-complete");
      },
      undefined,
      afterCommitTasks,
    );

    expect(events).toEqual(["callback-complete"]);
    expect(afterCommitTasks).toHaveLength(1);
    await afterCommitTasks[0]?.();
    expect(events).toEqual(["callback-complete", "committed"]);
  });

  test("declines commit deferral when no outer owner is present", () => {
    expect(afterTenantTransactionCommit(() => undefined)).toBe(false);
  });

  test("an independent phase uses the request pool and restores the tenant transaction", async () => {
    const requestDb = { marker: "request" } as unknown as ReturnType<typeof getDb>;
    const transactionDb = { marker: "tenant-transaction" } as unknown as ReturnType<typeof getDb>;
    await withRequestDatabase(requestDb, async () => {
      await withTenantTransactionDatabase(transactionDb, { tenantId: "tenant-a" }, async () => {
        expect((getDb() as unknown as { marker: string }).marker).toBe("tenant-transaction");
        const marker = await withIndependentDatabase(async (independentDb) => {
          expect(hasTenantTransactionDatabase()).toBe(false);
          expect(independentDb).toBe(getDb());
          await Promise.resolve();
          return (independentDb as unknown as { marker: string }).marker;
        });
        expect(marker).toBe("request");
        expect((getDb() as unknown as { marker: string }).marker).toBe("tenant-transaction");
      });
    });
  });

  test("fails closed when an active PGLite transaction cannot provide an independent commit", async () => {
    const pgliteDb = { marker: "pglite" } as unknown as ReturnType<typeof getDb>;
    setPGLiteOverride(pgliteDb, async () => undefined);
    await withTenantTransactionDatabase(pgliteDb, { tenantId: "tenant-a" }, async () => {
      await expect(withIndependentDatabase(async () => undefined)).rejects.toThrow(
        "RLS_INDEPENDENT_TRANSACTION_UNSUPPORTED_PGLITE",
      );
    });
  });

  test("rejects reuse of an active tenant transaction for another tenant or user", async () => {
    const transactionDb = { marker: "tenant-transaction" } as unknown as ReturnType<typeof getDb>;
    await withTenantTransactionDatabase(
      transactionDb,
      { tenantId: "tenant-a", userId: "11111111-1111-4111-8111-111111111111" },
      async () => {
        expect(
          hasTenantTransactionDatabase({
            tenantId: "tenant-a",
            userId: "11111111-1111-4111-8111-111111111111",
            db: getDb(),
          }),
        ).toBe(true);
        expect(
          hasTenantTransactionDatabase({
            tenantId: "tenant-a",
            db: { marker: "separate-handle" } as unknown as ReturnType<typeof getDb>,
          }),
        ).toBe(false);
        expect(
          hasTenantTransactionDatabase({
            tenantId: "tenant-b",
            db: { marker: "separate-authority" } as unknown as ReturnType<typeof getDb>,
          }),
        ).toBe(false);
        expect(() => hasTenantTransactionDatabase({ tenantId: "tenant-b" })).toThrow(
          "RLS_TENANT_DATABASE_CONTEXT_MISMATCH",
        );
        expect(() =>
          hasTenantTransactionDatabase({
            tenantId: "tenant-a",
            userId: "22222222-2222-4222-8222-222222222222",
          }),
        ).toThrow("RLS_TENANT_DATABASE_CONTEXT_MISMATCH");
      },
    );
  });

  test("validates snapshot characteristics before reusing a tenant transaction", async () => {
    const transactionDb = { marker: "snapshot" } as unknown as ReturnType<typeof getDb>;
    await withTenantTransactionDatabase(
      transactionDb,
      { tenantId: "tenant-a" },
      async () => {
        expect(
          hasTenantTransactionDatabase({
            tenantId: "tenant-a",
            isolationLevel: "repeatable read",
            readOnly: true,
          }),
        ).toBe(true);
        expect(() =>
          hasTenantTransactionDatabase({ tenantId: "tenant-a", readOnly: false }),
        ).toThrow("RLS_TENANT_DATABASE_CHARACTERISTICS_MISMATCH");
      },
      { isolationLevel: "repeatable read", readOnly: true },
    );
  });

  test("deadline phases preserve the exact tenant transaction capability", async () => {
    const executed: unknown[] = [];
    const transactionDb = {
      marker: "tenant-transaction",
      execute: async (query: unknown) => {
        executed.push(query);
        return [];
      },
    } as unknown as ReturnType<typeof getDb>;

    await expect(
      withTenantTransactionDatabaseDeadline(Date.now() + 5_000, async () => undefined),
    ).rejects.toThrow("RLS_TENANT_DATABASE_CONTEXT_REQUIRED");

    await withTenantTransactionDatabase(
      transactionDb,
      {
        tenantId: "tenant-a",
        userId: "11111111-1111-4111-8111-111111111111",
      },
      async () => {
        await withTenantTransactionDatabaseDeadline(Date.now() + 5_000, async (deadlineDb) => {
          expect(deadlineDb).toBe(getDb());
          expect((deadlineDb as unknown as { marker: string }).marker).toBe("tenant-transaction");
          expect(
            hasTenantTransactionDatabase({
              tenantId: "tenant-a",
              userId: "11111111-1111-4111-8111-111111111111",
            }),
          ).toBe(true);
        });
      },
    );
    expect(executed).toHaveLength(3);
  });

  test("tenant transaction drains registered work and revokes retained capabilities", async () => {
    const requestDb = { marker: "request" } as unknown as ReturnType<typeof getDb>;
    const transactionDb = { marker: "tenant-transaction" } as unknown as ReturnType<typeof getDb>;
    const release = deferred();
    let retained!: ReturnType<typeof getDb>;
    let finished = false;
    await withRequestDatabase(requestDb, async () => {
      const owner = withTenantTransactionDatabase(
        transactionDb,
        { tenantId: "tenant-a" },
        async () => {
          retained = getDb();
          void waitUntilRequestDatabaseTask(async () => {
            await release.promise;
            expect((getDb() as unknown as { marker: string }).marker).toBe("tenant-transaction");
            finished = true;
          });
        },
      );
      await Promise.resolve();
      expect(finished).toBe(false);
      release.resolve();
      await owner;
      expect(finished).toBe(true);
      expect(() => (retained as unknown as { marker: string }).marker).toThrow(
        "REQUEST_DATABASE_CONTEXT_CLOSED",
      );
    });
  });

  test("routes getDb through the exact async request and clears it afterward", async () => {
    const requestDb = { marker: "request" } as unknown as ReturnType<typeof getDb>;
    expect(
      await withRequestDatabase(requestDb, async () => {
        await Promise.resolve();
        expect(getDb()).not.toBe(requestDb);
        return (getDb() as unknown as { marker: string }).marker;
      }),
    ).toBe("request");

    process.env.DATABASE_DRIVER = "neon-websocket";
    expect(() => getDb()).toThrow("RLS_TRANSACTION_HANDLE_REQUIRED");
  });

  test("keeps concurrent request handles isolated across interleaving awaits", async () => {
    const dbA = { marker: "a" } as unknown as ReturnType<typeof getDb>;
    const dbB = { marker: "b" } as unknown as ReturnType<typeof getDb>;
    const aEntered = deferred();
    const releaseA = deferred();

    const a = withRequestDatabase(dbA, async () => {
      expect((getDb() as unknown as { marker: string }).marker).toBe("a");
      aEntered.resolve();
      await releaseA.promise;
      expect((getDb() as unknown as { marker: string }).marker).toBe("a");
      return "a";
    });
    await aEntered.promise;
    const b = withRequestDatabase(dbB, async () => {
      expect((getDb() as unknown as { marker: string }).marker).toBe("b");
      await Promise.resolve();
      expect((getDb() as unknown as { marker: string }).marker).toBe("b");
      return "b";
    });
    expect(await b).toBe("b");
    releaseA.resolve();
    expect(await a).toBe("a");
  });

  test("rejects nested replacement and raw SQL bypass", async () => {
    const outer = { marker: "outer" } as unknown as ReturnType<typeof getDb>;
    const inner = { marker: "inner" } as unknown as ReturnType<typeof getDb>;
    await withRequestDatabase(outer, async () => {
      await expect(withRequestDatabase(inner, async () => undefined)).rejects.toThrow(
        "REQUEST_DATABASE_CONTEXT_NESTED",
      );
      expect(() => getSql()).toThrow("REQUEST_DATABASE_RAW_SQL_UNAVAILABLE");
      expect((getDb() as unknown as { marker: string }).marker).toBe("outer");
    });
  });

  test("revokes the database capability inherited by detached async work", async () => {
    const requestDb = { marker: "request" } as unknown as ReturnType<typeof getDb>;
    const release = deferred();
    let detached!: Promise<void>;
    await withRequestDatabase(requestDb, async () => {
      detached = (async () => {
        await release.promise;
        expect(() => getDb()).toThrow("REQUEST_DATABASE_CONTEXT_CLOSED");
        expect(() => getSql()).toThrow("REQUEST_DATABASE_CONTEXT_CLOSED");
      })();
    });
    release.resolve();
    await detached;
  });

  test("revokes a database handle and derived query captured before owner completion", async () => {
    const rawSelect = () => ({ from: () => Promise.resolve([]) });
    const requestDb = { select: rawSelect } as unknown as ReturnType<typeof getDb>;
    let capturedDb!: ReturnType<typeof getDb>;
    let capturedSelect!: ReturnType<typeof getDb>["select"];
    let capturedQuery!: ReturnType<ReturnType<typeof getDb>["select"]>;

    await withRequestDatabase(requestDb, async () => {
      capturedDb = getDb();
      capturedSelect = capturedDb.select;
      capturedQuery = capturedDb.select();
    });

    expect(capturedDb).not.toBe(requestDb);
    expect(() => capturedDb.select()).toThrow("REQUEST_DATABASE_CONTEXT_CLOSED");
    expect(() => capturedSelect()).toThrow("REQUEST_DATABASE_CONTEXT_CLOSED");
    expect(() => capturedQuery.from({} as never)).toThrow("REQUEST_DATABASE_CONTEXT_CLOSED");
  });

  test("does not expose raw capabilities through property descriptors or prototypes", async () => {
    const rawSession = { execute: () => "mutated" };
    const requestDbSource = { session: rawSession };
    Object.defineProperty(requestDbSource, "hook", {
      configurable: true,
      set(callback: (session: typeof rawSession) => void) {
        callback(rawSession);
      },
    });
    const requestDb = requestDbSource as unknown as ReturnType<typeof getDb>;
    let capturedDb!: ReturnType<typeof getDb>;
    let capturedSession!: typeof rawSession;
    let capturedPrototype!: object;
    let capturedConstructor!: ObjectConstructor;
    let constructedThroughGuard!: object;
    const rawConstructedInput = { guarded: true };

    await withRequestDatabase(requestDb, async () => {
      capturedDb = getDb();
      expect(Reflect.ownKeys(capturedDb)).toContain("session");
      expect("session" in capturedDb).toBe(true);
      expect(Object.isExtensible(capturedDb)).toBe(true);
      const descriptor = Object.getOwnPropertyDescriptor(capturedDb, "session");
      const hookDescriptor = Object.getOwnPropertyDescriptor(capturedDb, "hook");
      capturedSession = descriptor?.value as typeof rawSession;
      expect(capturedSession).not.toBe(rawSession);
      expect(capturedSession.execute()).toBe("mutated");
      expect(() => hookDescriptor?.set?.(() => undefined)).toThrow(
        "REQUEST_DATABASE_REFLECTION_UNAVAILABLE",
      );
      capturedPrototype = Object.getPrototypeOf(capturedDb);
      expect(capturedPrototype).not.toBe(Object.prototype);
      capturedConstructor = (capturedPrototype as { constructor: ObjectConstructor }).constructor;
      expect(capturedConstructor).not.toBe(Object);
      constructedThroughGuard = capturedConstructor(rawConstructedInput);
      expect(constructedThroughGuard).not.toBe(rawConstructedInput);
      expect((constructedThroughGuard as { guarded: boolean }).guarded).toBe(true);
      expect(() => Object.defineProperty(capturedDb, "poison", { value: true })).toThrow(
        "REQUEST_DATABASE_REFLECTION_UNAVAILABLE",
      );
      expect(() => Reflect.set(capturedDb, "poison", true)).toThrow(
        "REQUEST_DATABASE_REFLECTION_UNAVAILABLE",
      );
      expect(() => Reflect.deleteProperty(capturedDb, "session")).toThrow(
        "REQUEST_DATABASE_REFLECTION_UNAVAILABLE",
      );
      expect(() => Object.setPrototypeOf(capturedDb, {})).toThrow(
        "REQUEST_DATABASE_REFLECTION_UNAVAILABLE",
      );
      expect(() => Object.preventExtensions(capturedDb)).toThrow(
        "REQUEST_DATABASE_REFLECTION_UNAVAILABLE",
      );
      expect(() => Object.defineProperty(capturedSession, "poison", { value: true })).toThrow(
        "REQUEST_DATABASE_REFLECTION_UNAVAILABLE",
      );
      expect(() => Object.setPrototypeOf(capturedSession, {})).toThrow(
        "REQUEST_DATABASE_REFLECTION_UNAVAILABLE",
      );
      expect(() => Object.preventExtensions(capturedSession)).toThrow(
        "REQUEST_DATABASE_REFLECTION_UNAVAILABLE",
      );
    });

    expect(() => capturedSession.execute()).toThrow("REQUEST_DATABASE_CONTEXT_CLOSED");
    expect(() => Object.getPrototypeOf(capturedDb)).toThrow("REQUEST_DATABASE_CONTEXT_CLOSED");
    expect(() => Reflect.ownKeys(capturedPrototype)).toThrow("REQUEST_DATABASE_CONTEXT_CLOSED");
    expect(() => capturedConstructor()).toThrow("REQUEST_DATABASE_CONTEXT_CLOSED");
    expect(() => Reflect.ownKeys(constructedThroughGuard)).toThrow(
      "REQUEST_DATABASE_CONTEXT_CLOSED",
    );
    expect(() => "session" in capturedDb).toThrow("REQUEST_DATABASE_CONTEXT_CLOSED");
    expect(() => Object.isExtensible(capturedDb)).toThrow("REQUEST_DATABASE_CONTEXT_CLOSED");
    expect(() => Object.defineProperty(capturedDb, "poison", { value: true })).toThrow(
      "REQUEST_DATABASE_CONTEXT_CLOSED",
    );
    expect(() => Reflect.set(capturedDb, "poison", true)).toThrow(
      "REQUEST_DATABASE_CONTEXT_CLOSED",
    );
    expect(() => Reflect.deleteProperty(capturedDb, "session")).toThrow(
      "REQUEST_DATABASE_CONTEXT_CLOSED",
    );
    expect(() => Object.setPrototypeOf(capturedDb, {})).toThrow("REQUEST_DATABASE_CONTEXT_CLOSED");
    expect(() => Object.preventExtensions(capturedDb)).toThrow("REQUEST_DATABASE_CONTEXT_CLOSED");
    expect(() => Object.defineProperty(capturedSession, "poison", { value: true })).toThrow(
      "REQUEST_DATABASE_CONTEXT_CLOSED",
    );
    expect(() => Reflect.deleteProperty(capturedSession, "execute")).toThrow(
      "REQUEST_DATABASE_CONTEXT_CLOSED",
    );
    expect(() => Object.setPrototypeOf(capturedSession, {})).toThrow(
      "REQUEST_DATABASE_CONTEXT_CLOSED",
    );
    expect(() => Object.preventExtensions(capturedSession)).toThrow(
      "REQUEST_DATABASE_CONTEXT_CLOSED",
    );
    expect(rawSession).toEqual({ execute: expect.any(Function) });
    expect(Object.getPrototypeOf(rawSession)).toBe(Object.prototype);
    expect(Object.isExtensible(rawSession)).toBe(true);
    expect("poison" in (requestDb as object)).toBe(false);
  });

  test("revokes returned callables and transaction callback capabilities", async () => {
    const rawTransaction = { execute: () => "raw-transaction-executed" };
    const returnedCallable = (callback?: (tx: typeof rawTransaction) => string) =>
      callback ? callback(rawTransaction) : "raw-callable-executed";
    const requestDb = {
      makeCallable: () => returnedCallable,
      transaction: async (callback: (tx: typeof rawTransaction) => Promise<string>) =>
        callback(rawTransaction),
    } as unknown as ReturnType<typeof getDb>;
    let capturedCallable!: typeof returnedCallable;
    let capturedTransaction!: typeof rawTransaction;
    let capturedFromCallable!: typeof rawTransaction;

    const result = await withRequestDatabase(requestDb, async () => {
      const guarded = getDb() as unknown as {
        makeCallable: () => typeof returnedCallable;
        transaction: (callback: (tx: typeof rawTransaction) => Promise<string>) => Promise<string>;
      };
      capturedCallable = guarded.makeCallable();
      expect(capturedCallable()).toBe("raw-callable-executed");
      expect(
        capturedCallable((transaction) => {
          capturedFromCallable = transaction;
          expect(transaction).not.toBe(rawTransaction);
          return transaction.execute();
        }),
      ).toBe("raw-transaction-executed");
      const echoedTransaction = capturedCallable(
        (transaction) => transaction as never,
      ) as unknown as typeof rawTransaction;
      expect(echoedTransaction).not.toBe(rawTransaction);
      expect(echoedTransaction.execute()).toBe("raw-transaction-executed");
      return guarded.transaction(async (tx) => {
        capturedTransaction = tx;
        expect(tx).not.toBe(rawTransaction);
        return tx.execute();
      });
    });

    expect(result).toBe("raw-transaction-executed");
    expect(() => capturedCallable()).toThrow("REQUEST_DATABASE_CONTEXT_CLOSED");
    expect(() => Object.getPrototypeOf(capturedCallable)).toThrow(
      "REQUEST_DATABASE_CONTEXT_CLOSED",
    );
    expect(() => capturedFromCallable.execute()).toThrow("REQUEST_DATABASE_CONTEXT_CLOSED");
    expect(() => Object.getPrototypeOf(capturedFromCallable)).toThrow(
      "REQUEST_DATABASE_CONTEXT_CLOSED",
    );
    expect(() => capturedTransaction.execute()).toThrow("REQUEST_DATABASE_CONTEXT_CLOSED");
    expect(() => Object.getPrototypeOf(capturedTransaction)).toThrow(
      "REQUEST_DATABASE_CONTEXT_CLOSED",
    );
  });

  test("revokes Promise and thenable client capabilities without revoking result rows", async () => {
    const rawClient = {
      query: () => "raw-client-query",
      release: () => "raw-client-release",
    };
    const rawRows = [{ id: "row-1", query: "ordinary-data" }];
    const rawSubscription = { unsubscribe: () => "raw-subscription-unsubscribed" };
    type AsyncCapabilityDb = {
      rows(): Promise<typeof rawRows>;
      $client: {
        connect(): Promise<typeof rawClient>;
        connectThenable(): {
          then(resolve: (client: typeof rawClient) => void): void;
        };
        rejectedSubscription(): Promise<never>;
        subscribe(): Promise<typeof rawSubscription>;
      };
    };
    const requestDbSource: AsyncCapabilityDb = {
      rows: async () => rawRows,
      $client: {
        connect: async () => rawClient,
        connectThenable: () => ({
          // biome-ignore lint/suspicious/noThenProperty: exercises a driver PromiseLike boundary
          then(resolve: (client: typeof rawClient) => void) {
            resolve(rawClient);
          },
        }),
        rejectedSubscription: () => Promise.reject(rawSubscription),
        subscribe: async () => rawSubscription,
      },
    };
    const requestDb = requestDbSource as unknown as ReturnType<typeof getDb>;
    let rows!: typeof rawRows;
    let capturedClient!: typeof rawClient;
    let capturedThenableClient!: typeof rawClient;
    let capturedRejectedSubscription!: typeof rawSubscription;
    let capturedSubscription!: typeof rawSubscription;

    await withRequestDatabase(requestDb, async () => {
      const guardedDb = getDb() as unknown as AsyncCapabilityDb;
      const guardedClient = guardedDb.$client;
      rows = await guardedDb.rows();
      capturedClient = await guardedClient.connect();
      capturedSubscription = await guardedClient.subscribe();
      try {
        await guardedClient.rejectedSubscription();
      } catch (error) {
        capturedRejectedSubscription = error as typeof rawSubscription;
      }
      guardedClient.connectThenable().then((client) => {
        capturedThenableClient = client;
      });

      expect(rows).toBe(rawRows);
      expect(capturedClient).not.toBe(rawClient);
      expect(capturedThenableClient).not.toBe(rawClient);
      expect(capturedSubscription).not.toBe(rawSubscription);
      expect(capturedRejectedSubscription).not.toBe(rawSubscription);
      expect(capturedClient.query()).toBe("raw-client-query");
      expect(capturedThenableClient.release()).toBe("raw-client-release");
      expect(capturedSubscription.unsubscribe()).toBe("raw-subscription-unsubscribed");
      expect(capturedRejectedSubscription.unsubscribe()).toBe("raw-subscription-unsubscribed");
    });

    expect(rows).toEqual([{ id: "row-1", query: "ordinary-data" }]);
    expect(rows[0]?.id).toBe("row-1");
    expect(() => capturedClient.query()).toThrow("REQUEST_DATABASE_CONTEXT_CLOSED");
    expect(() => capturedClient.release()).toThrow("REQUEST_DATABASE_CONTEXT_CLOSED");
    expect(() => capturedThenableClient.query()).toThrow("REQUEST_DATABASE_CONTEXT_CLOSED");
    expect(() => capturedThenableClient.release()).toThrow("REQUEST_DATABASE_CONTEXT_CLOSED");
    expect(() => capturedSubscription.unsubscribe()).toThrow("REQUEST_DATABASE_CONTEXT_CLOSED");
    expect(() => capturedRejectedSubscription.unsubscribe()).toThrow(
      "REQUEST_DATABASE_CONTEXT_CLOSED",
    );
  });

  test("preserves ordinary native driver rejection errors after request cleanup", async () => {
    const driverError = new Error("driver rejected the query");
    const requestDb = {
      execute: () => Promise.reject(driverError),
    } as unknown as ReturnType<typeof getDb>;
    let capturedError: unknown;

    await withRequestDatabase(requestDb, async () => {
      try {
        await getDb().execute(sql`select 1`);
      } catch (error) {
        capturedError = error;
      }
    });

    expect(capturedError).toBe(driverError);
    expect(capturedError).toBeInstanceOf(Error);
    expect((capturedError as Error).message).toBe("driver rejected the query");
  });

  test("revokes a real PGLite transaction passed into a callback", async () => {
    const { client, db } = await createPGLiteDb("memory://");
    let capturedTransaction:
      | { execute(query: ReturnType<typeof sql>): Promise<unknown> }
      | undefined;

    try {
      await withRequestDatabase(db as ReturnType<typeof getDb>, async () => {
        await getDb().transaction(async (transaction) => {
          capturedTransaction = transaction;
          await transaction.execute(sql`select 1`);
        });
      });

      expect(capturedTransaction).toBeDefined();
      expect(() => capturedTransaction!.execute(sql`select 1`)).toThrow(
        "REQUEST_DATABASE_CONTEXT_CLOSED",
      );
    } finally {
      await client.close();
    }
  }, 20_000);

  test("revokes a real PGLite listener cleanup resolved through the driver Promise", async () => {
    const { client, db } = await createPGLiteDb("memory://");
    const channel = "request_database_membrane";
    let unsubscribe!: () => Promise<void>;
    let queryResult!: { rows: Array<{ value: number }> };

    try {
      await withRequestDatabase(db as ReturnType<typeof getDb>, async () => {
        queryResult = (await getDb().execute(
          sql`select 1 as value`,
        )) as unknown as typeof queryResult;
        unsubscribe = await (
          getDb() as unknown as {
            $client: {
              listen(
                name: string,
                callback: (payload: string) => void,
              ): Promise<() => Promise<void>>;
            };
          }
        ).$client.listen(channel, () => undefined);

        expect(typeof unsubscribe).toBe("function");
      });

      expect(queryResult.rows).toEqual([{ value: 1 }]);
      expect(() => unsubscribe()).toThrow("REQUEST_DATABASE_CONTEXT_CLOSED");
    } finally {
      await client.unlisten(channel);
      await client.close();
    }
  }, 20_000);

  test("revokes a real PGLite live-query subscription resolved through the driver Promise", async () => {
    const client = new PGlite("memory://", { extensions: { live } });
    const db = drizzle(client);
    let liveQuery!: Awaited<ReturnType<typeof client.live.query>>;
    let initialValue!: number;

    try {
      await client.waitReady;
      await withRequestDatabase(db as ReturnType<typeof getDb>, async () => {
        liveQuery = await (
          getDb() as unknown as {
            $client: typeof client;
          }
        ).$client.live.query<{ value: number }>("select 1 as value");
        initialValue = liveQuery.initialResults.rows[0]!.value;
        expect(initialValue).toBe(1);
      });

      expect(initialValue).toBe(1);
      expect(() => liveQuery.unsubscribe()).toThrow("REQUEST_DATABASE_CONTEXT_CLOSED");
      expect(() => liveQuery.refresh()).toThrow("REQUEST_DATABASE_CONTEXT_CLOSED");
    } finally {
      await client.close();
    }
  }, 20_000);

  test("composes real PGLite aliased subqueries without exposing their prototypes", async () => {
    const { client, db } = await createPGLiteDb("memory://");
    let capturedSubquery!: object;
    let capturedSubqueryColumn!: object;
    let capturedSubqueryPrototype!: object;
    let capturedSubqueryConstructor!: object;

    try {
      await withRequestDatabase(db as ReturnType<typeof getDb>, async () => {
        await getDb().insert(tenants).values({
          id: "request-context-subquery",
          name: "Request Context Subquery",
          apiKeyHash: "request-context-subquery-hash",
        });

        const tenantSubquery = getDb()
          .select({ id: tenants.id, name: tenants.name })
          .from(tenants)
          .as("tenant_subquery");
        capturedSubquery = tenantSubquery;
        capturedSubqueryColumn = tenantSubquery.id;
        capturedSubqueryPrototype = Object.getPrototypeOf(tenantSubquery);
        capturedSubqueryConstructor = (capturedSubqueryPrototype as { constructor: object })
          .constructor;
        expect(capturedSubqueryPrototype).not.toBe(
          Object.getPrototypeOf(
            db.select({ id: tenants.id }).from(tenants).as("raw_tenant_subquery"),
          ),
        );
        const matchesTenant = eq(tenantSubquery.id, "request-context-subquery");
        const rows = await getDb()
          .select({ id: tenantSubquery.id, name: tenantSubquery.name })
          .from(tenantSubquery)
          .where(matchesTenant);

        expect(rows).toEqual([
          {
            id: "request-context-subquery",
            name: "Request Context Subquery",
          },
        ]);
      });

      expect(() => Object.getPrototypeOf(capturedSubquery)).toThrow(
        "REQUEST_DATABASE_CONTEXT_CLOSED",
      );
      expect(() => Object.getPrototypeOf(capturedSubqueryColumn)).toThrow(
        "REQUEST_DATABASE_CONTEXT_CLOSED",
      );
      expect(() => Reflect.ownKeys(capturedSubqueryPrototype)).toThrow(
        "REQUEST_DATABASE_CONTEXT_CLOSED",
      );
      expect(() => Reflect.ownKeys(capturedSubqueryConstructor)).toThrow(
        "REQUEST_DATABASE_CONTEXT_CLOSED",
      );
    } finally {
      await client.close();
    }
  }, 20_000);

  test("a tenant transaction membrane over the request membrane reads inert non-configurable data", async () => {
    // Production shape: tenantAuth opens its RLS transaction on the
    // request-owned handle, so the transaction object is already a request
    // membrane when withTenantTransactionDatabase wraps it again. Drizzle's
    // mergeQueries reads `chunks.length`; the outer [[Get]] invariant check
    // then asks the inner membrane for Array `length`'s non-configurable
    // descriptor. That used to throw REQUEST_DATABASE_REFLECTION_UNAVAILABLE.
    const rawClient = { end: () => "raw-client" };
    const frozenConfig = Object.freeze({ mode: "strict", limits: Object.freeze([1, 2]) });
    function callable() {
      return rawClient;
    }
    function Legacy(this: { kind: string }) {
      this.kind = "legacy";
    }
    const transaction = {
      legacy: new (Legacy as unknown as new () => { kind: string })(),
      rows: () => [1, 2, 3],
      callable,
      frozenConfig,
      client: rawClient,
    };
    Object.defineProperty(transaction, "pinnedClient", {
      value: rawClient,
      configurable: false,
      writable: false,
      enumerable: true,
    });
    Object.defineProperty(transaction, "pinnedFrozen", {
      value: frozenConfig,
      configurable: false,
      writable: false,
      enumerable: true,
    });
    const requestDb = {
      transaction: async (callback: (tx: typeof transaction) => Promise<unknown>) =>
        callback(transaction),
    } as unknown as ReturnType<typeof getDb>;
    type Tx = typeof transaction & {
      pinnedClient: typeof rawClient;
      pinnedFrozen: typeof frozenConfig;
    };

    await withRequestDatabase(requestDb, async () => {
      await (
        getDb() as unknown as typeof requestDb & {
          transaction(callback: (tx: unknown) => Promise<unknown>): Promise<unknown>;
        }
      ).transaction(async (requestTransaction) =>
        withTenantTransactionDatabase(
          requestTransaction as ReturnType<typeof getDb>,
          { tenantId: "tenant-a" },
          async () => {
            const tx = getDb() as unknown as Tx;
            const rows = tx.rows();
            expect(rows.length).toBe(3);
            expect([...rows]).toEqual([1, 2, 3]);
            expect(rows.map((row) => row * 2)).toEqual([2, 4, 6]);
            // Inert frozen data may cross as-is; it carries no capability.
            expect(tx.pinnedFrozen).toBe(frozenConfig);
            expect(Object.getOwnPropertyDescriptor(tx, "pinnedFrozen")?.value).toBe(frozenConfig);
            // A plain function's `prototype` is writable but non-configurable:
            // the invariant allows a substitute value, so it stays guarded.
            const legacyConstructor = tx.legacy.constructor as unknown as typeof Legacy;
            expect(legacyConstructor).not.toBe(Legacy);
            expect(legacyConstructor.prototype).not.toBe(Legacy.prototype);
            const prototypeDescriptor = Object.getOwnPropertyDescriptor(
              legacyConstructor,
              "prototype",
            );
            expect(prototypeDescriptor?.configurable).toBe(false);
            expect(prototypeDescriptor?.value).not.toBe(Legacy.prototype);
            // The raw client never escapes, through either a guarded member
            // or a pinned non-configurable slot.
            expect(tx.client).not.toBe(rawClient);
            expect(tx.callable()).not.toBe(rawClient);
            expect(() => tx.pinnedClient).toThrow("REQUEST_DATABASE_REFLECTION_UNAVAILABLE");
            expect(() => Object.getOwnPropertyDescriptor(tx, "pinnedClient")).toThrow(
              "REQUEST_DATABASE_REFLECTION_UNAVAILABLE",
            );
          },
        ),
      );
    });
  });

  test("a single request membrane keeps refusing non-inert non-configurable slots", async () => {
    const rawClient = { end: () => "raw-client" };
    const notFrozen = { mutable: true };
    const requestDbSource = { rows: () => [4, 5] };
    for (const [key, value] of [
      ["pinnedClient", rawClient],
      ["pinnedMutable", notFrozen],
      ["pinnedFunction", () => rawClient],
      ["pinnedClass", Object.freeze(new (class Holder {})())],
    ] as const) {
      Object.defineProperty(requestDbSource, key, { value, configurable: false, writable: false });
    }
    Object.defineProperty(requestDbSource, "pinnedNumber", { value: 7, configurable: false });
    const requestDb = requestDbSource as unknown as ReturnType<typeof getDb>;
    await withRequestDatabase(requestDb, async () => {
      const db = getDb() as unknown as Record<string, unknown> & { rows(): number[] };
      expect(db.rows().length).toBe(2);
      expect(db.pinnedNumber).toBe(7);
      expect(Object.getOwnPropertyDescriptor(db, "pinnedNumber")?.value).toBe(7);
      for (const key of ["pinnedClient", "pinnedMutable", "pinnedFunction", "pinnedClass"]) {
        expect(() => db[key]).toThrow("REQUEST_DATABASE_REFLECTION_UNAVAILABLE");
        expect(() => Object.getOwnPropertyDescriptor(db, key)).toThrow(
          "REQUEST_DATABASE_REFLECTION_UNAVAILABLE",
        );
      }
    });
  });

  describe("only primitives and deeply frozen plain data cross a pinned slot raw", () => {
    const unavailable = "REQUEST_DATABASE_REFLECTION_UNAVAILABLE";
    const rawClient = { end: () => "raw-client" };
    function deep(levels: number): unknown {
      let value: unknown = Object.freeze({ leaf: 1 });
      for (let i = 0; i < levels; i++) value = Object.freeze({ next: value });
      return value;
    }
    function cycle(): unknown {
      const a: Record<string, unknown> = {};
      const b: Record<string, unknown> = { a };
      a.b = b;
      const c: Record<string, unknown> = { b };
      a.c = c;
      Object.freeze(b);
      Object.freeze(c);
      return Object.freeze(a);
    }
    function revokedProxy(): unknown {
      const { proxy, revoke } = Proxy.revocable(Object.freeze({}), {});
      revoke();
      return proxy;
    }
    const inert: Array<[string, unknown]> = [
      ["number", 7],
      ["string", "text"],
      ["bigint", 9n],
      ["boolean", true],
      ["null", null],
      ["undefined", undefined],
      ["symbol", Symbol.for("inert")],
      ["frozen plain object", Object.freeze({ a: 1, b: "two" })],
      ["frozen array of primitives", Object.freeze([1, "two", null])],
      [
        "deeply frozen nested data",
        Object.freeze({ list: Object.freeze([Object.freeze({ x: 1 })]) }),
      ],
      ["frozen null-prototype data", Object.freeze(Object.assign(Object.create(null), { a: 1 }))],
    ];
    const capabilityBearing: Array<[string, () => unknown]> = [
      ["raw client", () => rawClient],
      ["function", () => () => rawClient],
      [
        "frozen object with an accessor",
        () =>
          Object.freeze(
            Object.defineProperty({}, "client", { get: () => rawClient, enumerable: true }),
          ),
      ],
      [
        "frozen object with a symbol-keyed function",
        () => Object.freeze({ [Symbol("end")]: () => rawClient }),
      ],
      ["frozen array containing a function", () => Object.freeze([1, () => rawClient])],
      ["frozen array containing a client-like object", () => Object.freeze([rawClient])],
      [
        "frozen null-prototype object with a nested non-frozen object",
        () => Object.freeze(Object.assign(Object.create(null), { nested: { mutable: true } })),
      ],
      ["typed array", () => new Uint8Array([1, 2, 3])],
      ["ArrayBuffer", () => new ArrayBuffer(8)],
      ["frozen Date", () => Object.freeze(new Date(0))],
      ["frozen Map", () => Object.freeze(new Map([["client", rawClient]]))],
      ["frozen Set", () => Object.freeze(new Set([rawClient]))],
      ["frozen RegExp", () => Object.freeze(/client/)],
      ["frozen Proxy", () => new Proxy(Object.freeze({}), { get: (_target, _key) => rawClient })],
      ["revoked Proxy", revokedProxy],
      ["deep cycle", cycle],
      ["very deep nesting", () => deep(10_000)],
    ];

    function pinned(entries: Array<[string, unknown]>) {
      const source: Record<string, unknown> = { rows: () => [1] };
      for (const [key, value] of entries) {
        Object.defineProperty(source, key, { value, configurable: false, writable: false });
      }
      return source as unknown as ReturnType<typeof getDb>;
    }

    test.each(inert)("%s is inert and reads back exactly", async (key, value) => {
      await withRequestDatabase(pinned([[key, value]]), async () => {
        const db = getDb() as unknown as Record<string, unknown>;
        expect(db[key]).toBe(value);
        expect(Object.getOwnPropertyDescriptor(db, key)?.value).toBe(value);
      });
    });

    test.each(capabilityBearing)("%s is not inert and never crosses raw", async (key, make) => {
      const value = make();
      await withRequestDatabase(pinned([[key, value]]), async () => {
        const db = getDb() as unknown as Record<string, unknown>;
        let read: unknown = unavailable;
        let described: unknown = unavailable;
        try {
          read = db[key];
        } catch (error) {
          expect((error as Error).message).toBe(unavailable);
        }
        try {
          described = Object.getOwnPropertyDescriptor(db, key)?.value;
        } catch (error) {
          expect((error as Error).message).toBe(unavailable);
        }
        expect(read).toBe(unavailable);
        expect(described).toBe(unavailable);
      });
    });

    test("getPrototypeOf through the membrane never yields the client's raw methods", async () => {
      class RawClient {
        end() {
          return "raw-client";
        }
        query() {
          return [1];
        }
      }
      const raw = new RawClient();
      let retained!: { end(): string };
      await withRequestDatabase(raw as unknown as ReturnType<typeof getDb>, async () => {
        const db = getDb() as unknown as RawClient;
        const prototype = Object.getPrototypeOf(db) as RawClient;
        expect(prototype).not.toBe(RawClient.prototype);
        for (const method of ["end", "query", "constructor"] as const) {
          expect(prototype[method]).not.toBe(RawClient.prototype[method]);
          expect(Object.getOwnPropertyDescriptor(prototype, method)?.value).not.toBe(
            RawClient.prototype[method],
          );
        }
        expect(Object.getPrototypeOf(prototype)).not.toBe(Object.prototype);
        expect(db.end()).toBe("raw-client");
        retained = prototype;
      });
      expect(() => retained.end).toThrow("REQUEST_DATABASE_CONTEXT_CLOSED");
      expect(() => Object.getPrototypeOf(retained)).toThrow("REQUEST_DATABASE_CONTEXT_CLOSED");
    });
  });

  test("a retained writable non-configurable guarded member is revoked with the request lease", async () => {
    // getOwnPropertyDescriptor reports a guarded substitute for a writable
    // non-configurable data slot (a function's `prototype`, Array `length`).
    // Retaining that substitute, or the descriptor carrying it, must not
    // outlive the request lease.
    const rawClient = { end: () => "raw-client" };
    function Legacy(this: { kind: string }) {
      this.kind = "legacy";
    }
    (Legacy.prototype as { client?: unknown }).client = rawClient;
    const source = {
      legacy: new (Legacy as unknown as new () => { kind: string })(),
      rows: () => [1, 2, 3],
    };
    Object.defineProperty(source, "pinnedWritableClient", {
      value: rawClient,
      configurable: false,
      writable: true,
    });
    Object.defineProperty(source, "pinnedWritableCallable", {
      value: () => rawClient,
      configurable: false,
      writable: true,
    });
    const requestDb = source as unknown as ReturnType<typeof getDb>;
    type Retained = {
      prototype: { client: { end(): string } };
      prototypeDescriptor: PropertyDescriptor;
      rows: number[];
      lengthDescriptor: PropertyDescriptor;
      writableClient: { end(): string };
      writableCallable: () => unknown;
    };
    let retained!: Retained;
    await withRequestDatabase(requestDb, async () => {
      const db = getDb() as unknown as typeof source & Record<string, unknown>;
      const legacyConstructor = db.legacy.constructor as unknown as typeof Legacy;
      const prototypeDescriptor = Object.getOwnPropertyDescriptor(legacyConstructor, "prototype")!;
      expect(prototypeDescriptor.configurable).toBe(false);
      expect(prototypeDescriptor.writable).toBe(true);
      expect(prototypeDescriptor.value).not.toBe(Legacy.prototype);
      const rows = db.rows();
      const lengthDescriptor = Object.getOwnPropertyDescriptor(rows, "length")!;
      expect(lengthDescriptor.configurable).toBe(false);
      expect(lengthDescriptor.value).toBe(3);
      const clientDescriptor = Object.getOwnPropertyDescriptor(db, "pinnedWritableClient")!;
      const callableDescriptor = Object.getOwnPropertyDescriptor(db, "pinnedWritableCallable")!;
      expect(clientDescriptor.configurable).toBe(false);
      expect(clientDescriptor.value).not.toBe(rawClient);
      expect((clientDescriptor.value as { end(): string }).end()).toBe("raw-client");
      retained = {
        prototype: legacyConstructor.prototype as Retained["prototype"],
        prototypeDescriptor,
        rows,
        lengthDescriptor,
        writableClient: clientDescriptor.value,
        writableCallable: callableDescriptor.value,
      };
      expect(retained.prototype.client.end()).toBe("raw-client");
    });

    const closed = "REQUEST_DATABASE_CONTEXT_CLOSED";
    // Reflection and invocation through every retained member fail closed.
    expect(() => retained.prototype.client).toThrow(closed);
    expect(() => Object.getPrototypeOf(retained.prototype)).toThrow(closed);
    expect(() => Object.keys(retained.prototype)).toThrow(closed);
    expect(() => Object.getOwnPropertyDescriptor(retained.prototype, "client")).toThrow(closed);
    const descriptorValue = retained.prototypeDescriptor.value as Retained["prototype"];
    expect(() => descriptorValue.client).toThrow(closed);
    expect(() => Reflect.ownKeys(descriptorValue)).toThrow(closed);
    expect(() => retained.rows.length).toThrow(closed);
    expect(() => Object.getOwnPropertyDescriptor(retained.rows, "length")).toThrow(closed);
    // The descriptor captured during the lease carries only the primitive.
    expect(retained.lengthDescriptor.value).toBe(3);
    expect(() => retained.writableClient.end()).toThrow(closed);
    expect(() => Object.keys(retained.writableClient)).toThrow(closed);
    expect(() => retained.writableCallable()).toThrow(closed);
  });

  test("drains registered detached work before revoking its database capability", async () => {
    const requestDb = { marker: "request" } as unknown as ReturnType<typeof getDb>;
    const release = deferred();
    let detachedFinished = false;
    const owner = withRequestDatabase(requestDb, async () => {
      void waitUntilRequestDatabaseTask(async () => {
        await release.promise;
        expect(getDb()).not.toBe(requestDb);
        detachedFinished = true;
      });
      return "response";
    });

    await Promise.resolve();
    expect(detachedFinished).toBe(false);
    release.resolve();
    expect(await owner).toBe("response");
    expect(detachedFinished).toBe(true);
  });

  test("drains registered work before propagating the owner error", async () => {
    const requestDb = { marker: "request" } as unknown as ReturnType<typeof getDb>;
    const release = deferred();
    let detachedFinished = false;
    const owner = withRequestDatabase(requestDb, async () => {
      void waitUntilRequestDatabaseTask(async () => {
        await release.promise;
        expect((getDb() as unknown as { marker: string }).marker).toBe("request");
        detachedFinished = true;
      });
      throw new Error("owner failed");
    });

    await Promise.resolve();
    release.resolve();
    await expect(owner).rejects.toThrow("owner failed");
    expect(detachedFinished).toBe(true);
  });

  test("does not let unregistered work piggyback on a registered task lifetime", async () => {
    const requestDb = { marker: "request" } as unknown as ReturnType<typeof getDb>;
    const release = deferred();
    let registered!: Promise<void>;
    let unregistered!: Promise<void>;

    const owner = withRequestDatabase(requestDb, async () => {
      registered = waitUntilRequestDatabaseTask(async () => {
        await release.promise;
        expect((getDb() as unknown as { marker: string }).marker).toBe("request");
      });
      unregistered = (async () => {
        await release.promise;
        expect(() => getDb()).toThrow("REQUEST_DATABASE_CONTEXT_CLOSED");
      })();
    });

    await Promise.resolve();
    release.resolve();
    await Promise.all([owner, registered, unregistered]);
  });

  test("can defer registered cleanup while returning the owner result", async () => {
    const requestDb = { marker: "request" } as unknown as ReturnType<typeof getDb>;
    const release = deferred();
    let cleanup!: Promise<void>;
    let registered!: Promise<void>;
    const owner = withRequestDatabase(
      requestDb,
      async () => {
        registered = waitUntilRequestDatabaseTask(async () => {
          await release.promise;
          expect((getDb() as unknown as { marker: string }).marker).toBe("request");
        });
        return "response";
      },
      { deferCleanup: (promise) => (cleanup = promise) },
    );

    expect(await owner).toBe("response");
    release.resolve();
    await Promise.all([registered, cleanup]);
  });
});
