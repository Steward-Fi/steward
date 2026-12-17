import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { setTimeout as sleep } from "node:timers/promises";
import {
  type AgentProtectedConfig,
  acknowledgeDispatch,
  commitDispatch,
  createDb,
  createPostgresClient,
  prepare,
  reconcileReceipt,
} from "@stwd/db";
import { sql } from "drizzle-orm";
import { applyProtectedAgentPosture } from "../services/protected-agent-creation";
import { isolatedRlsDatabase } from "./isolated-rls-database";

const source = process.env.DATABASE_URL;
if (
  !source ||
  !/^postgres(?:ql)?:\/\//.test(source) ||
  process.env.STEWARD_PGLITE_MEMORY === "true" ||
  process.env.STEWARD_DB_MODE === "pglite"
) {
  throw new Error("Protected agent deletion proof requires a real PostgreSQL DATABASE_URL");
}

const isolated = isolatedRlsDatabase(source, "delete_guard");
const { isolatedUrl, login, roles, options } = isolated;
const inspector = createPostgresClient(isolatedUrl.href, options);
const platform = createPostgresClient(login(roles.platform), options);
const { client: app, db: appDb } = createDb(login(roles.app), options);
type Tx = Parameters<Parameters<typeof app.begin>[1]>[0];

async function fixture() {
  const owner = crypto.randomUUID();
  const tenant = `personal-${owner}`;
  await inspector.begin(async (tx) => {
    await tx`insert into users (id,email) values (${owner},${`${owner}@example.test`})`;
    await tx`insert into tenants (id,name,api_key_hash) values (${tenant},'Deletion guard',${tenant})`;
    await tx`insert into user_tenants (tenant_id,user_id,role) values (${tenant},${owner},'owner')`;
  });
  return tenant;
}
function posture(tenant: string): AgentProtectedConfig {
  return {
    version: 1,
    pinnedAdminByChain: { "8453": "0x0000000000000000000000000000000000000002" },
    officerUserIds: [tenant.slice("personal-".length)],
    requiredApprovals: 1,
    reviewDigestPolicy: "required",
  };
}
async function insert(tx: Tx, tenant: string, protectedAgent = true) {
  await tx`select set_config('steward.tenant_id',${tenant},true)`;
  const config = protectedAgent ? JSON.stringify(posture(tenant)) : null;
  await tx`insert into agents (id,tenant_id,name,wallet_address,is_protected,protected_config)
    values (${tenant},${tenant},'Signer','0x0000000000000000000000000000000000000001',${protectedAgent},
      ${config}::text::jsonb)`;
}
async function deletion(tx: Tx, tenant: string, execute: boolean) {
  await tx`select set_config('steward.tenant_id','platform',true)`;
  const rows =
    await tx`select status from steward_bootstrap.platform_personal_tenant_delete(${tenant},${execute})`;
  expect(rows).toHaveLength(1);
  return rows[0]?.status;
}
async function state(tenant: string) {
  const [row] = await inspector`select
    exists(select from tenants where id=${tenant}) as tenant,
    exists(select from user_tenants where tenant_id=${tenant}) as membership,
    exists(select from agents where tenant_id=${tenant}) as agent`;
  return row;
}
const retained = { tenant: true, membership: true, agent: true };
const removed = { tenant: false, membership: false, agent: false };

async function blocked(waiter: number, holder: number) {
  const until = performance.now() + 5000;
  do {
    const [row] = await inspector`select exists(select from pg_locks
      where pid = any(${`{${waiter}}`}::int[]) and not granted
        and ${holder}::int = any(pg_blocking_pids(pid))) as blocked`;
    if (row?.blocked) return;
    await sleep(15);
  } while (performance.now() < until);
  throw new Error("Did not observe the expected PostgreSQL lock edge");
}

let appPid: number;
let platformPid: number;
describe("protected agent deletion under the personal tenant parent lock", () => {
  beforeAll(async () => {
    await isolated.activate();
    for (const [client, role] of [
      [app, roles.app],
      [platform, roles.platform],
    ] as const) {
      const [identity] = await client`select current_user as role, session_user as login,
        r.rolsuper or r.rolbypassrls or r.oid in (t.relowner,a.relowner) as privileged
        from pg_roles r, pg_class t, pg_class a where r.rolname=current_user
        and t.oid='public.tenants'::regclass and a.oid='public.agents'::regclass`;
      expect(identity).toEqual({ role, login: role, privileged: false });
    }
    const [wrapper] = await inspector`select pg_get_userbyid(proowner) as owner, prosecdef,
      has_any_column_privilege(proowner,'public.agents','UPDATE') as can_update_agents
      from pg_proc where oid='steward_bootstrap.platform_personal_tenant_delete(text,boolean)'::regprocedure`;
    expect(wrapper).toEqual({ owner: roles.bootstrap, prosecdef: true, can_update_agents: false });
    [appPid, platformPid] = await Promise.all(
      [app, platform].map(async (client) =>
        Number((await client`select pg_backend_pid() as pid`)[0]?.pid),
      ),
    );
    expect(
      new Set([
        appPid,
        platformPid,
        Number((await inspector`select pg_backend_pid() as pid`)[0]?.pid),
      ]).size,
    ).toBe(3);
  }, 120_000);

  afterAll(async () => {
    try {
      await Promise.all([app, platform, inspector].map((client) => client.end({ timeout: 2 })));
    } finally {
      await isolated.dispose();
    }
  }, 30_000);

  test("platform prepares and deletes an eligible personal tenant", async () => {
    const tenant = await fixture();
    await app.begin((tx) => insert(tx, tenant, false));
    await platform.begin(async (tx) => {
      expect(await deletion(tx, tenant, false)).toBe("prepared");
      expect(await deletion(tx, tenant, true)).toBe("deleted");
    });
    expect(await state(tenant)).toEqual(removed);
  });

  async function admit(tenantId: string) {
    const attemptId = crypto.randomUUID();
    const walletAddress = `0x${attemptId.replaceAll("-", "")}00000000`;
    await inspector`insert into evm_wallet_nonce_owners (tenant_id,wallet_address,chain_id) values (${tenantId},${walletAddress},1)`;
    await inspector`insert into evm_wallet_nonce_inflight (tenant_id,wallet_address,chain_id,nonce,attempt_id) values (${tenantId},${walletAddress},1,7,${attemptId})`;
    await inspector`insert into spend_attempts (tenant_id,id,reservation_ref,lease_owner,lease_until,last_actor)
      values (${tenantId},${attemptId},${attemptId},'holder',now() + interval '1 minute','holder')`;
    return () =>
      appDb.transaction(async (tx) => {
        await tx.execute(sql`select set_config('steward.tenant_id',${tenantId},true)`);
        return prepare(tx, {
          tenantId,
          attemptId,
          actor: "holder",
          expectedPhase: "admitted",
          expectedVersion: 0,
          reservationRef: attemptId,
          walletAddress,
          chainId: 1,
          nonce: 7,
          signedHash: "bound",
          noHandoff: true,
        });
      });
  }

  test("personal preflight and execute both retain prepared spend evidence", async () => {
    const tenant = await fixture();
    const write = await admit(tenant);
    expect((await write()).status).toBe("won");
    await platform.begin(async (tx) => {
      for (const execute of [false, true]) {
        expect(await deletion(tx, tenant, execute)).toBe("blocked_by_spend_attempt");
      }
    });
    expect([
      ...(await inspector`select phase from spend_attempts where tenant_id=${tenant}`),
    ]).toEqual([{ phase: "prepared" }]);
  });

  test("personal preflight and execution retain acknowledged evidence", async () => {
    const tenantId = await fixture();
    const prepared = await (await admit(tenantId))();
    if (prepared.status !== "won") throw new Error("prepare lost");
    const input = { tenantId, attemptId: prepared.row.id, actor: "holder" };
    await appDb.transaction(async (tx) => {
      await tx.execute(sql`select set_config('steward.tenant_id',${tenantId},true)`);
      expect(
        (
          await commitDispatch(tx, {
            ...input,
            expectedPhase: "prepared",
            expectedVersion: 1,
            signedHash: "bound",
          })
        ).status,
      ).toBe("won");
      expect(
        (
          await acknowledgeDispatch(tx, {
            ...input,
            expectedVersion: 2,
            lineageHash: "bound",
            provider: "rpc",
            ackKey: crypto.randomUUID(),
          })
        ).status,
      ).toBe("won");
    });
    await platform.begin(async (tx) => {
      for (const execute of [false, true])
        expect(await deletion(tx, tenantId, execute)).toBe("blocked_by_spend_attempt");
    });
    expect(
      await inspector`select id from spend_attempts where tenant_id=${tenantId} and phase='acknowledged'`,
    ).toHaveLength(1);
  });

  // Settled attempts keep blocking: accounting obligations (Q2) may be owed.
  test("personal preflight and execution retain reverted receipt evidence", async () => {
    const tenantId = await fixture();
    const prepared = await (await admit(tenantId))();
    if (prepared.status !== "won") throw new Error("prepare lost");
    const input = { tenantId, attemptId: prepared.row.id, actor: "holder", lineageHash: "bound" };
    await appDb.transaction(async (tx) => {
      await tx.execute(sql`select set_config('steward.tenant_id',${tenantId},true)`);
      const dispatch = { ...input, expectedPhase: "prepared" as const, expectedVersion: 1 };
      expect((await commitDispatch(tx, { ...dispatch, signedHash: "bound" })).status).toBe("won");
      const receipt = {
        eventKey: crypto.randomUUID(),
        blockNumber: 1,
        blockHash: "0xblock",
        depth: 1,
        status: "reverted" as const,
      };
      const settled = { ...input, expectedVersion: 2, requiredDepth: 1, receipt };
      expect((await reconcileReceipt(tx, settled)).status).toBe("won");
    });
    await platform.begin(async (tx) => {
      for (const execute of [false, true])
        expect(await deletion(tx, tenantId, execute)).toBe("blocked_by_spend_attempt");
    });
    expect(
      await inspector`select id from spend_attempts where tenant_id=${tenantId} and phase::text='reverted'`,
    ).toHaveLength(1);
  });

  test("personal preflight fences prepare through the admitted cascade", async () => {
    const tenant = await fixture();
    const write = await admit(tenant);
    let pending: ReturnType<typeof write> | undefined;
    try {
      await platform.begin(async (tx) => {
        expect(await deletion(tx, tenant, false)).toBe("prepared");
        pending = write();
        pending.catch(() => {});
        await blocked(appPid, platformPid);
        expect(await deletion(tx, tenant, true)).toBe("deleted");
      });
      expect(await pending).toEqual({ status: "missing", row: null });
      expect(await inspector`select id from spend_attempts where tenant_id=${tenant}`).toHaveLength(
        0,
      );
    } finally {
      await pending?.catch(() => {});
    }
  }, 20_000);

  test("both prepare and execute refuse a protected agent without deleting rows", async () => {
    const tenant = await fixture();
    await app.begin((tx) => insert(tx, tenant));
    await app.begin(async (tx) => {
      await tx`select set_config('steward.tenant_id','foreign-tenant',true)`;
      expect(await tx`select id from agents where tenant_id=${tenant}`).toHaveLength(0);
    });
    await platform.begin(async (tx) => {
      for (const execute of [false, true])
        expect(await deletion(tx, tenant, execute)).toBe("blocked_by_protected_agent");
    });
    expect(await state(tenant)).toEqual(retained);
  });

  // The mounted route persists an ordinary agent first. Exercise its actual
  // second-phase transaction code on the restricted app connection.
  async function protect(tenant: string, whileHolding?: () => Promise<void>) {
    await appDb.transaction(async (tx) => {
      await tx.execute(sql`select set_config('steward.tenant_id',${tenant},true)`);
      await applyProtectedAgentPosture(tx, tenant, tenant, posture(tenant));
      await whileHolding?.();
    });
  }

  test("posture update first: delete waits for protection and refuses", async () => {
    const tenant = await fixture();
    await app.begin((tx) => insert(tx, tenant, false));
    let deleting: Promise<unknown> | undefined;
    try {
      await protect(tenant, async () => {
        deleting = platform.begin((other) => deletion(other, tenant, true));
        deleting.catch(() => {});
        await blocked(platformPid, appPid);
      });
      expect(await deleting).toBe("blocked_by_protected_agent");
    } finally {
      await deleting?.catch(() => {});
    }
    expect(await state(tenant)).toEqual(retained);
    expect(
      (await inspector`select is_protected from agents where id=${tenant}`)[0]?.is_protected,
    ).toBe(true);
  }, 20_000);

  test("delete first: post-insert protection waits and fails on the missing parent", async () => {
    const tenant = await fixture();
    await app.begin((tx) => insert(tx, tenant, false));
    let protecting: Promise<void> | undefined;
    try {
      await platform.begin(async (tx) => {
        expect(await deletion(tx, tenant, false)).toBe("prepared");
        protecting = protect(tenant);
        protecting.catch(() => {});
        await blocked(appPid, platformPid);
        expect(await deletion(tx, tenant, true)).toBe("deleted");
      });
      await expect(protecting).rejects.toThrow("Protected agent tenant no longer exists");
    } finally {
      await protecting?.catch(() => {});
    }
    expect(await state(tenant)).toEqual(removed);
  }, 20_000);

  test("delete first: protected insert waits for the parent and fails the FK", async () => {
    const tenant = await fixture();
    let inserting: Promise<unknown> | undefined;
    try {
      await platform.begin(async (tx) => {
        expect(await deletion(tx, tenant, false)).toBe("prepared");
        inserting = app.begin((other) => insert(other, tenant));
        inserting.catch(() => {});
        await blocked(appPid, platformPid);
        expect(await deletion(tx, tenant, true)).toBe("deleted");
      });
      await expect(inserting).rejects.toMatchObject({
        code: "23503",
        constraint_name: "agents_tenant_id_tenants_id_fk",
      });
    } finally {
      await inserting?.catch(() => {});
    }
    expect(await state(tenant)).toEqual(removed);
  }, 20_000);

  test("insert first: delete waits for the insert and observes committed protection", async () => {
    const tenant = await fixture();
    let deleting: Promise<unknown> | undefined;
    try {
      await app.begin(async (tx) => {
        await insert(tx, tenant);
        deleting = platform.begin((other) => deletion(other, tenant, true));
        deleting.catch(() => {});
        await blocked(platformPid, appPid);
      });
      expect(await deleting).toBe("blocked_by_protected_agent");
    } finally {
      await deleting?.catch(() => {});
    }
    expect(await state(tenant)).toEqual(retained);
  }, 20_000);
});
