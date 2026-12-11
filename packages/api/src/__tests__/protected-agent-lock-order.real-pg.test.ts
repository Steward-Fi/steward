import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import {
  type AgentProtectedConfig,
  createDb,
  createPostgresClient,
  LockClass,
  lockAgentAuthorities,
  lockCustodyTuples,
  lockTenantDeletionFence,
  noteRowLock,
} from "@stwd/db";
import { sql } from "drizzle-orm";
import { applyProtectedAgentPosture } from "../services/protected-agent-creation";

const source = process.env.DATABASE_URL;
if (
  !source ||
  !/^postgres(?:ql)?:\/\//.test(source) ||
  process.env.STEWARD_PGLITE_MEMORY === "true" ||
  process.env.STEWARD_DB_MODE === "pglite"
) {
  throw new Error("Protected agent lock-order proof requires a real PostgreSQL DATABASE_URL");
}

// Integration's service login is the migration administrator. Never run the
// operations under test as that identity or change the shared service schema.
const suffix = crypto.randomUUID().replaceAll("-", "").slice(0, 16);
const database = `lock_order_${suffix}`;
const roles = {
  app: `app_${suffix}`,
  platform: `platform_${suffix}`,
  migration: `migration_${suffix}`,
  bootstrap: `bootstrap_${suffix}`,
};
const passwords = Object.fromEntries(
  [roles.app, roles.platform, roles.migration].map((role) => [role, crypto.randomUUID()]),
);
const isolatedUrl = new URL(source);
isolatedUrl.pathname = `/${database}`;
function login(role: string) {
  const url = new URL(isolatedUrl);
  url.username = role;
  url.password = passwords[role];
  return url.href;
}
const options = {
  max: 1,
  lockTimeoutMs: 8000,
  statementTimeoutMs: 15000,
  connectTimeoutSeconds: 5,
};
const control = createPostgresClient(source, options);
const inspector = createPostgresClient(isolatedUrl.href, options);
const platform = createPostgresClient(login(roles.platform), options);
const { client: app, db: appDb } = createDb(login(roles.app), options);
const { client: app2, db: appDb2 } = createDb(login(roles.app), options);
type Tx = Parameters<Parameters<typeof app.begin>[1]>[0];

async function command(label: string, args: string[], env: Record<string, string>) {
  const child = Bun.spawn(args, {
    cwd: new URL("../../../../", import.meta.url).pathname,
    env: { ...process.env, ...env },
    stdout: "ignore",
    stderr: "ignore",
  });
  const code = await child.exited;
  if (code !== 0) throw new Error(`${label} failed with exit code ${code}`);
}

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
async function blocked(waiter: number, holder: number) {
  const until = performance.now() + 5000;
  do {
    const [row] = await inspector`select exists(select from pg_locks
      where pid = any(${`{${waiter}}`}::int[]) and not granted
        and ${holder}::int = any(pg_blocking_pids(pid))) as blocked`;
    if (row?.blocked) return;
    await Bun.sleep(15);
  } while (performance.now() < until);
  throw new Error("Did not observe the expected PostgreSQL lock edge");
}

let appPid: number;
let app2Pid: number;
let platformPid: number;
let createdDatabase = false;
describe("protected agent canonical lock order (#966 slice 2)", () => {
  beforeAll(async () => {
    await control.unsafe(`create database ${database}`);
    createdDatabase = true;
    // Exercise the upgrade topology: 0129 already deployed and role-split,
    // then replace the invoker function as its actual migration owner.
    await command(
      "migration through 0129",
      [
        "bun",
        "-e",
        'import { runMigrations } from "./packages/db/src/migrate"; await runMigrations({throughTag: "0129_delegation_chains"});',
      ],
      { DATABASE_URL: isolatedUrl.href },
    );
    const operator = (file: string, connectionString: string) => {
      const url = new URL(connectionString);
      const password = decodeURIComponent(url.password);
      url.password = "";
      return command(
        file,
        [
          "psql",
          "--no-psqlrc",
          "--dbname",
          url.href,
          ...Object.entries(roles).flatMap(([kind, role]) => [
            "-v",
            `steward_${kind}_role=${role}`,
          ]),
          "-f",
          `scripts/postgres/${file}.sql`,
        ],
        { PGPASSWORD: password },
      );
    };
    await operator("rls-bootstrap", isolatedUrl.href);
    for (const role of [roles.app, roles.platform, roles.migration]) {
      await control.unsafe(`alter role ${role} password '${passwords[role]}'`);
    }
    await command("restricted migration", ["bun", "packages/db/src/migrate.ts"], {
      DATABASE_URL: login(roles.migration),
    });
    // Activation requires both current_user and session_user to be the migrator.
    await operator("rls-activate", login(roles.migration));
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
    [appPid, platformPid, app2Pid] = await Promise.all(
      [app, platform, app2].map(async (client) =>
        Number((await client`select pg_backend_pid() as pid`)[0]?.pid),
      ),
    );
    expect(
      new Set([
        appPid,
        platformPid,
        app2Pid,
        Number((await inspector`select pg_backend_pid() as pid`)[0]?.pid),
      ]).size,
    ).toBe(4);
  }, 120_000);

  afterAll(async () => {
    try {
      await Promise.all(
        [app, app2, platform, inspector].map((client) => client.end({ timeout: 2 })),
      );
      if (createdDatabase) {
        await control.unsafe(`drop database ${database} with (force)`);
        for (const role of Object.values(roles))
          await control.unsafe(`drop role if exists ${role}`);
      }
    } finally {
      await control.end();
    }
  }, 30_000);

  type OrderedTx = Parameters<Parameters<typeof appDb.transaction>[0]>[0];
  // Runs the canonical authority sequence shared by direct admin writers and
  // authority intents: agent authority key, agent row FOR UPDATE, a child
  // write, then the tenant audit chain last on the same handle.
  async function authorityWriter(
    tx: OrderedTx,
    tenant: string,
    label: string,
    whileHolding?: () => Promise<void>,
  ) {
    await tx.execute(sql`select set_config('steward.tenant_id',${tenant},true)`);
    await lockAgentAuthorities(tx, tenant, [tenant]);
    noteRowLock(tx, LockClass.agentRow);
    const rows = await tx.execute(
      sql`select is_protected from agents where tenant_id=${tenant} and id=${tenant} for update`,
    );
    await whileHolding?.();
    await tx.execute(
      sql`update agents set name=${label}, updated_at=now() where tenant_id=${tenant} and id=${tenant}`,
    );
    noteRowLock(tx, LockClass.auditChain);
    await tx.execute(
      sql`select pg_advisory_xact_lock(hashtextextended(${`steward_audit_${tenant}`}, 0))`,
    );
    return rows;
  }

  test("intent checkpoint and direct admin mutation serialize without deadlock", async () => {
    const tenant = await fixture();
    await app.begin((tx) => insert(tx, tenant));
    let admin: Promise<unknown> | undefined;
    try {
      await appDb.transaction(async (tx) => {
        await authorityWriter(tx, tenant, "intent", async () => {
          admin = appDb2.transaction((other) => authorityWriter(other, tenant, "admin"));
          admin.catch(() => {});
          await blocked(app2Pid, appPid);
        });
        // The checkpoint's chain lock is taken while the admin waits on the
        // authority key; the admin holds nothing it could invert against.
      });
      await admin;
    } finally {
      await admin?.catch(() => {});
    }
    const [row] =
      await inspector`select name, is_protected, protected_config is not null as configured
      from agents where id=${tenant}`;
    expect(row).toEqual({ name: "admin", is_protected: true, configured: true });
  }, 20_000);

  test("admin first: the intent unit waits on authority and completes", async () => {
    const tenant = await fixture();
    await app.begin((tx) => insert(tx, tenant));
    let intent: Promise<unknown> | undefined;
    try {
      await appDb2.transaction(async (tx) => {
        await authorityWriter(tx, tenant, "admin", async () => {
          intent = appDb.transaction((other) => authorityWriter(other, tenant, "intent"));
          intent.catch(() => {});
          await blocked(appPid, app2Pid);
        });
      });
      await intent;
    } finally {
      await intent?.catch(() => {});
    }
    const [row] = await inspector`select name, is_protected from agents where id=${tenant}`;
    expect(row).toEqual({ name: "intent", is_protected: true });
  }, 20_000);

  // Reservation: deletion fence, agent KEY SHARE, intent row, deferred audit.
  async function reservation(tx: OrderedTx, tenant: string, whileHolding?: () => Promise<void>) {
    await tx.execute(sql`select set_config('steward.tenant_id',${tenant},true)`);
    await lockTenantDeletionFence(tx, tenant);
    noteRowLock(tx, LockClass.agentRow);
    await tx.execute(
      sql`select id from agents where tenant_id=${tenant} and id=${tenant} for key share`,
    );
    await whileHolding?.();
    await tx.execute(
      sql`select pg_advisory_xact_lock(hashtextextended(${`steward_audit_${tenant}`}, 0))`,
    );
  }
  // Ordinary agent deletion: fence, authority, agent FOR UPDATE with the
  // immutable protected posture, then the deferred audit chain.
  async function agentDeletion(tx: OrderedTx, tenant: string) {
    await tx.execute(sql`select set_config('steward.tenant_id',${tenant},true)`);
    await lockTenantDeletionFence(tx, tenant);
    await lockAgentAuthorities(tx, tenant, [tenant]);
    noteRowLock(tx, LockClass.agentRow);
    const rows = (await tx.execute(
      sql`select is_protected from agents where tenant_id=${tenant} and id=${tenant} for update`,
    )) as unknown as Array<{ is_protected: boolean }>;
    if (rows[0]?.is_protected) return "protected";
    await tx.execute(sql`delete from agents where tenant_id=${tenant} and id=${tenant}`);
    await tx.execute(
      sql`select pg_advisory_xact_lock(hashtextextended(${`steward_audit_${tenant}`}, 0))`,
    );
    return "deleted";
  }

  for (const protectedAgent of [true, false]) {
    test(`reservation first: deletion waits on the fence (protected=${protectedAgent})`, async () => {
      const tenant = await fixture();
      await app.begin((tx) => insert(tx, tenant, protectedAgent));
      let deleting: Promise<unknown> | undefined;
      try {
        await appDb.transaction((tx) =>
          reservation(tx, tenant, async () => {
            deleting = appDb2.transaction((other) => agentDeletion(other, tenant));
            deleting.catch(() => {});
            await blocked(app2Pid, appPid);
          }),
        );
        expect(await deleting).toBe(protectedAgent ? "protected" : "deleted");
      } finally {
        await deleting?.catch(() => {});
      }
      const [row] = await inspector`select count(*)::int as agents from agents where id=${tenant}`;
      expect(row?.agents).toBe(protectedAgent ? 1 : 0);
    }, 20_000);
  }

  test("deletion first: reservation waits on the fence and finds no agent", async () => {
    const tenant = await fixture();
    await app.begin((tx) => insert(tx, tenant, false));
    let reserving: Promise<unknown> | undefined;
    try {
      await appDb2.transaction(async (tx) => {
        expect(await agentDeletion(tx, tenant)).toBe("deleted");
        reserving = appDb.transaction((other) => reservation(other, tenant));
        reserving.catch(() => {});
        await blocked(appPid, app2Pid);
      });
      await reserving;
    } finally {
      await reserving?.catch(() => {});
    }
    const [row] = await inspector`select count(*)::int as agents from agents where id=${tenant}`;
    expect(row?.agents).toBe(0);
  }, 20_000);
  // Key import and mnemonic restore (design section 5): replay the vault's
  // locked sequence on the restricted role. Authority key, sorted custody
  // tuples, then the tenant agent row FOR UPDATE carrying the posture.
  type Family = "evm" | "solana";
  async function custodyWriter(
    tx: OrderedTx,
    tenant: string,
    families: Family[],
    whileHolding?: () => Promise<void>,
  ) {
    await tx.execute(sql`select set_config('steward.tenant_id',${tenant},true)`);
    await lockAgentAuthorities(tx, tenant, [tenant]);
    await lockCustodyTuples(
      tx,
      tenant,
      tenant,
      families.map((chainFamily) => ({ chainFamily, venue: null })),
    );
    noteRowLock(tx, LockClass.agentRow);
    const rows = (await tx.execute(
      sql`select is_protected from agents where tenant_id=${tenant} and id=${tenant} for update`,
    )) as unknown as Array<{ is_protected: boolean }>;
    await whileHolding?.();
    if (rows.length !== 1) return "missing";
    if (rows[0]?.is_protected) return "protected";
    const external = (await tx.execute(
      sql`select 1 from agent_wallets where agent_id=${tenant} and venue is null
        and metadata->>'custody' = 'external'`,
    )) as unknown as unknown[];
    if (external.length > 0) return "external";
    for (const family of families) {
      await tx.execute(sql`insert into encrypted_chain_keys
        (agent_id, chain_family, venue, ciphertext, iv, tag, salt)
        values (${tenant}, ${family}, null, 'local', 'i', 't', 's')`);
    }
    return "written";
  }
  async function protectAgent(tenant: string, whileHolding?: () => Promise<void>) {
    await appDb2.transaction(async (tx) => {
      await tx.execute(sql`select set_config('steward.tenant_id',${tenant},true)`);
      await applyProtectedAgentPosture(tx, tenant, tenant, posture(tenant));
      await whileHolding?.();
    });
  }
  async function custodyState(tenant: string) {
    const [row] = await inspector`select a.is_protected,
      (select count(*)::int from encrypted_chain_keys k where k.agent_id=a.id) as keys
      from agents a where a.id=${tenant}`;
    return row;
  }

  test("import first: protection waits on authority, then commits over a coherent generation", async () => {
    const tenant = await fixture();
    await app.begin((tx) => insert(tx, tenant, false));
    let protecting: Promise<void> | undefined;
    let outcome: unknown;
    try {
      await appDb.transaction(async (tx) => {
        outcome = await custodyWriter(tx, tenant, ["evm"], async () => {
          protecting = protectAgent(tenant);
          protecting.catch(() => {});
          await blocked(app2Pid, appPid);
        });
      });
      await protecting;
    } finally {
      await protecting?.catch(() => {});
    }
    expect(outcome).toBe("written");
    // The key belongs to the generation that existed before protection; no
    // key was written after the posture became protected.
    expect(await custodyState(tenant)).toEqual({ is_protected: true, keys: 1 });
  }, 20_000);

  test("protection first: import waits, re-reads under its lock and refuses", async () => {
    const tenant = await fixture();
    await app.begin((tx) => insert(tx, tenant, false));
    let importing: Promise<unknown> | undefined;
    try {
      await protectAgent(tenant, async () => {
        importing = appDb.transaction((tx) => custodyWriter(tx, tenant, ["evm"]));
        importing.catch(() => {});
        await blocked(appPid, app2Pid);
      });
      expect(await importing).toBe("protected");
    } finally {
      await importing?.catch(() => {});
    }
    expect(await custodyState(tenant)).toEqual({ is_protected: true, keys: 0 });
  }, 20_000);

  test("restore takes both sorted custody locks; a second-family writer serializes without deadlock", async () => {
    const tenant = await fixture();
    await app.begin((tx) => insert(tx, tenant, false));
    let restoring: Promise<unknown> | undefined;
    try {
      // An external handle import holds the Solana tuple and registers an
      // external wallet. Restore already holds EVM and waits on Solana.
      await appDb2.transaction(async (tx) => {
        await tx.execute(sql`select set_config('steward.tenant_id',${tenant},true)`);
        await lockCustodyTuples(tx, tenant, tenant, [{ chainFamily: "solana", venue: null }]);
        restoring = appDb.transaction((other) => custodyWriter(other, tenant, ["solana", "evm"]));
        restoring.catch(() => {});
        await blocked(appPid, app2Pid);
        await tx.execute(sql`insert into agent_wallets (agent_id, chain_family, venue, address, metadata)
          values (${tenant}, 'solana', null, 'ExternalSolanaAddress',
            ${JSON.stringify({ custody: "external", externalKey: { providerId: "hsm" } })}::text::jsonb)`);
      });
      expect(await restoring).toBe("external");
    } finally {
      await restoring?.catch(() => {});
    }
    expect(await custodyState(tenant)).toEqual({ is_protected: false, keys: 0 });
  }, 20_000);
});
