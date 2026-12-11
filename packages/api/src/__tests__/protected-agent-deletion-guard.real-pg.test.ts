import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { type AgentProtectedConfig, createDb, createPostgresClient } from "@stwd/db";
import { sql } from "drizzle-orm";
import { applyProtectedAgentPosture } from "../services/protected-agent-creation";
import { fixtureSecrets, redactedTail, runSecretStatement } from "./pg-output-redaction";

const source = process.env.DATABASE_URL;
if (
  !source ||
  !/^postgres(?:ql)?:\/\//.test(source) ||
  process.env.STEWARD_PGLITE_MEMORY === "true" ||
  process.env.STEWARD_DB_MODE === "pglite"
) {
  throw new Error("Protected agent deletion proof requires a real PostgreSQL DATABASE_URL");
}

// Integration's service login is the migration administrator. Never run the
// operations under test as that identity or change the shared service schema.
const suffix = crypto.randomUUID().replaceAll("-", "").slice(0, 16);
const database = `delete_guard_${suffix}`;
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
type Tx = Parameters<Parameters<typeof app.begin>[1]>[0];

// Every connection string and generated password this fixture knows about.
function knownSecrets(): string[] {
  const roleUrls = [roles.app, roles.platform, roles.migration].map(login);
  return fixtureSecrets([source, isolatedUrl, ...roleUrls], Object.values(passwords));
}

async function command(label: string, args: string[], env: Record<string, string>) {
  const child = Bun.spawn(args, {
    cwd: new URL("../../../../", import.meta.url).pathname,
    env: { ...process.env, ...env },
    stdout: "pipe",
    stderr: "pipe",
  });
  const [code, stdout, stderr] = await Promise.all([
    child.exited,
    new Response(child.stdout).text(),
    new Response(child.stderr).text(),
  ]);
  if (code !== 0) {
    const tail = (text: string) => redactedTail(text, knownSecrets());
    throw new Error(
      `${label} failed with exit code ${code}\n--- stderr tail ---\n${tail(stderr)}\n--- stdout tail ---\n${tail(stdout)}`,
    );
  }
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
    await Bun.sleep(15);
  } while (performance.now() < until);
  throw new Error("Did not observe the expected PostgreSQL lock edge");
}

let appPid: number;
let platformPid: number;
let createdDatabase = false;
describe("protected agent deletion under the personal tenant parent lock", () => {
  beforeAll(async () => {
    await control.unsafe(`create database ${database}`);
    createdDatabase = true;
    // Mirror the canonical docker-compose activation chain
    // (docs/runbooks/institutional-self-hosting.md 3.2, docker-compose.yml):
    // admin through 0112, bootstrap, prepare-0113, migrator through 0113,
    // upgrade-pre, migrator through 0129 (the already-deployed release), then
    // 0130 and 0131 as the restricted migrator, bootstrap-final, upgrade-final, activate.
    const migrate = (label: string, url: string, throughTag?: string) =>
      command(
        label,
        throughTag
          ? [
              "bun",
              "-e",
              `import { runMigrations } from "./packages/db/src/migrate"; await runMigrations({throughTag: ${JSON.stringify(throughTag)}});`,
            ]
          : ["bun", "packages/db/src/migrate.ts"],
        { DATABASE_URL: url },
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
    await migrate(
      "admin migration through 0112",
      isolatedUrl.href,
      "0112_rls_activation_release_gates",
    );
    await operator("rls-bootstrap", isolatedUrl.href);
    for (const role of [roles.app, roles.platform, roles.migration]) {
      await runSecretStatement(`alter role ${role} password`, () =>
        control.unsafe(`alter role ${role} password '${passwords[role]}'`),
      );
    }
    await operator("rls-prepare-personal-lifecycle", isolatedUrl.href);
    await migrate(
      "restricted migration through 0113",
      login(roles.migration),
      "0113_personal_tenant_account_lifecycle",
    );
    await operator("rls-upgrade-personal-lifecycle", isolatedUrl.href);
    await migrate(
      "restricted migration through 0129",
      login(roles.migration),
      "0129_delegation_chains",
    );
    await operator("rls-bootstrap", isolatedUrl.href);
    await operator("rls-upgrade-personal-lifecycle", isolatedUrl.href);
    await migrate("restricted 0130 and 0131 migrations", login(roles.migration));
    await operator("rls-bootstrap", isolatedUrl.href);
    await operator("rls-upgrade-personal-lifecycle", isolatedUrl.href);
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
      if (createdDatabase) {
        await control.unsafe(`drop database ${database} with (force)`);
        for (const role of Object.values(roles))
          await control.unsafe(`drop role if exists ${role}`);
      }
    } finally {
      await control.end();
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
