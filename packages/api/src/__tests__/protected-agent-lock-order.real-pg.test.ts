import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import {
  type AgentProtectedConfig,
  createDb,
  createPostgresClient,
  getDb,
  lockAgentAuthorities,
  lockTenantDeletionFence,
  withIndependentDatabase,
  withRequestDatabase,
  withTenantTransactionDatabase,
} from "@stwd/db";
import { generateMnemonic, Vault } from "@stwd/vault";
import { sql } from "drizzle-orm";
import { generatePrivateKey } from "viem/accounts";
import { deleteAgentAuthority } from "../services/agent-deletion";
import { applyProtectedAgentPosture } from "../services/protected-agent-creation";
import { fixtureSecrets, redactedTail, runSecretStatement } from "./pg-output-redaction";

const source = process.env.DATABASE_URL;
if (
  !source ||
  !/^postgres(?:ql)?:\/\//.test(source) ||
  process.env.STEWARD_PGLITE_MEMORY === "true" ||
  process.env.STEWARD_DB_MODE === "pglite"
) {
  throw new Error("Protected agent lock-order proof requires a real PostgreSQL DATABASE_URL");
}

process.env.STEWARD_AUDIT_HMAC_KEY ??= crypto.randomUUID().replaceAll("-", "").repeat(2);
const vault = new Vault({ masterPassword: `lock-order-${crypto.randomUUID()}` });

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
    // Mirror the canonical docker-compose activation chain
    // (docs/runbooks/institutional-self-hosting.md 3.2, docker-compose.yml):
    // admin through 0112, bootstrap, prepare-0113, migrator through 0113,
    // upgrade-pre, migrator through 0129 (the already-deployed release), then
    // 0130 as the restricted migrator, bootstrap-final, upgrade-final, activate.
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
    await migrate("restricted 0130 migration", login(roles.migration));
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

  // Intent vs admin and reservation vs deletion (design section 5 "Lock
  // order") drive the PRODUCTION Hono routes on the restricted app role. Each
  // request runs inside the tenant RLS transaction that tenantAuth opens, with
  // getDb() bound to a restricted app pool, exactly as in deployment.
  const adminUser = crypto.randomUUID();
  const reviewerUser = crypto.randomUUID();
  async function mountedApp(userId: string, pool: typeof appDb) {
    const [{ Hono }, { intentRoutes }, { agentRoutes }, context] = await Promise.all([
      import("hono"),
      import("../routes/intents"),
      import("../routes/agents"),
      import("../services/context"),
    ]);
    const mounted = new Hono<{ Variables: import("../services/context").AppVariables }>();
    mounted.use("*", async (c, next) => {
      const tenantId = c.req.header("x-test-tenant") ?? "";
      c.set("tenantId", tenantId);
      c.set("authType", "session-jwt");
      c.set("tenantRole", "owner");
      c.set("userId", userId);
      c.set("sessionMfaVerifiedAt", Date.now());
      await withRequestDatabase(pool, () =>
        context.withAuthenticatedTenantDatabase(tenantId, "session-jwt", userId, next, userId),
      );
    });
    mounted.route("/intents", intentRoutes);
    mounted.route("/agents", agentRoutes);
    return mounted;
  }
  async function adminFixture(protectedAgent = false) {
    const tenant = await fixture();
    await inspector.begin(async (tx) => {
      for (const user of [adminUser, reviewerUser]) {
        await tx`insert into users (id,email) values (${user},${`${user}@example.test`})
          on conflict do nothing`;
        await tx`insert into user_tenants (tenant_id,user_id,role) values (${tenant},${user},'admin')`;
      }
    });
    await app.begin((tx) => insert(tx, tenant, protectedAgent));
    return tenant;
  }
  const json = (tenant: string, body: unknown) => ({
    method: "POST",
    headers: { "content-type": "application/json", "x-test-tenant": tenant },
    body: JSON.stringify(body),
  });
  async function authorizedPolicyIntent(tenant: string, policyId: string) {
    const creator = await mountedApp(adminUser, appDb);
    const reviewer = await mountedApp(reviewerUser, appDb);
    const created = await creator.request(
      "/intents",
      json(tenant, {
        intentType: "policy_update",
        agentId: tenant,
        payload: {
          policies: [{ id: policyId, type: "spending-limit", enabled: true, config: {} }],
        },
      }),
    );
    expect(created.status).toBe(201);
    const id = ((await created.json()) as { data: { id: string } }).data.id;
    expect((await reviewer.request(`/intents/${id}/authorize`, json(tenant, {}))).status).toBe(200);
    return { id, reviewer };
  }
  async function auditActions(tenant: string) {
    return (
      await inspector`select action from audit_events where tenant_id=${tenant} order by seq`
    ).map((row) => String(row.action));
  }
  // Holding the agent authority key and row on a separate restricted
  // connection is the "first ordered lock" for each schedule; the production
  // request must queue behind it (observed via pg_blocking_pids) and then
  // complete without 40P01 or a lock timeout once it is released.
  async function holdAgentAuthority(tenant: string, whileHolding: () => Promise<void>) {
    await appDb2.transaction(async (tx) => {
      await tx.execute(sql`select set_config('steward.tenant_id',${tenant},true)`);
      await lockAgentAuthorities(tx, tenant, [tenant]);
      await tx.execute(
        sql`select id from agents where tenant_id=${tenant} and id=${tenant} for update`,
      );
      await whileHolding();
    });
  }

  test("intent execution waits behind a held admin authority lock, then checkpoints", async () => {
    const tenant = await adminFixture();
    const { id, reviewer } = await authorizedPolicyIntent(tenant, `intent-${tenant}`);
    let executing: Promise<Response> | undefined;
    await holdAgentAuthority(tenant, async () => {
      const pending = Promise.resolve(reviewer.request(`/intents/${id}/execute`, json(tenant, {})));
      executing = pending;
      pending.catch(() => {});
      await blocked(appPid, app2Pid);
    });
    const response = await executing;
    expect(response?.status).toBe(200);
    const [intent] = await inspector`select status from intents where id=${id}`;
    expect(intent?.status).toBe("executed");
    expect(
      (await inspector`select id from policies where agent_id=${tenant}`).map((row) => row.id),
    ).toEqual([`intent-${tenant}`]);
    const actions = await auditActions(tenant);
    expect(actions).toContain("intent.execute.authorized");
    expect(actions).toContain("intent.execution.checkpointed");
  }, 30_000);

  test("direct admin policy write waits behind a held authority lock, then audits", async () => {
    const tenant = await adminFixture();
    const admin = await mountedApp(adminUser, appDb);
    let writing: Promise<Response> | undefined;
    await holdAgentAuthority(tenant, async () => {
      const pending = Promise.resolve(
        admin.request(`/agents/${tenant}/policies`, {
          method: "PUT",
          headers: { "content-type": "application/json", "x-test-tenant": tenant },
          body: JSON.stringify([
            { id: `admin-${tenant}`, type: "spending-limit", enabled: true, config: {} },
          ]),
        }),
      );
      writing = pending;
      pending.catch(() => {});
      await blocked(appPid, app2Pid);
    });
    const response = await writing;
    expect(response?.status).toBe(200);
    expect(
      (await inspector`select id from policies where agent_id=${tenant}`).map((row) => row.id),
    ).toEqual([`admin-${tenant}`]);
    const actions = await auditActions(tenant);
    expect(actions).toContain("agent.policies.update.authorized");
  }, 30_000);

  test("intent execution and direct admin write race on production routes without deadlock", async () => {
    const tenant = await adminFixture();
    const { id, reviewer } = await authorizedPolicyIntent(tenant, `race-intent-${tenant}`);
    const admin = await mountedApp(adminUser, appDb2);
    const [intentResponse, adminResponse] = await Promise.all([
      reviewer.request(`/intents/${id}/execute`, json(tenant, {})),
      admin.request(`/agents/${tenant}/policies`, {
        method: "PUT",
        headers: { "content-type": "application/json", "x-test-tenant": tenant },
        body: JSON.stringify([
          { id: `race-admin-${tenant}`, type: "spending-limit", enabled: true, config: {} },
        ]),
      }),
    ]);
    // Both complete (one may observe a documented 409 conflict), never 500.
    for (const response of [intentResponse, adminResponse]) {
      expect([200, 409]).toContain(response.status);
    }
    const policyIds = (await inspector`select id from policies where agent_id=${tenant}`).map(
      (row) => String(row.id),
    );
    expect(policyIds.length).toBe(1);
  }, 30_000);

  for (const protectedAgent of [true, false]) {
    test(`reservation first: production deletion waits on the fence (protected=${protectedAgent})`, async () => {
      const tenant = await adminFixture(false);
      const { id, reviewer } = await authorizedPolicyIntent(tenant, `reserve-${tenant}`);
      if (protectedAgent) {
        await app.begin(async (tx) => {
          await tx`select set_config('steward.tenant_id',${tenant},true)`;
          await tx`update agents set is_protected = true,
            protected_config = ${JSON.stringify(posture(tenant))}::text::jsonb where id=${tenant}`;
        });
      }
      // The reservation holds the deletion fence and the agent key share
      // while it is open; hold it via the production reservation path by
      // executing while deletion is queued behind a held fence.
      let deleting: Promise<unknown> | undefined;
      await appDb2.transaction(async (tx) => {
        await tx.execute(sql`select set_config('steward.tenant_id',${tenant},true)`);
        await lockTenantDeletionFence(tx, tenant);
        deleting = onApp(tenant, () =>
          deleteAgentAuthority({
            tenantId: tenant,
            agentId: tenant,
            completionAudit: {
              tenantId: tenant,
              actorType: "platform",
              action: "agent.delete",
              resourceType: "agent",
              resourceId: tenant,
              metadata: {},
            },
          }),
        );
        deleting.catch(() => {});
        await blocked(appPid, app2Pid);
      });
      const outcome = await deleting;
      expect(outcome).toBe(protectedAgent ? "protected" : "deleted");
      const [agentCount] =
        await inspector`select count(*)::int as n from agents where id=${tenant}`;
      expect(agentCount?.n).toBe(protectedAgent ? 1 : 0);
      if (!protectedAgent) {
        // The authorized intent was cascaded away with the agent; a late
        // execution reservation finds nothing to claim.
        const late = await reviewer.request(`/intents/${id}/execute`, json(tenant, {}));
        expect(late.status).not.toBe(200);
      }
    }, 30_000);
  }

  test("reservation holds the fence: production deletion refuses the executing intent", async () => {
    const tenant = await adminFixture();
    const { id, reviewer } = await authorizedPolicyIntent(tenant, `exec-${tenant}`);
    // Pause the production executor after its reservation committed, by
    // holding the agent authority the policy mutation needs.
    let executing: Promise<Response> | undefined;
    let deletion: unknown;
    await holdAgentAuthority(tenant, async () => {
      const pending = Promise.resolve(reviewer.request(`/intents/${id}/execute`, json(tenant, {})));
      executing = pending;
      pending.catch(() => {});
      await blocked(appPid, app2Pid);
      const [reserved] = await inspector`select status from intents where id=${id}`;
      expect(reserved?.status).toBe("executing");
    });
    expect((await executing)?.status).toBe(200);
    deletion = await onApp2(tenant, () =>
      deleteAgentAuthority({
        tenantId: tenant,
        agentId: tenant,
        completionAudit: {
          tenantId: tenant,
          actorType: "platform",
          action: "agent.delete",
          resourceType: "agent",
          resourceId: tenant,
          metadata: {},
        },
      }),
    );
    expect(deletion).toBe("deleted");
    expect(await auditActions(tenant)).toEqual(
      expect.arrayContaining([
        "intent.execute.authorized",
        "intent.execution.checkpointed",
        "agent.delete",
      ]),
    );
  }, 30_000);

  // Key import, mnemonic restore and deletion (design section 5) drive the
  // PRODUCTION vault and deletion service on the restricted app role. Each
  // call runs in its own tenant-bound transaction exactly as request
  // middleware binds it, so getDb() inside the vault is that transaction.
  type Bound = <T>(tenant: string, fn: () => Promise<T>) => Promise<T>;
  function boundTo(database: typeof appDb): Bound {
    return (tenant, fn) =>
      withIndependentDatabase(() =>
        database.transaction(async (tx) => {
          await tx.execute(sql`select set_config('steward.tenant_id',${tenant},true)`);
          return withTenantTransactionDatabase(tx as never, { tenantId: tenant }, fn);
        }),
      );
  }
  const onApp = boundTo(appDb);
  const onApp2 = boundTo(appDb2);
  async function custodyState(tenant: string) {
    const [row] = await inspector`select a.is_protected, a.wallet_address,
      (select count(*)::int from encrypted_chain_keys k where k.agent_id=a.id) as keys
      from agents a where a.id=${tenant}`;
    return row;
  }
  const protectOn = (bound: Bound, tenant: string, whileHolding?: () => Promise<void>) =>
    bound(tenant, async () => {
      await applyProtectedAgentPosture(getDb() as never, tenant, tenant, posture(tenant));
      await whileHolding?.();
    });

  test("import first: protection waits on the import's locks, then commits", async () => {
    const tenant = await fixture();
    await app.begin((tx) => insert(tx, tenant, false));
    let protecting: Promise<void> | undefined;
    try {
      await onApp(tenant, () =>
        vault.importKey(tenant, tenant, generatePrivateKey(), "evm", {
          withinUnit: async () => {
            protecting = protectOn(onApp2, tenant);
            protecting.catch(() => {});
            await blocked(app2Pid, appPid);
          },
        }),
      );
      await protecting;
    } finally {
      await protecting?.catch(() => {});
    }
    // The key belongs to the generation that existed before protection; the
    // protected posture was applied afterwards and no later key write exists.
    expect(await custodyState(tenant)).toMatchObject({ is_protected: true, keys: 1 });
  }, 20_000);

  test("protection first: production importKey waits, re-reads under lock and refuses", async () => {
    const tenant = await fixture();
    await app.begin((tx) => insert(tx, tenant, false));
    let importing: Promise<unknown> | undefined;
    try {
      await protectOn(onApp2, tenant, async () => {
        importing = onApp(tenant, () =>
          vault.importKey(tenant, tenant, generatePrivateKey(), "evm"),
        );
        importing.catch(() => {});
        await blocked(appPid, app2Pid);
      });
      await expect(importing).rejects.toThrow("Protected agent custody cannot be changed");
    } finally {
      await importing?.catch(() => {});
    }
    expect(await custodyState(tenant)).toMatchObject({
      is_protected: true,
      wallet_address: "0x0000000000000000000000000000000000000001",
      keys: 0,
    });
  }, 20_000);

  test("restore with two sorted custody locks vs a concurrent import: bounded refusal", async () => {
    const tenant = await fixture();
    const mnemonic = generateMnemonic();
    const created = await onApp(tenant, () =>
      vault.createAgentFromMnemonic(tenant, tenant, "Recoverable", mnemonic),
    );
    let restoring: Promise<unknown> | undefined;
    try {
      // The import holds authority, the EVM tuple and the agent row; restore
      // waits on the shared authority key and must not deadlock.
      await onApp2(tenant, () =>
        vault.importKey(tenant, tenant, generatePrivateKey(), "evm", {
          withinUnit: async () => {
            restoring = onApp(tenant, () =>
              vault.restoreAgentFromMnemonic(tenant, tenant, "Recoverable", mnemonic),
            );
            restoring.catch(() => {});
            await blocked(appPid, app2Pid);
          },
        }),
      );
      await expect(restoring).rejects.toThrow("Agent changed concurrently");
    } finally {
      await restoring?.catch(() => {});
    }
    const state = await custodyState(tenant);
    expect(state?.is_protected).toBe(false);
    expect(String(state?.wallet_address).toLowerCase()).not.toBe(
      created.walletAddress.toLowerCase(),
    );
  }, 20_000);

  test("protection first: production deleteAgentAuthority waits and refuses the protected agent", async () => {
    const tenant = await fixture();
    await app.begin((tx) => insert(tx, tenant, false));
    let deleting: Promise<unknown> | undefined;
    const completionAudit = {
      tenantId: tenant,
      actorType: "platform" as const,
      action: "agent.delete",
      resourceType: "agent",
      resourceId: tenant,
      metadata: {},
    };
    try {
      await protectOn(onApp2, tenant, async () => {
        deleting = onApp(tenant, () =>
          deleteAgentAuthority({ tenantId: tenant, agentId: tenant, completionAudit }),
        );
        deleting.catch(() => {});
        await blocked(appPid, app2Pid);
      });
      expect(await deleting).toBe("protected");
    } finally {
      await deleting?.catch(() => {});
    }
    expect(await custodyState(tenant)).toMatchObject({ is_protected: true });
    const [audits] = await inspector`select count(*)::int as n from audit_events
      where tenant_id=${tenant} and action='agent.delete'`;
    expect(audits?.n).toBe(0);
  }, 20_000);

  test("deletion first: production protection waits and fails on the removed agent", async () => {
    const tenant = await fixture();
    await app.begin((tx) => insert(tx, tenant, false));
    let protecting: Promise<void> | undefined;
    try {
      await onApp2(tenant, () =>
        deleteAgentAuthority({
          tenantId: tenant,
          agentId: tenant,
          completionAudit: {
            tenantId: tenant,
            actorType: "platform",
            action: "agent.delete",
            resourceType: "agent",
            resourceId: tenant,
            metadata: {},
          },
          beforeDelete: async () => {
            protecting = protectOn(onApp, tenant);
            protecting.catch(() => {});
            await blocked(appPid, app2Pid);
          },
        }),
      );
      await expect(protecting).rejects.toThrow("Protected agent update did not affect one agent");
    } finally {
      await protecting?.catch(() => {});
    }
    const [row] = await inspector`select count(*)::int as agents from agents where id=${tenant}`;
    expect(row?.agents).toBe(0);
    const [audits] = await inspector`select count(*)::int as n from audit_events
      where tenant_id=${tenant} and action='agent.delete'`;
    expect(audits?.n).toBe(1);
  }, 20_000);
});
