import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import {
  type AgentProtectedConfig,
  createDb,
  createPostgresClient,
  getDb,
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

// The production barrier seams refuse installation unless NODE_ENV is exactly
// "test". Bun's runner sets that when it is unset; keep it explicit so the
// suite fails closed (the barriers throw) under any other runtime value.
process.env.NODE_ENV ??= "test";
process.env.STEWARD_AUDIT_HMAC_KEY ??= crypto.randomUUID().replaceAll("-", "").repeat(2);
// The MOUNTED routes resolve their vault from the environment
// (services/context.ts, services/vault-factory.ts), not from a test instance.
// The CI step provides only DATABASE_URL, so configure an ephemeral master
// password here and build the service-test vault from the same value.
process.env.STEWARD_MASTER_PASSWORD ??= `lock-order-${crypto.randomUUID()}`;
const masterPassword = process.env.STEWARD_MASTER_PASSWORD;
// CI runs this file from the repository root, so the packages/api test
// preload (which supplies these for the PGlite suites) does NOT run. Every
// secret the mounted routes read is generated here, per run, and registered
// for redaction below. The insecure dev-secret fallback is never enabled.
//  - JWT signing: the mint schedules sign a real agent token
//    (packages/auth/src/jwt.ts refuses an absent secret).
//  - Signer credential pepper and execution-authorization secret: read by the
//    agents and intents route modules this suite mounts.
const ephemeralSecret = () => `${crypto.randomUUID()}${crypto.randomUUID()}`.replaceAll("-", "");
process.env.STEWARD_JWT_SECRET ??= ephemeralSecret();
process.env.STEWARD_SIGNER_CREDENTIAL_PEPPER ??= ephemeralSecret();
process.env.STEWARD_EXECUTION_AUTH_SECRET ??= `v2-lock-order-1:${ephemeralSecret()}`;
delete process.env.STEWARD_ALLOW_DEV_SECRETS;
// The legacy singular alias is an accepted opt-in too (packages/auth/src/jwt.ts).
delete process.env.STEWARD_ALLOW_DEV_SECRET;
const mountedSecrets = [
  process.env.STEWARD_JWT_SECRET,
  process.env.STEWARD_SIGNER_CREDENTIAL_PEPPER,
  process.env.STEWARD_EXECUTION_AUTH_SECRET,
  process.env.STEWARD_AUDIT_HMAC_KEY,
].filter((value): value is string => typeof value === "string" && value.length > 0);
const vault = new Vault({ masterPassword });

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
// Mounted requests hold their request transaction while reservation and
// execution each take an independent connection, and a second request is
// queued behind them. A one-connection pool would turn that into a pool wait
// that PostgreSQL cannot see, so the mounted cases get their own pool.
const { client: requestPool, db: requestDb } = createDb(login(roles.app), { ...options, max: 8 });
type Tx = Parameters<Parameters<typeof app.begin>[1]>[0];

// Every connection string and generated password this fixture knows about.
function knownSecrets(): string[] {
  const roleUrls = [roles.app, roles.platform, roles.migration].map(login);
  return fixtureSecrets(
    [source, isolatedUrl, ...roleUrls],
    [...Object.values(passwords), masterPassword, ...mountedSecrets],
  );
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
    officerUserIds: [
      tenant.startsWith("personal-") ? tenant.slice("personal-".length) : crypto.randomUUID(),
    ],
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
        [app, app2, requestPool, platform, inspector].map((client) => client.end({ timeout: 2 })),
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
  // order") drive the PRODUCTION Hono routes and services on the restricted
  // app role. Each request runs inside the tenant RLS transaction that
  // tenantAuth opens, with getDb() bound to a restricted app pool, exactly as
  // in deployment. The mount binds real tenant RLS but SYNTHESIZES identity,
  // role and MFA; authentication itself is not under test here.
  const adminUser = crypto.randomUUID();
  const reviewerUser = crypto.randomUUID();
  async function mountedApp(userId: string) {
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
      c.set("tenantRole", "admin");
      c.set("userId", userId);
      c.set("sessionMfaVerifiedAt", Date.now());
      await withRequestDatabase(requestDb, () =>
        context.withAuthenticatedTenantDatabase(tenantId, "session-jwt", userId, next, userId),
      );
    });
    mounted.route("/intents", intentRoutes);
    mounted.route("/agents", agentRoutes);
    return mounted;
  }
  // Multi-user cases use an ORDINARY tenant: a personal tenant admits only
  // its canonical owner (migration 0123), so two unrelated admins cannot be
  // members of one.
  async function ordinaryFixture() {
    const tenant = `lo-${crypto.randomUUID().replaceAll("-", "")}`;
    await inspector.begin(async (tx) => {
      await tx`insert into tenants (id,name,api_key_hash) values (${tenant},'Lock order',${tenant})`;
      for (const user of [adminUser, reviewerUser]) {
        await tx`insert into users (id,email) values (${user},${`${user}@example.test`})
          on conflict do nothing`;
        await tx`insert into user_tenants (tenant_id,user_id,role) values (${tenant},${user},'admin')`;
      }
    });
    await app.begin((tx) => insert(tx, tenant, false));
    return tenant;
  }
  const json = (tenant: string, body: unknown, method = "POST") => ({
    method,
    headers: { "content-type": "application/json", "x-test-tenant": tenant },
    body: JSON.stringify(body),
  });
  const spendingLimit = (maxPerTx: string) => ({
    id: `rule-${crypto.randomUUID()}`,
    type: "spending-limit",
    enabled: true,
    config: { maxPerTx },
  });
  const INTENT_LIMIT = "1000000000000000000";
  const ADMIN_LIMIT = "2000000000000000000";
  async function authorizedPolicyIntent(tenant: string, policyId: string) {
    const creator = await mountedApp(adminUser);
    const reviewer = await mountedApp(reviewerUser);
    const created = await creator.request(
      "/intents",
      json(tenant, {
        intentType: "policy_update",
        agentId: tenant,
        payload: { policies: [{ ...spendingLimit(INTENT_LIMIT), id: policyId }] },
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
  async function persistedPolicies(tenant: string) {
    return (
      await inspector`select type, enabled, config from policies where agent_id=${tenant} order by id`
    ).map((row) => ({ type: row.type, enabled: row.enabled, config: row.config }));
  }
  // Backend of the transaction the calling production code is running on.
  async function currentBackendPid() {
    const rows = (await getDb().execute(sql`select pg_backend_pid() as pid`)) as unknown as Array<{
      pid: number;
    }>;
    return Number(rows[0]?.pid);
  }
  // A barrier installed at a production seam: the production code reports the
  // backend it is running on and then waits to be released.
  function barrier() {
    let release = () => {};
    const released = new Promise<void>((resolve) => {
      release = resolve;
    });
    let reach = (_pid: number) => {};
    const reached = new Promise<number>((resolve) => {
      reach = resolve;
    });
    return {
      hook: async () => {
        reach(await currentBackendPid());
        await released;
      },
      release,
      reached: Promise.race([
        reached,
        Bun.sleep(8000).then(() => {
          throw new Error("Production code did not reach the barrier");
        }),
      ]),
    };
  }
  // The ACTUAL waiting backend: whichever backend PostgreSQL reports as
  // blocked by `holder`. It must be a different restricted app backend.
  async function waiterBlockedBy(holder: number) {
    const until = performance.now() + 6000;
    do {
      const [row] = await inspector`select l.pid::int as pid, a.usename::text as role
        from pg_locks l join pg_stat_activity a on a.pid = l.pid
        where not l.granted and ${holder}::int = any(pg_blocking_pids(l.pid)) limit 1`;
      if (row) {
        expect(row.role).toBe(roles.app);
        expect(Number(row.pid)).not.toBe(holder);
        return Number(row.pid);
      }
      await Bun.sleep(15);
    } while (performance.now() < until);
    throw new Error("Did not observe a backend blocked by the paused production transaction");
  }
  const settled = <T>(work: T | Promise<T>) => {
    const pending = Promise.resolve(work);
    pending.catch(() => {});
    return pending;
  };
  const deletionAudit = (tenant: string) => ({
    tenantId: tenant,
    actorType: "platform" as const,
    action: "agent.delete",
    resourceType: "agent",
    resourceId: tenant,
    metadata: {},
  });

  test("mounted requests run as the restricted app role on distinct pooled backends", async () => {
    const rows = await Promise.all(
      [0, 1, 2].map(() =>
        requestPool.begin(async (tx) => {
          const [row] = await tx`select current_user::text as role, session_user::text as login,
            pg_backend_pid()::int as pid, pg_sleep(0.2)`;
          return row;
        }),
      ),
    );
    for (const row of rows) expect(row).toMatchObject({ role: roles.app, login: roles.app });
    expect(new Set(rows.map((row) => Number(row?.pid))).size).toBe(3);
  }, 20_000);

  test("restricted app role cannot read or write a foreign tenant", async () => {
    const mine = await ordinaryFixture();
    const foreign = await ordinaryFixture();
    await app.begin(async (tx) => {
      await tx`select set_config('steward.tenant_id',${mine},true)`;
      expect(await tx`select id from agents where id=${foreign}`).toHaveLength(0);
      expect(
        await tx`update agents set name='foreign write' where id=${foreign} returning id`,
      ).toHaveLength(0);
      expect(await tx`delete from agents where id=${foreign} returning id`).toHaveLength(0);
      expect(await tx`select id from agents where id=${mine}`).toHaveLength(1);
    });
    // The production route, bound to my tenant, cannot address the foreign agent.
    const admin = await mountedApp(adminUser);
    const response = await admin.request(
      `/agents/${foreign}/policies`,
      json(mine, [spendingLimit(ADMIN_LIMIT)], "PUT"),
    );
    expect(response.status).toBe(404);
    const [untouched] = await inspector`select name from agents where id=${foreign}`;
    expect(untouched?.name).toBe("Signer");
    expect(await persistedPolicies(foreign)).toEqual([]);
  }, 30_000);

  test("intent first: the real admin write blocks on the paused executor, then gets the documented conflict", async () => {
    const { __setIntentAfterAuthorityLockForTests } = await import("../routes/intents");
    const tenant = await ordinaryFixture();
    const { id, reviewer } = await authorizedPolicyIntent(tenant, `intent-${tenant}`);
    const admin = await mountedApp(adminUser);
    // Pause the REAL executor after its ordered authority acquisition (tenant
    // parent, authority key, agent row, baseline recheck), before the policy
    // mutation and the checkpoint.
    const executorBarrier = barrier();
    __setIntentAfterAuthorityLockForTests(executorBarrier.hook);
    let intentResponse: Response;
    let adminResponse: Response;
    try {
      const executing = settled(reviewer.request(`/intents/${id}/execute`, json(tenant, {})));
      const executorPid = await executorBarrier.reached;
      // Start the REAL admin write and observe ITS backend blocked by the executor's.
      const writing = settled(
        admin.request(
          `/agents/${tenant}/policies`,
          json(tenant, [spendingLimit(ADMIN_LIMIT)], "PUT"),
        ),
      );
      await waiterBlockedBy(executorPid);
      executorBarrier.release();
      [intentResponse, adminResponse] = await Promise.all([executing, writing]);
    } finally {
      executorBarrier.release();
      __setIntentAfterAuthorityLockForTests(null);
    }
    expect(intentResponse.status).toBe(200);
    // The admin snapshot predates the intent's commit: documented 409.
    expect(adminResponse.status).toBe(409);
    expect(((await adminResponse.json()) as { error?: string }).error).toBe(
      "Agent policies changed concurrently; retry against the latest set",
    );
    const [intent] = await inspector`select status from intents where id=${id}`;
    expect(intent?.status).toBe("executed");
    expect(await persistedPolicies(tenant)).toEqual([
      { type: "spending-limit", enabled: true, config: { maxPerTx: INTENT_LIMIT } },
    ]);
    expect(
      (await inspector`select id from policies where agent_id=${tenant}`).map((row) => row.id),
    ).toEqual([`intent-${tenant}`]);
    const actions = await auditActions(tenant);
    expect(actions).toEqual(
      expect.arrayContaining([
        "intent.execute.authorized",
        "intent.execution.checkpointed",
        "intent.executed",
        "agent.policies.update.authorized",
      ]),
    );
    expect(actions).not.toContain("agent.policies.update");
    expect(actions).not.toContain("intent.failed");
  }, 40_000);

  test("admin first: the executor rechecks the baseline under the authority lock and the admin state is retained", async () => {
    const { __setIntentReservationAfterFenceForTests } = await import("../routes/intents");
    const tenant = await ordinaryFixture();
    const { id, reviewer } = await authorizedPolicyIntent(tenant, `stale-${tenant}`);
    const admin = await mountedApp(adminUser);
    // Pause the REAL reservation after its own baseline check passed, while
    // it holds the fence and the agent key share. The REAL admin write then
    // takes the authority key and blocks on the agent row behind it. Once
    // released, the reservation commits, the admin write commits, and only
    // then can the executor take the authority key: its recheck under that
    // lock must see the admin's policy and refuse.
    const reservationBarrier = barrier();
    __setIntentReservationAfterFenceForTests(reservationBarrier.hook);
    let intentResponse: Response;
    let adminResponse: Response;
    try {
      const executing = settled(reviewer.request(`/intents/${id}/execute`, json(tenant, {})));
      const reservationPid = await reservationBarrier.reached;
      const writing = settled(
        admin.request(
          `/agents/${tenant}/policies`,
          json(tenant, [spendingLimit(ADMIN_LIMIT)], "PUT"),
        ),
      );
      await waiterBlockedBy(reservationPid);
      reservationBarrier.release();
      [intentResponse, adminResponse] = await Promise.all([executing, writing]);
    } finally {
      reservationBarrier.release();
      __setIntentReservationAfterFenceForTests(null);
    }
    expect(adminResponse.status).toBe(200);
    expect(intentResponse.status).toBe(409);
    expect(((await intentResponse.json()) as { error?: string }).error).toBe(
      "Intent authorized state is stale; recreate and reauthorize",
    );
    // Admin state retained: exactly the admin's policy, not the intent's.
    expect(await persistedPolicies(tenant)).toEqual([
      { type: "spending-limit", enabled: true, config: { maxPerTx: ADMIN_LIMIT } },
    ]);
    expect(
      (await inspector`select id from policies where agent_id=${tenant}`).map((row) => row.id),
    ).not.toContain(`stale-${tenant}`);
    const [intent] = await inspector`select status from intents where id=${id}`;
    expect(intent?.status).toBe("failed");
    const actions = await auditActions(tenant);
    expect(actions).toEqual(
      expect.arrayContaining([
        "agent.policies.update.authorized",
        "agent.policies.update",
        "intent.execute.authorized",
        "intent.failed",
      ]),
    );
    expect(actions).not.toContain("intent.execution.checkpointed");
    expect(actions).not.toContain("intent.executed");
  }, 40_000);

  test("reservation first: the real deletion blocks on the fence, then refuses the executing intent", async () => {
    const { __setIntentReservationAfterFenceForTests, __setIntentAfterAuthorityLockForTests } =
      await import("../routes/intents");
    const tenant = await ordinaryFixture();
    const { id, reviewer } = await authorizedPolicyIntent(tenant, `reserve-${tenant}`);
    const onPool = boundTo(requestDb);
    const reservationBarrier = barrier();
    __setIntentReservationAfterFenceForTests(reservationBarrier.hook);
    let deleting: Promise<unknown> | undefined;
    // Hold the executor after the reservation committed until the deletion
    // has decided, so the deletion deterministically sees `executing`.
    __setIntentAfterAuthorityLockForTests(async () => {
      await deleting;
    });
    let intentResponse: Response;
    let deletion: unknown;
    try {
      const executing = settled(reviewer.request(`/intents/${id}/execute`, json(tenant, {})));
      const reservationPid = await reservationBarrier.reached;
      // Queue the REAL deletion unit behind the fence the reservation holds.
      deleting = settled(
        onPool(tenant, () =>
          deleteAgentAuthority({
            tenantId: tenant,
            agentId: tenant,
            completionAudit: deletionAudit(tenant),
          }),
        ),
      );
      await waiterBlockedBy(reservationPid);
      reservationBarrier.release();
      [intentResponse, deletion] = await Promise.all([executing, deleting]);
    } finally {
      reservationBarrier.release();
      __setIntentReservationAfterFenceForTests(null);
      __setIntentAfterAuthorityLockForTests(null);
    }
    expect(deletion).toBe("blocked_by_unresolved_execution");
    expect(intentResponse.status).toBe(200);
    const [agentCount] = await inspector`select count(*)::int as n from agents where id=${tenant}`;
    expect(agentCount?.n).toBe(1);
    const [intent] = await inspector`select status from intents where id=${id}`;
    expect(intent?.status).toBe("executed");
    expect(await persistedPolicies(tenant)).toEqual([
      { type: "spending-limit", enabled: true, config: { maxPerTx: INTENT_LIMIT } },
    ]);
    const actions = await auditActions(tenant);
    expect(actions).toEqual(
      expect.arrayContaining([
        "intent.execute.authorized",
        "intent.execution.checkpointed",
        "intent.executed",
      ]),
    );
    expect(actions).not.toContain("agent.delete");
  }, 40_000);

  test("deletion first: the real reservation blocks on the fence, then finds nothing to claim", async () => {
    const tenant = await ordinaryFixture();
    const { id, reviewer } = await authorizedPolicyIntent(tenant, `late-${tenant}`);
    const onPool = boundTo(requestDb);
    // Pause the REAL deletion unit at its production beforeDelete callback:
    // it holds the fence, the authority key, the agent row and the linked
    // transactions, and has not yet written.
    const deletionBarrier = barrier();
    let intentResponse: Response;
    let deletion: unknown;
    try {
      const deleting = settled(
        onPool(tenant, () =>
          deleteAgentAuthority({
            tenantId: tenant,
            agentId: tenant,
            completionAudit: deletionAudit(tenant),
            beforeDelete: deletionBarrier.hook,
          }),
        ),
      );
      const deletionPid = await deletionBarrier.reached;
      const executing = settled(reviewer.request(`/intents/${id}/execute`, json(tenant, {})));
      await waiterBlockedBy(deletionPid);
      deletionBarrier.release();
      [deletion, intentResponse] = await Promise.all([deleting, executing]);
    } finally {
      deletionBarrier.release();
    }
    expect(deletion).toBe("deleted");
    expect(intentResponse.status).toBe(409);
    expect(((await intentResponse.json()) as { error?: string }).error).toBe(
      "Intent lifecycle conflict",
    );
    const [agentCount] = await inspector`select count(*)::int as n from agents where id=${tenant}`;
    expect(agentCount?.n).toBe(0);
    // The authorized intent was cascaded away with its agent.
    expect(await inspector`select id from intents where id=${id}`).toHaveLength(0);
    const actions = await auditActions(tenant);
    expect(actions).toContain("agent.delete");
    expect(actions).not.toContain("intent.execute.authorized");
    expect(actions).not.toContain("intent.execution.checkpointed");
  }, 40_000);

  test("mint first: the real deletion blocks on the mint's agent lock, then deletes after the token evidence", async () => {
    const { __setAgentTokenMintUnderLockForTests } = await import("../services/context");
    const tenant = await ordinaryFixture();
    const admin = await mountedApp(adminUser);
    const onPool = boundTo(requestDb);
    // Pause the REAL mint inside its ordered unit: it holds the authority key
    // and the agent row FOR UPDATE and has not appended its evidence yet.
    const mintBarrier = barrier();
    __setAgentTokenMintUnderLockForTests(mintBarrier.hook);
    let mintResponse: Response;
    let deletion: unknown;
    try {
      const minting = settled(
        admin.request(`/agents/${tenant}/token`, json(tenant, { expiresIn: "1h" })),
      );
      const mintPid = await mintBarrier.reached;
      // Queue the REAL deletion unit: it takes the fence, then waits for the
      // authority key the mint holds. With the old order (mint appends, then
      // locks the agent; deletion holds the agent, then appends) this pair
      // could deadlock instead of queueing.
      const deleting = settled(
        onPool(tenant, () =>
          deleteAgentAuthority({
            tenantId: tenant,
            agentId: tenant,
            completionAudit: deletionAudit(tenant),
          }),
        ),
      );
      await waiterBlockedBy(mintPid);
      mintBarrier.release();
      [mintResponse, deletion] = await Promise.all([minting, deleting]);
    } finally {
      mintBarrier.release();
      __setAgentTokenMintUnderLockForTests(null);
    }
    expect(mintResponse.status).toBe(200);
    expect(typeof ((await mintResponse.json()) as { data?: { token?: unknown } }).data?.token).toBe(
      "string",
    );
    expect(deletion).toBe("deleted");
    const [agentCount] = await inspector`select count(*)::int as n from agents where id=${tenant}`;
    expect(agentCount?.n).toBe(0);
    // The mint's evidence precedes the deletion's on the tenant chain.
    const actions = (await auditActions(tenant)).filter(
      (action) => action.startsWith("agent.token.create") || action === "agent.delete",
    );
    expect(actions).toEqual([
      "agent.token.create.authorized",
      "agent.token.create",
      "agent.delete",
    ]);
  }, 40_000);

  test("deletion first: the real mint blocks on the deletion's locks, then finds no agent", async () => {
    const tenant = await ordinaryFixture();
    const admin = await mountedApp(adminUser);
    const onPool = boundTo(requestDb);
    const deletionBarrier = barrier();
    let mintResponse: Response;
    let deletion: unknown;
    try {
      const deleting = settled(
        onPool(tenant, () =>
          deleteAgentAuthority({
            tenantId: tenant,
            agentId: tenant,
            completionAudit: deletionAudit(tenant),
            beforeDelete: deletionBarrier.hook,
          }),
        ),
      );
      const deletionPid = await deletionBarrier.reached;
      const minting = settled(
        admin.request(`/agents/${tenant}/token`, json(tenant, { expiresIn: "1h" })),
      );
      await waiterBlockedBy(deletionPid);
      deletionBarrier.release();
      [deletion, mintResponse] = await Promise.all([deleting, minting]);
    } finally {
      deletionBarrier.release();
    }
    expect(deletion).toBe("deleted");
    // The route's unlocked existence read ran before the deletion committed;
    // the ordered unit then finds no row under its lock and mints nothing.
    expect(mintResponse.status).toBe(404);
    expect(((await mintResponse.json()) as { error?: string }).error).toBe("Agent not found");
    const actions = await auditActions(tenant);
    expect(actions).toContain("agent.delete");
    expect(actions).not.toContain("agent.token.create");
  }, 40_000);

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

  // Agent generation (migration 0131) on the RESTRICTED app role: every
  // statement below draws from agents_generation_seq through the invoker
  // trigger, so it also proves the bootstrap's sequence grant reaches the
  // role that writes agents. The compare is the production vault unit's.
  test("agent generation: assigned by the database on insert and on every update, never by the caller", async () => {
    const tenant = await fixture();
    await app.begin((tx) => insert(tx, tenant, false));
    const generation = async () => {
      const [row] =
        await inspector`select generation::text as generation from agents where id=${tenant}`;
      return BigInt(String(row?.generation));
    };
    const created = await generation();
    expect(created > 0n).toBe(true);
    const asApp = (statement: (tx: Tx) => Promise<unknown>) =>
      app.begin(async (tx) => {
        await tx`select set_config('steward.tenant_id',${tenant},true)`;
        await statement(tx);
      });
    // A real change advances it.
    await asApp((tx) => tx`update agents set name='Renamed' where id=${tenant}`);
    const renamed = await generation();
    expect(renamed > created).toBe(true);
    // A no-op update advances it too: no writer can skip the bump.
    await asApp((tx) => tx`update agents set name=name where id=${tenant}`);
    const noop = await generation();
    expect(noop > renamed).toBe(true);
    // A caller-supplied value is overridden on UPDATE and on INSERT.
    await asApp((tx) => tx`update agents set generation=1 where id=${tenant}`);
    const forgedUpdate = await generation();
    expect(forgedUpdate > noop).toBe(true);
    await asApp((tx) => tx`delete from agents where id=${tenant}`);
    await asApp(
      (tx) => tx`insert into agents (id,tenant_id,name,wallet_address,generation)
        values (${tenant},${tenant},'Signer','0x0000000000000000000000000000000000000001',${created.toString()}::bigint)`,
    );
    // Recreated under the same id with the ORIGINAL generation supplied: the
    // database assigns a new one, greater than every earlier value.
    expect((await generation()) > forgedUpdate).toBe(true);
    const [privileges] = await inspector`select
      has_sequence_privilege(${roles.app}, 'public.agents_generation_seq', 'USAGE') as app_usage,
      has_sequence_privilege(${roles.platform}, 'public.agents_generation_seq', 'USAGE') as platform_usage,
      (select prosecdef from pg_proc
        where oid = 'public.steward_assign_agent_generation()'::regprocedure) as definer`;
    expect(privileges).toEqual({ app_usage: true, platform_usage: false, definer: false });
  }, 20_000);

  test("agent generation: a session bound at init is refused after a rename, a no-op update or a recreate", async () => {
    const tenant = await fixture();
    await app.begin((tx) => insert(tx, tenant, false));
    const recordGeneration = () => onApp(tenant, () => vault.getAgentGeneration(tenant, tenant));
    const submit = (sessionGeneration: number | null) =>
      onApp(tenant, () =>
        vault.importKey(tenant, tenant, generatePrivateKey(), "evm", {
          expectedGeneration: { kind: "existing", authorize: () => {}, sessionGeneration },
        }),
      );
    const asApp = (statement: (tx: Tx) => Promise<unknown>) =>
      app.begin(async (tx) => {
        await tx`select set_config('steward.tenant_id',${tenant},true)`;
        await statement(tx);
      });
    const refused = "Agent changed concurrently";

    // Modified between init and submit.
    const beforeRename = (await recordGeneration()) as number;
    expect(typeof beforeRename).toBe("number");
    await asApp((tx) => tx`update agents set name='Renamed after init' where id=${tenant}`);
    await expect(submit(beforeRename)).rejects.toThrow(refused);
    // A no-op update between init and submit.
    const beforeNoop = (await recordGeneration()) as number;
    await asApp((tx) => tx`update agents set name=name where id=${tenant}`);
    await expect(submit(beforeNoop)).rejects.toThrow(refused);
    // Deleted and recreated with identical columns between init and submit.
    const beforeRecreate = (await recordGeneration()) as number;
    await asApp(async (tx) => {
      await tx`delete from agents where id=${tenant}`;
      await tx`insert into agents (id,tenant_id,name,wallet_address)
        values (${tenant},${tenant},'Renamed after init','0x0000000000000000000000000000000000000001')`;
    });
    await expect(submit(beforeRecreate)).rejects.toThrow(refused);
    // A session without a generation.
    await expect(submit(null)).rejects.toThrow(refused);
    expect(await custodyState(tenant)).toMatchObject({ is_protected: false, keys: 0 });

    // Control: an unmodified agent accepts the generation recorded at init.
    const current = (await recordGeneration()) as number;
    await submit(current);
    expect(await custodyState(tenant)).toMatchObject({ is_protected: false, keys: 1 });
  }, 30_000);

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
      // Either refusal is a bounded, state-preserving outcome. The concurrent
      // import commits a new wallet address, so the locked-row identity check
      // in restore usually reports the mnemonic mismatch before any
      // concurrent-change guard does.
      await expect(restoring).rejects.toThrow(
        /Mnemonic does not match the existing wallet identity|Agent changed concurrently/,
      );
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
