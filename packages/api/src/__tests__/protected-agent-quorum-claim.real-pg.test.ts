import { afterAll, beforeAll, describe, expect, setDefaultTimeout, test } from "bun:test";
import {
  createDb,
  createPostgresClient,
  getDb,
  type OrderedTx,
  withOrderedAuditedTransaction,
} from "@stwd/db";
import {
  expireDueProtectedProposal,
  observeProtectedVoteForTests,
} from "@stwd/vault/src/protected-claim";
import { encryptWebhookSecret, PersistentQueue, WebhookDispatcher } from "@stwd/webhooks";
import { sql } from "drizzle-orm";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import {
  clearAgentAccounting,
  connectConfiguredRedis,
  disconnectConfiguredRedis,
  expectAccountingRecordedOnce,
  redisConfiguredForRun,
} from "./configured-redis-accounting";
import { fixtureSecrets, redactedTail, runSecretStatement } from "./pg-output-redaction";
import { ERROR_CODE_HEADER, protectedQuorumPgClient } from "./protected-quorum-pg-client";

setDefaultTimeout(30000);
const source = process.env.DATABASE_URL;
if (
  !source ||
  !/^postgres(?:ql)?:\/\//.test(source) ||
  process.env.STEWARD_PGLITE_MEMORY === "true" ||
  process.env.STEWARD_DB_MODE === "pglite"
) {
  throw new Error("Protected quorum proof requires a real PostgreSQL DATABASE_URL");
}

// The production barrier seams refuse installation unless NODE_ENV is exactly
// "test". Bun's runner sets that when it is unset; keep it explicit so the
// suite fails closed (the barriers throw) under any other runtime value.
process.env.NODE_ENV ??= "test";
// Root-level CI runs without the API test preload. Each run owns its JWT,
// pepper, nonce, audit and custody secrets; subprocess logs redact them all.
const ephemeralSecret = () => `${crypto.randomUUID()}${crypto.randomUUID()}`.replaceAll("-", "");
process.env.STEWARD_MASTER_PASSWORD = ephemeralSecret();
const masterPassword = process.env.STEWARD_MASTER_PASSWORD;
process.env.STEWARD_AUDIT_HMAC_KEY = ephemeralSecret();
process.env.STEWARD_JWT_SECRET = ephemeralSecret();
process.env.STEWARD_SIGNER_CREDENTIAL_PEPPER = ephemeralSecret();
process.env.STEWARD_EXECUTION_AUTH_SECRET = `v2-quorum-1:${ephemeralSecret()}`;
delete process.env.STEWARD_ALLOW_DEV_SECRETS;
// The legacy singular alias is an accepted opt-in too (packages/auth/src/jwt.ts).
delete process.env.STEWARD_ALLOW_DEV_SECRET;
const mountedSecrets = [
  process.env.STEWARD_JWT_SECRET,
  process.env.STEWARD_SIGNER_CREDENTIAL_PEPPER,
  process.env.STEWARD_EXECUTION_AUTH_SECRET,
  process.env.STEWARD_AUDIT_HMAC_KEY,
].filter((value): value is string => typeof value === "string" && value.length > 0);

// Integration's service login is the migration administrator. Never run the
// operations under test as that identity or change the shared service schema.
const suffix = crypto.randomUUID().replaceAll("-", "").slice(0, 16);
const database = `quorum_claim_${suffix}`;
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
const { client: app } = createDb(login(roles.app), options);
const { client: app2 } = createDb(login(roles.app), options);
// Mounted requests hold their request transaction while reservation and
// execution each take an independent connection, and a second request is
// queued behind them. A one-connection pool would turn that into a pool wait
// that PostgreSQL cannot see, so the mounted cases get their own pool.
const { client: requestPool, db: requestDb } = createDb(login(roles.app), { ...options, max: 8 });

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

let appPid: number;
let app2Pid: number;
let platformPid: number;
let createdDatabase = false;
// Fixture agents are unique per test; remove what each one wrote to Redis.
const accountedAgents: string[] = [];
describe("protected deciding vote and private dispatch (#966 slice 3)", () => {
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
    process.env.DATABASE_URL = login(roles.app);
    // Integration configures REDIS_URL. The mounted routes complete durable
    // accounting in-process, so connect the API binding as the server does
    // at startup; a configured but unconnected binding fails closed (503).
    await connectConfiguredRedis();
  }, 120_000);

  afterAll(async () => {
    process.env.DATABASE_URL = source;
    for (const agentId of accountedAgents) await clearAgentAccounting(agentId);
    if (redisConfiguredForRun()) await disconnectConfiguredRedis();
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
    return (await waitBlockedBy(holder)).pid;
  }
  // Same, also reporting the lock type the waiter requested, so a proof can
  // name WHICH lock it waits on (advisory chain, tuple, transaction id).
  async function waitBlockedBy(holder: number) {
    const until = performance.now() + 6000;
    do {
      const [row] = await inspector`select l.pid::int as pid, a.usename::text as role,
        l.locktype::text as locktype
        from pg_locks l join pg_stat_activity a on a.pid = l.pid
        where not l.granted and ${holder}::int = any(pg_blocking_pids(l.pid)) limit 1`;
      if (row) {
        expect(row.role).toBe(roles.app);
        expect(Number(row.pid)).not.toBe(holder);
        return { pid: Number(row.pid), locktype: String(row.locktype) };
      }
      await Bun.sleep(15);
    } while (performance.now() < until);
    throw new Error("Did not observe a backend blocked by the paused production transaction");
  }
  const target = "0x0000000000000000000000000000000000000002";
  async function fixture(
    threshold = 2,
    venue: string | null = null,
    options: { broadcast?: boolean; cap?: boolean } = {},
  ) {
    const tenantId = `q-${crypto.randomUUID()}`,
      agentId = `a-${crypto.randomUUID()}`;
    accountedAgents.push(agentId);
    const key = generatePrivateKey(),
      account = privateKeyToAccount(key);
    const users = Array.from({ length: 4 }, () => crypto.randomUUID());
    const { signAccessToken } = await import("@stwd/auth");
    const tokens = await Promise.all(
      users.map((userId) =>
        signAccessToken({
          tenantId,
          userId,
          address: account.address,
          mfaVerifiedAt: Date.now(),
        } as never),
      ),
    );
    await inspector.begin(async (tx) => {
      await tx`insert into tenants (id,name,api_key_hash) values (${tenantId},'Quorum',${tenantId})`;
      for (const id of users) {
        await tx`insert into users (id,email) values (${id},${`${id}@example.test`})`;
        await tx`insert into user_tenants (tenant_id,user_id,role) values (${tenantId},${id},'admin')`;
      }
      const cfg = {
        version: 1,
        pinnedAdminByChain: { "8453": target },
        officerUserIds: users,
        requiredApprovals: threshold,
        reviewDigestPolicy: "required",
      };
      await tx`insert into agents (id,tenant_id,name,wallet_address,is_protected,protected_config) values (${agentId},${tenantId},'Quorum',${account.address},true,${JSON.stringify(cfg)}::text::jsonb)`;
      const meta = {
        custody: "external",
        externalKey: {
          providerId: "quorum-test",
          keyId: agentId,
          signingAvailability: "provider-signing",
          exportablePrivateKey: false,
        },
      };
      await tx`insert into agent_wallets(agent_id,chain_family,address,venue,metadata) values (${agentId},'evm',${account.address},${venue},${JSON.stringify(meta)}::text::jsonb)`;
      await tx`insert into policies(id,agent_id,type,enabled,config) values (${crypto.randomUUID()},${agentId},'approved-addresses',true,${JSON.stringify({ addresses: [target], mode: "whitelist" })}::text::jsonb)`;
      if (options.cap)
        await tx`insert into policies(id,agent_id,type,enabled,config) values (${crypto.randomUUID()},${agentId},'spending-limit',true,'{"maxPerTx":"10","maxPerDay":"10","maxPerWeek":"10"}'::jsonb)`;
    });
    const effects = { calls: 0, accepted: 0, timeout: false };
    const client = await protectedQuorumPgClient(requestDb, key, async (phase) => {
      if (phase === "enter") {
        effects.calls++;
        if (effects.timeout) throw new Error("Provider acknowledgment unavailable");
      } else effects.accepted++;
    });
    const request = {
      tenantId,
      agentId,
      chainId: 8453,
      to: target,
      value: options.cap ? "6" : "0",
      data: "0x1234",
      broadcast: options.broadcast ?? false,
      nonce: 0,
      ...(venue ? { venue, walletAddress: account.address } : {}),
    };
    const response = await client.request(`/vault/${agentId}/sign`, tokens[0]!, tenantId, request);
    // Report the handler's error code alongside the status so a fixture
    // failure names its cause instead of a bare 500.
    expect({ status: response.status, code: response.headers.get(ERROR_CODE_HEADER) }).toEqual({
      status: 202,
      code: null,
    });
    const { data } = (await response.json()) as { data: { txId: string; reviewDigest: string } };
    const path = `/vault/${agentId}/approve/${data.txId}`;
    const vote = (n: number, digest = data.reviewDigest, rollback = false) =>
      client.request(path, tokens[n]!, tenantId, { reviewDigest: digest }, { rollback });
    const inspect = async () => {
      const [row] =
        await inspector`select q.id as queue,q.status as status,q.consumed_at is not null as spent,q.consumed_by,q.resolved_by,q.resolved_by_id,q.officer_approvals as votes,t.status as result,t.tx_hash as hash,t.action_payload->'protectedSpendReservation'->>'state' as reservation,t.action_payload->>'recoveryEffectsState' as accounting,t.signed_artifact_evidence is not null as evidence,(select count(*)::int from audit_events where tenant_id=${tenantId} and resource_id=t.id and action='vault.approve.protected_claimed') as decisions,(select count(*)::int from execution_authorization_nonces where approval_id=q.id and status='consumed') as nonces from approval_queue q join transactions t on t.id=q.tx_id and t.agent_id=q.agent_id where t.id=${data.txId}`;
      if (!row) throw new Error("Missing proposal");
      return row;
    };
    return {
      tenantId,
      agentId,
      key,
      users,
      tokens,
      client,
      effects,
      request,
      vote,
      inspect,
      path,
      ...data,
    };
  }
  test("competing last votes expose the full quorum, resolver, nonce and audit before the venue signer", async () => {
    const f = await fixture(2, "hyperliquid"),
      locked = barrier(),
      committed = barrier();
    expect((await f.vote(0)).status).toBe(403);
    expect((await f.vote(2, "wrong")).status).toBe(409);
    expect((await f.vote(1)).status).toBe(200);
    expect((await f.vote(1)).status).toBe(409);
    const winner = observeProtectedVoteForTests(
      (p) =>
        p === "locked" ? locked.hook() : p === "committed" ? committed.hook() : Promise.resolve(),
      () => f.vote(2),
    );
    let loser: Promise<Response> | undefined;
    try {
      const i = await locked.reached;
      loser = f.vote(3);
      const other = await waiterBlockedBy(i);
      expect(other).not.toBe(i);
      locked.release();
      const r = await committed.reached;
      expect(r).not.toBe(i);
      const observer = Number((await inspector`select pg_backend_pid() as pid`)[0]?.pid);
      expect(new Set([observer, r, i]).size).toBe(3);
      expect(f.effects.calls).toBe(0);
      const row = await f.inspect();
      expect(row).toMatchObject({
        status: "approved",
        spent: true,
        consumed_by: "steward-protected-signer",
        resolved_by: `user:${f.users[2]}`,
        resolved_by_id: f.users[2],
        result: "pending",
        decisions: 1,
        nonces: 1,
      });
      expect(row.votes.map((v: { userId: string }) => v.userId)).toEqual([f.users[1], f.users[2]]);
    } finally {
      locked.release();
      committed.release();
    }
    expect((await winner).status).toBe(200);
    expect((await loser)!.status).toBe(409);
    expect(f.effects).toMatchObject({ calls: 1, accepted: 1 });
    expect(await f.inspect()).toMatchObject({ result: "signed", evidence: true });
  }, 30000);
  test("two votes starting two short both persist, with exactly one dispatch", async () => {
    const f = await fixture(),
      hold = barrier();
    const first = observeProtectedVoteForTests(
      (p) => (p === "locked" ? hold.hook() : Promise.resolve()),
      () => f.vote(1),
    );
    let second: Promise<Response> | undefined;
    try {
      const pid = await hold.reached;
      second = f.vote(2);
      await waiterBlockedBy(pid);
    } finally {
      hold.release();
    }
    expect((await first).status).toBe(200);
    expect((await second)!.status).toBe(200);
    expect(f.effects.calls).toBe(1);
    expect((await f.inspect()).votes).toHaveLength(2);
  }, 20000);
  test("foreign tenant neither sees nor votes the linked row with its app login", async () => {
    const f = await fixture(1),
      foreign = await fixture(1);
    const res = await foreign.client.request(f.path, foreign.tokens[1]!, foreign.tenantId, {
      reviewDigest: f.reviewDigest,
    });
    expect(res.status).toBe(404);
    await app.begin(async (tx) => {
      await tx`select set_config('steward.tenant_id',${foreign.tenantId},true)`;
      expect(await tx`select id from transactions where id=${f.txId}`).toHaveLength(0);
      expect(await tx`select id from approval_queue where tx_id=${f.txId}`).toHaveLength(0);
    });
    expect(await f.inspect()).toMatchObject({ spent: false, votes: [], nonces: 0, decisions: 0 });
  });
  for (const stage of ["nonce", "audit"] as const)
    test(`${stage} failure rolls back the vote, claim and authorization`, async () => {
      const f = await fixture(1);
      const table = stage === "audit" ? "audit_events" : "execution_authorization_nonces";
      const predicate =
        stage === "audit"
          ? "NEW.action = 'vault.approve.protected_claimed'"
          : "NEW.status = 'consumed'";
      await inspector.unsafe(
        `create function pg_claim_refusal() returns trigger language plpgsql as $$ begin raise exception 'fixture refusal'; end $$`,
      );
      try {
        await inspector.unsafe(
          `create trigger pg_claim_refusal before ${stage === "audit" ? "insert" : "update"} on ${table} for each row when (${predicate}) execute function pg_claim_refusal()`,
        );
        expect((await f.vote(1)).status).not.toBe(200);
        expect(await f.inspect()).toMatchObject({
          status: "pending",
          result: "pending",
          spent: false,
          decisions: 0,
          votes: [],
          nonces: 0,
        });
        expect(f.effects.calls).toBe(0);
      } finally {
        await inspector.unsafe(`drop trigger if exists pg_claim_refusal on ${table}`);
        await inspector.unsafe(`drop function pg_claim_refusal()`);
      }
    });
  test("request rollback cannot erase signed-only evidence or reopen the vote", async () => {
    const f = await fixture(1);
    expect((await f.vote(1, f.reviewDigest, true)).status).toBe(500);
    expect(await f.inspect()).toMatchObject({
      result: "signed",
      evidence: true,
      spent: true,
      decisions: 1,
    });
    expect((await f.vote(2)).status).toBe(409);
    expect(f.effects.calls).toBe(1);
  });
  test("an ambiguous provider error is spent and never signs again", async () => {
    const f = await fixture(1);
    f.effects.timeout = true;
    const res = await f.vote(1);
    expect(res.status).toBe(409);
    expect(await res.json()).toMatchObject({ code: "outcome_unknown" });
    expect(await f.inspect()).toMatchObject({ result: "outcome_unknown", spent: true });
    expect((await f.vote(2)).status).toBe(409);
    expect(f.effects.calls).toBe(1);
  });
  for (const stop of ["committed", "accepted"] as const)
    test(`killed at ${stop}: a new request only reconciles, never takes over`, async () => {
      const f = await fixture(1, null, { broadcast: stop === "accepted" });
      const reached = Promise.withResolvers<number>();
      let calls = 0;
      const child = Bun.spawn(
        ["bun", new URL("./protected-quorum-pg-worker.ts", import.meta.url).pathname],
        {
          env: { ...process.env, NODE_ENV: "test", DATABASE_URL: login(roles.app) },
          stdin: "pipe",
          stdout: "ignore",
          stderr: "pipe",
          ipc(message) {
            const m = message as { phase?: string; pid?: number };
            if (m.phase === "enter") calls++;
            if (m.phase === stop && m.pid) reached.resolve(m.pid);
          },
        },
      );
      child.stdin.write(
        JSON.stringify({
          stop,
          key: f.key,
          token: f.tokens[1],
          tenantId: f.tenantId,
          path: f.path,
          digest: f.reviewDigest,
        }),
      );
      child.stdin.end();
      let pid: number;
      try {
        pid = await Promise.race([
          reached.promise,
          child.exited.then(() => {
            throw new Error("Worker exited before barrier");
          }),
          Bun.sleep(10000).then(() => {
            throw new Error("Worker failed to reach barrier");
          }),
        ]);
        expect(await f.inspect()).toMatchObject({
          spent: true,
          result: "pending",
          decisions: 1,
          nonces: 1,
        });
        if (stop === "accepted") expect((await f.inspect()).hash).toMatch(/^0x[0-9a-f]{64}$/);
        expect(calls).toBe(stop === "accepted" ? 1 : 0);
      } finally {
        child.kill("SIGKILL");
        await child.exited;
      }
      const until = performance.now() + 5000;
      for (;;) {
        const [row] =
          await inspector`select exists(select from pg_stat_activity where pid=${pid}) as alive`;
        if (!row?.alive) break;
        if (performance.now() > until) throw new Error("Worker backend still alive");
        await Bun.sleep(10);
      }
      const res = await f.vote(2);
      expect(res.status).toBe(409);
      expect(await res.json()).toMatchObject({ code: "outcome_unknown" });
      expect(await f.inspect()).toMatchObject({
        result: "outcome_unknown",
        spent: true,
        decisions: 1,
      });
      await expect(
        f.client.run(async () => {
          const { withAuthenticatedTenantDatabase } = await import("../services/context");
          return withAuthenticatedTenantDatabase(
            f.tenantId,
            "session-jwt",
            f.users[2]!,
            () => f.client.raw.signTransaction(f.request),
            f.users[2],
          );
        }),
      ).rejects.toThrow("PROTECTED_AGENT_IMMUTABLE");
      expect(f.effects.calls).toBe(0);
    }, 25000);
  for (const [venue, expected] of [
    [null, 2],
    ["hyperliquid", 3],
  ] as const)
    test(`connection high water for ${venue ?? "unscoped"} signing`, async () => {
      const f = await fixture(1, venue);
      let peak = 0;
      const res = await observeProtectedVoteForTests(
        async (phase) => {
          if (phase !== "locked" && phase !== "recording") return;
          const [row] =
            await inspector`select count(*)::int as n from pg_stat_activity a where a.datname=${database} and a.usename=${roles.app} and (a.state <> 'idle' or exists (select from pg_locks l where l.pid=a.pid and l.locktype='advisory' and l.granted))`;
          peak = Math.max(peak, Number(row?.n));
        },
        () => f.vote(1),
      );
      expect(res.status).toBe(200);
      console.info(`[quorum-claim-pool] scope=${venue ?? "unscoped"} observed_peak=${peak}`);
      expect(peak).toBe(expected);
    });
  test("saturated pool denies a vote before nonce, claim or signer", async () => {
    const f = await fixture(1);
    const single = createDb(login(roles.app), options);
    try {
      const client = await protectedQuorumPgClient(single.db, f.key, async () => {
        throw new Error("unexpected dispatch");
      });
      const start = performance.now();
      const res = await client.request(f.path, f.tokens[1]!, f.tenantId, {
        reviewDigest: f.reviewDigest,
      });
      expect(res.status).toBe(503);
      expect(performance.now() - start).toBeLessThan(5000);
      expect(await f.inspect()).toMatchObject({ spent: false, nonces: 0, decisions: 0, votes: [] });
    } finally {
      await single.client.end({ timeout: 2 });
    }
  }, 10000);
  async function onUnit<T>(f: Awaited<ReturnType<typeof fixture>>, op: () => Promise<T>) {
    const { withAuthenticatedTenantDatabase } = await import("../services/context");
    return f.client.run(() =>
      withAuthenticatedTenantDatabase(f.tenantId, "session-jwt", f.users[1]!, op, f.users[1]),
    );
  }
  for (const first of ["expiry", "vote"] as const)
    test(`${first} first: transaction expiry and the deciding vote exclude each other`, async () => {
      const f = await fixture(1),
        held = barrier();
      // A deterministic maintenance cutoff permits both lock orders without a
      // race against the CI clock. Both workers use the production expiry CAS.
      const deadline = new Date(Date.now() + 60000);
      await inspector`update approval_queue set expires_at=${deadline} where tx_id=${f.txId}`;
      const expire = () =>
        onUnit(f, () =>
          withOrderedAuditedTransaction(f.tenantId, async (tx, audit) => {
            const won = await expireDueProtectedProposal(
              tx as OrderedTx,
              audit,
              { ...f, userId: f.users[1]! },
              deadline,
            );
            if (first === "expiry") await held.hook();
            return won;
          }),
        );
      const vote = () =>
        observeProtectedVoteForTests(
          (p) => (first === "vote" && p === "locked" ? held.hook() : Promise.resolve()),
          () => f.vote(1),
        );
      let expiry: Promise<boolean> | undefined, officer: Promise<Response> | undefined;
      if (first === "vote") officer = vote();
      else expiry = expire();
      try {
        const pid = await held.reached;
        if (first === "vote") expiry = expire();
        else officer = vote();
        await waiterBlockedBy(pid);
      } finally {
        held.release();
      }
      expect(await expiry).toBe(first === "expiry");
      expect((await officer)!.status).toBe(first === "expiry" ? 409 : 200);
      expect(await f.inspect()).toMatchObject(
        first === "expiry"
          ? { status: "expired", spent: false, result: "rejected", decisions: 0 }
          : { status: "approved", spent: true, result: "signed", decisions: 1 },
      );
      expect(f.effects.calls).toBe(first === "expiry" ? 0 : 1);
    }, 25000);
  test("a generic lifecycle writer waits for the deciding unit and is refused the consumed claim", async () => {
    const f = await fixture(1),
      held = barrier();
    // The vote holds the linked row, unconsumed, when the generic writer
    // arrives. The guard takes the same row lock, so it must wait, and its
    // second statement must observe the committed consumption.
    const officer = observeProtectedVoteForTests(
      (p) => (p === "locked" ? held.hook() : Promise.resolve()),
      () => f.vote(1),
    );
    let generic: Promise<Response> | undefined;
    try {
      const pid = await held.reached;
      expect(await f.inspect()).toMatchObject({ spent: false, result: "pending" });
      generic = f.client.request(
        `/vault/${f.agentId}/transactions/${f.txId}/lifecycle`,
        f.tokens[2]!,
        f.tenantId,
        { type: "transaction.failed", reason: "generic relabel" },
      );
      await waiterBlockedBy(pid);
    } finally {
      held.release();
    }
    expect((await officer).status).toBe(200);
    const refused = await generic!;
    expect(refused.status).toBe(409);
    expect(await refused.json()).toMatchObject({ code: "PROTECTED_CLAIM_OWNED" });
    expect(await f.inspect()).toMatchObject({
      status: "approved",
      spent: true,
      result: "signed",
      evidence: true,
      decisions: 1,
    });
    // Refused before any lifecycle evidence was appended for the claimed row.
    const [{ n }] =
      await inspector`select count(*)::int as n from audit_events where tenant_id=${f.tenantId} and resource_id=${f.txId} and action like 'transaction.%'`;
    expect(n).toBe(0);
    expect(f.effects.calls).toBe(1);
  }, 25000);
  test("deletion waits for the deciding unit and refuses the protected generation", async () => {
    const { deleteAgentAuthority } = await import("../services/agent-deletion");
    const f = await fixture(1),
      held = barrier();
    const officer = observeProtectedVoteForTests(
      (p) => (p === "locked" ? held.hook() : Promise.resolve()),
      () => f.vote(1),
    );
    let deleting: Promise<string> | undefined;
    try {
      const pid = await held.reached;
      deleting = onUnit(f, () =>
        deleteAgentAuthority({
          tenantId: f.tenantId,
          agentId: f.agentId,
          completionAudit: {
            tenantId: f.tenantId,
            actorType: "user",
            actorId: f.users[1],
            action: "agent.delete",
            resourceType: "agent",
            resourceId: f.agentId,
          },
        }),
      );
      await waiterBlockedBy(pid);
    } finally {
      held.release();
    }
    expect(await deleting).toBe("protected");
    expect((await officer).status).toBe(200);
    expect(await f.inspect()).toMatchObject({ spent: true, result: "signed", decisions: 1 });
    expect(f.effects.calls).toBe(1);
  }, 25000);
  test("admin holding the authority lock refuses a stale posture before the officer proceeds", async () => {
    const f = await fixture(1);
    const [original] = await inspector`select protected_config from agents where id=${f.agentId}`;
    await inspector`update agents set is_protected=false,protected_config=null where id=${f.agentId}`;
    let admin: Promise<Response> | undefined, officer: Promise<Response> | undefined;
    await app2.begin(async (chain) => {
      await chain`select pg_advisory_xact_lock(hashtextextended(${"steward_audit_" + f.tenantId},0))`;
      let adminPid = 0;
      await app.begin(async (row) => {
        await row`select set_config('steward.tenant_id',${f.tenantId},true)`;
        await row`update agents set is_protected=true,protected_config=${JSON.stringify(original!.protected_config)}::text::jsonb where id=${f.agentId}`;
        admin = f.client.request(`/agents/${f.agentId}/policies/rules`, f.tokens[1]!, f.tenantId, {
          type: "allowed-chains",
          enabled: true,
          config: { chains: ["eip155:8453"] },
        });
        adminPid = await waiterBlockedBy(appPid);
      });
      expect(await waiterBlockedBy(app2Pid)).toBe(adminPid);
      officer = f.vote(2);
      await waiterBlockedBy(adminPid);
    });
    expect((await admin)!.status).toBe(403);
    expect((await officer)!.status).toBe(200);
    const rules = await inspector`select type from policies where agent_id=${f.agentId}`;
    expect(rules.map((row) => row.type)).toEqual(["approved-addresses"]);
    expect(await f.inspect()).toMatchObject({ spent: true, result: "signed", decisions: 1 });
  }, 30000);
  test("direct signer waiting on recreation never sees a signable new-generation key", async () => {
    const f = await fixture(1);
    const [original] = await inspector`select protected_config from agents where id=${f.agentId}`;
    await inspector`update agents set is_protected=false,protected_config=null where id=${f.agentId}`;
    let direct: Promise<string> | undefined;
    // The old row is visible as unprotected before the writer commits. The
    // locked statement must see its removal (or the protected replacement).
    await app.begin(async (writer) => {
      await writer`select set_config('steward.tenant_id',${f.tenantId},true)`;
      await writer`delete from agents where id=${f.agentId}`;
      await writer`insert into agents(id,tenant_id,name,wallet_address,is_protected,protected_config) values (${f.agentId},${f.tenantId},'Recreated',${target},true,${JSON.stringify(original!.protected_config)}::text::jsonb)`;
      direct = onUnit(f, () => f.client.raw.signTransaction(f.request));
      direct.catch(() => {});
      await waiterBlockedBy(appPid);
    });
    await expect(direct!).rejects.toThrow();
    expect(f.effects.calls).toBe(0);
    await expect(onUnit(f, () => f.client.raw.signTransaction(f.request))).rejects.toThrow(
      "PROTECTED_AGENT_IMMUTABLE",
    );
  });
  for (const change of ["generation", "binding", "payload"] as const)
    test(`${change} changed after commit: refuse before dispatch without reopening`, async () => {
      const f = await fixture(1),
        post = barrier();
      const vote = observeProtectedVoteForTests(
        (p) => (p === "committed" ? post.hook() : Promise.resolve()),
        () => f.vote(1),
      );
      try {
        await post.reached;
        if (change === "generation")
          await inspector`update agents set name='replacement' where id=${f.agentId}`;
        else if (change === "payload")
          await inspector`update transactions set action_payload=jsonb_set(action_payload,'{nonce}','99') where id=${f.txId}`;
        else
          await inspector`update agent_wallets set metadata=jsonb_set(metadata,'{externalKey,version}','"new"') where agent_id=${f.agentId}`;
      } finally {
        post.release();
      }
      expect((await vote).status).toBe(409);
      expect(await f.inspect()).toMatchObject({
        spent: true,
        result: "failed",
        decisions: 1,
        nonces: 1,
      });
      expect(f.effects.calls).toBe(0);
      expect((await f.vote(2)).status).toBe(409);
    });
  test("signed broadcast evidence and accounting survive R; duplicate reads the recorded hash", async () => {
    const f = await fixture(1, null, { broadcast: true });
    expect((await f.vote(1, f.reviewDigest, true)).status).toBe(500);
    const row = await f.inspect();
    expect(row).toMatchObject({
      spent: true,
      result: "broadcast",
      decisions: 1,
      nonces: 1,
      reservation: "settled",
      accounting: "complete",
    });
    expect(row.hash).toMatch(/^0x[0-9a-f]{64}$/);
    const duplicate = await f.vote(2);
    expect(duplicate.status).toBe(200);
    expect(await duplicate.json()).toMatchObject({ data: { txId: f.txId, txHash: row.hash } });
    expect(f.effects.calls).toBe(1);
    // Zero value: one aggregation event, no USD debit, and the duplicate
    // read did not record a second event.
    await expectAccountingRecordedOnce(f.agentId, f.txId, { spend: false });
  });
  test("a receipt-reconciled claim repairs pending accounting once on retry with no new permit", async () => {
    const f = await fixture(1, null, { broadcast: true });
    f.effects.timeout = true;
    expect((await f.vote(1)).status).toBe(409);
    expect(await f.inspect()).toMatchObject({ spent: true, result: "outcome_unknown", nonces: 1 });
    const calls = f.effects.calls;
    // The poller's exact-hash success receipt promotes the row and settles the
    // reservation without signedAt; accounting is still pending.
    const hash = `0x${"cd".repeat(32)}`;
    await inspector`update transactions set status='confirmed',tx_hash=${hash},signed_at=null,action_payload=jsonb_set(jsonb_set(jsonb_set(action_payload,'{protectedSpendReservation,state}','"settled"'),'{recoveryEffectsState}','"pending"'),'{lifecyclePolling}','{"receiptStatus":"success","blockNumber":"100"}') where id=${f.txId}`;
    // A receipt not bound to the row's exact hash proves nothing: the legacy
    // shape and a receipt verified for another hash both fail closed.
    expect((await f.vote(3)).status).toBe(409);
    await inspector`update transactions set action_payload=jsonb_set(action_payload,'{lifecyclePolling,receiptHash}',to_jsonb(${`0x${"ef".repeat(32)}`}::text)) where id=${f.txId}`;
    expect((await f.vote(3)).status).toBe(409);
    await inspector`update transactions set action_payload=jsonb_set(action_payload,'{lifecyclePolling,receiptHash}',to_jsonb(${hash}::text)) where id=${f.txId}`;
    const [{ consumed_at: consumedAt }] =
      await inspector`select consumed_at from approval_queue where tx_id=${f.txId}`;
    const retry = await f.vote(2);
    expect(retry.status).toBe(200);
    expect(await retry.json()).toMatchObject({ data: { txId: f.txId, txHash: hash } });
    const [first] =
      await inspector`select action_payload->>'recoveryEffectsCompletedAt' as done,signed_at from transactions where id=${f.txId}`;
    expect(first?.done).toEqual(expect.any(String));
    expect(first?.signed_at).toBeNull();
    expect((await f.vote(3)).status).toBe(200);
    const [second] =
      await inspector`select action_payload->>'recoveryEffectsCompletedAt' as done from transactions where id=${f.txId}`;
    expect(second?.done).toBe(first?.done);
    expect(await f.inspect()).toMatchObject({
      spent: true,
      result: "confirmed",
      accounting: "complete",
      reservation: "settled",
      nonces: 1,
      decisions: 1,
    });
    const [{ consumed_at: after }] =
      await inspector`select consumed_at from approval_queue where tx_id=${f.txId}`;
    expect(after).toEqual(consumedAt);
    expect(f.effects.calls).toBe(calls);
    await expectAccountingRecordedOnce(f.agentId, f.txId, { spend: false });
  });
  test("a signed-only claim found landed stages its debit atomically and the officer retry completes it", async () => {
    const f = await fixture(1);
    expect((await f.vote(1)).status).toBe(200);
    expect(await f.inspect()).toMatchObject({ result: "signed", accounting: null, spent: true });
    // The artifact was published externally. Only the chain inspection is
    // replaced; the route, its guard and its audited unit are production.
    const raw = f.client.raw as unknown as { inspectEvmSignedArtifact: unknown };
    const original = raw.inspectEvmSignedArtifact;
    raw.inspectEvmSignedArtifact = async () => ({ result: "landed_confirmed" });
    try {
      const landed = await f.client.request(
        `/vault/${f.agentId}/transactions/${f.txId}/retire-signed`,
        f.tokens[2]!,
        f.tenantId,
        { reason: "artifact published externally" },
      );
      expect(landed.status).toBe(409);
      expect(await landed.json()).toMatchObject({ data: { txId: f.txId, status: "confirmed" } });
    } finally {
      raw.inspectEvmSignedArtifact = original;
    }
    const [staged] =
      await inspector`select action_payload->>'recoveryEffectsEventId' as event,action_payload->'signedArtifactResolution'->>'result' as resolution from transactions where id=${f.txId}`;
    expect(staged).toMatchObject({ event: `vault:${f.txId}`, resolution: "landed_confirmed" });
    // The worker died before completion: the durable intent is still pending
    // and gates the agent. The same-proposal officer retry repairs it once.
    await inspector`update transactions set action_payload=jsonb_set(action_payload,'{recoveryEffectsState}','"pending"') - 'recoveryEffectsCompletedAt' where id=${f.txId}`;
    const [{ gated }] =
      await inspector`select count(*)::int as gated from transactions t join approval_queue q on q.tx_id=t.id and q.agent_id=t.agent_id where t.id=${f.txId} and q.consumed_at is not null and t.status in ('broadcast','confirmed') and coalesce(t.action_payload->>'recoveryEffectsState','') <> 'complete'`;
    expect(gated).toBe(1);
    const retry = await f.vote(3);
    expect(retry.status).toBe(200);
    expect(await f.inspect()).toMatchObject({
      spent: true,
      result: "confirmed",
      accounting: "complete",
      reservation: "settled",
      nonces: 1,
      decisions: 1,
    });
    expect(f.effects.calls).toBe(1);
    // The landed transition completed accounting once before the simulated
    // revert to pending; the retry re-runs it under the same event id, and
    // Redis records the event exactly once.
    await expectAccountingRecordedOnce(f.agentId, f.txId, { spend: false });
  });
  test("pending claim reserves the cap and ambiguous completion does not release it", async () => {
    const f = await fixture(1, null, { cap: true });
    const queued = await f.client.request(`/vault/${f.agentId}/sign`, f.tokens[0]!, f.tenantId, {
      ...f.request,
      data: "0x5678",
    });
    expect(queued.status).toBe(202);
    const { data: second } = (await queued.json()) as {
      data: { txId: string; reviewDigest: string };
    };
    const voteSecond = () =>
      f.client.request(`/vault/${f.agentId}/approve/${second.txId}`, f.tokens[2]!, f.tenantId, {
        reviewDigest: second.reviewDigest,
      });
    const hold = barrier();
    f.effects.timeout = true;
    const first = observeProtectedVoteForTests(
      (p) => (p === "committed" ? hold.hook() : Promise.resolve()),
      () => f.vote(1),
    );
    try {
      await hold.reached;
      expect(await f.inspect()).toMatchObject({ result: "pending", reservation: "held" });
      expect((await voteSecond()).status).toBe(403);
    } finally {
      hold.release();
    }
    expect((await first).status).toBe(409);
    expect(await f.inspect()).toMatchObject({ result: "outcome_unknown", reservation: "held" });
    expect((await voteSecond()).status).toBe(403);
    expect(f.effects.calls).toBe(1);
  });
  test("lost acknowledgment verifies the committed claim but releases no permit", async () => {
    const f = await fixture(1);
    const response = await observeProtectedVoteForTests(
      async (phase) => {
        if (phase === "commit_returned") throw new Error("Lost commit acknowledgment");
      },
      () => f.vote(1),
    );
    expect(response.status).toBe(409);
    expect(await response.json()).toMatchObject({ code: "outcome_unknown" });
    expect(await f.inspect()).toMatchObject({
      spent: true,
      nonces: 1,
      decisions: 1,
      result: "outcome_unknown",
      reservation: "held",
    });
    expect(f.effects.calls).toBe(0);
  });
  test("a changed locked transaction digest records neither vote nor claim", async () => {
    const f = await fixture(1);
    await inspector`update transactions set data='0x5678' where id=${f.txId}`;
    const res = await f.vote(1);
    expect(res.status).toBe(409);
    expect(await res.json()).toMatchObject({ code: "REVIEW_DIGEST_MISMATCH" });
    expect(await f.inspect()).toMatchObject({
      status: "pending",
      spent: false,
      result: "pending",
      votes: [],
      nonces: 0,
      decisions: 0,
    });
    expect(f.effects.calls).toBe(0);
  });

  test("poll A then B releases the audit chain before contending with mounted replace on B", async () => {
    const poller = await import("../services/transaction-receipt-poller");
    const f = await fixture(1);
    const a = crypto.randomUUID();
    const b = crypto.randomUUID();
    const hashA = `0x${"a1".repeat(32)}`;
    const hashB = `0x${"b2".repeat(32)}`;
    const replacementTxHash = `0x${"c3".repeat(32)}`;
    // Ordinary broadcast rows, neither linked to the fixture's protected proposal.
    await inspector`insert into transactions
      (id,agent_id,status,to_address,value,chain_id,tx_hash,action_type,action_payload,created_at) values
      (${a},${f.agentId},'broadcast',${target},'1',8453,${hashA},'transaction','{}',now()-interval '2 minutes'),
      (${b},${f.agentId},'broadcast',${target},'1',8453,${hashB},'transaction','{}',now()-interval '1 minute')`;
    const lookups: string[] = [];
    const pollOptions = {
      minConfirmations: 1,
      clientFactory: () => ({
        async getTransactionReceipt({ hash }: { hash: `0x${string}` }) {
          lookups.push(hash);
          return {
            transactionHash: hash,
            status: "success",
            blockNumber: 100n,
            gasUsed: 21000n,
            effectiveGasPrice: 1n,
          } as never;
        },
        async getBlockNumber() {
          return 100n;
        },
      }),
    };
    const failures: unknown[] = [];
    poller.__setReceiptPollerSeamForTests(async (phase, detail) => {
      if (detail.tenantId === f.tenantId && phase === "row-failed") failures.push(detail.error);
    });
    const holder = createPostgresClient(isolatedUrl.href, options);
    let poll: ReturnType<typeof poller.pollTenantTransactionReceipts> | undefined;
    let replace: Promise<Response> | undefined;
    try {
      await holder.begin(async (tx) => {
        // Pause A's append after INSERT, while the tenant advisory is held.
        // This barrier works even on the original single-transaction poller.
        const [head] = await tx`select pg_backend_pid() as pid from audit_chain_heads
          where tenant_id=${f.tenantId} for update`;
        expect(head).toBeDefined();
        poll = poller.pollTenantTransactionReceipts(f.tenantId, pollOptions);
        const writer = await waitBlockedBy(Number(head?.pid));
        expect(writer.locktype).toBe("transactionid");
        expect(await grantedAdvisoryLocks(writer.pid)).toBeGreaterThan(0);
        expect(lookups).toEqual([hashA]);
        replace = f.client.request(
          `/vault/${f.agentId}/transactions/${b}/replace`,
          f.tokens[1]!,
          f.tenantId,
          { replacementTxHash },
        );
        const waiting = await waitBlockedBy(writer.pid);
        expect(waiting.locktype).toBe("advisory");
        // The replace guard has locked B before its audit. Check the row
        // itself rather than inferring ownership from the advisory wait.
        expect(
          await tx`select id from transactions where id=${b} for update skip locked`,
        ).toHaveLength(0);
      });
      // The old batch now waits on B's cursor with A's chain still held.
      // The row unit instead commits A and loses the old-hash CAS on B.
      const [summary, response] = await Promise.all([poll!, replace!]);
      expect(errorCodeOf(response)).toEqual({ status: 200, code: null });
      expect(failures).toEqual([]);
      expect(summary).toEqual({ checked: 2, confirmed: 1, reverted: 0, pending: 0, skipped: 1 });
      expect(lookups).toEqual([hashA, hashB]);
    } finally {
      poller.__setReceiptPollerSeamForTests(null);
      await Promise.allSettled([poll, replace]);
      await holder.end({ timeout: 2 });
    }
    const rows =
      await inspector`select id,status,tx_hash,action_payload#>>'{lifecyclePolling,receiptHash}' as binding
      from transactions where id in (${a},${b}) order by created_at`;
    expect(rows.map((row) => ({ ...row }))).toEqual([
      { id: a, status: "confirmed", tx_hash: hashA, binding: hashA },
      { id: b, status: "broadcast", tx_hash: replacementTxHash, binding: null },
    ]);
    const audit = await inspector`select action from audit_events where tenant_id=${f.tenantId}
      and resource_id in (${a},${b}) order by seq`;
    expect(audit.map((row) => row.action)).toEqual([
      "transaction.confirmed",
      "transaction.replace.authorized",
      "transaction.replaced",
    ]);
  }, 30_000);

  // The scheduled receipt poller (design section 2): two schedulers visit the
  // same tied rows in opposite orders. Each row commits in its own short unit
  // (row, then audit chain), so neither ever holds one row while waiting on
  // another and no deadlock cycle can form.
  test("concurrent receipt schedulers in opposite row orders never deadlock and commit each row once", async () => {
    const poller = await import("../services/transaction-receipt-poller");
    const { runInternalJobForTenant } = await import("../services/tenant-job");
    const { verifyAuditChain } = await import("../services/audit");
    const tenantId = `rp-${crypto.randomUUID()}`;
    const agentId = `a-${crypto.randomUUID()}`;
    const ids = ["rp-row-a", "rp-row-b"].map((id) => `${id}-${suffix}`) as [string, string];
    const hashes = ["a1", "b2"].map((byte) => `0x${byte.repeat(32)}`);
    const tied = new Date("2026-03-01T00:00:00Z");
    await inspector.begin(async (tx) => {
      await tx`insert into tenants (id,name,api_key_hash) values (${tenantId},'Receipts',${tenantId})`;
      await tx`insert into agents (id,tenant_id,name,wallet_address) values (${agentId},${tenantId},'Receipts',${target})`;
      for (const [index, id] of ids.entries()) {
        await tx`insert into transactions (id,agent_id,status,to_address,value,chain_id,tx_hash,action_type,action_payload,created_at)
          values (${id},${agentId},'broadcast',${target},'1',8453,${hashes[index]!},'transaction','{"type":"transaction","broadcast":true}'::jsonb,${tied})`;
      }
      // A subscribed endpoint with an already sealed secret: each row unit
      // writes its delivery intent as the restricted app role, between the
      // row lock and the audit chain, and never writes the config row. The
      // legacy plaintext schedule is its own case below.
      await tx`insert into webhook_configs (tenant_id,url,secret,events)
        values (${tenantId},'https://receiver.example.test/receipts',${encryptWebhookSecret("receipt-endpoint-secret")},'["transaction.confirmed"]'::jsonb)`;
    });
    const client = {
      async getTransactionReceipt({ hash }: { hash: `0x${string}` }) {
        return {
          blockHash: `0x${"01".repeat(32)}`,
          blockNumber: 100n,
          status: "success",
          transactionHash: hash,
          gasUsed: 21_000n,
          effectiveGasPrice: 1n,
        } as never;
      },
      async getBlockNumber() {
        return 100n;
      },
    };
    const dispatched: string[] = [];
    const first = {
      clientFactory: () => client,
      dispatch: async (n: { type: string; data: Record<string, unknown> }) => {
        dispatched.push(`${n.data.transaction_id}:${n.type}`);
      },
    };
    const second = { ...first };
    // Selection is SKIP LOCKED and commits before any row unit, so both
    // schedulers hold the same tied batch. Each pauses after selecting.
    const firstSelected = barrier();
    const secondSelected = barrier();
    const holdFirstOnA = barrier();
    const holdSecondOnB = barrier();
    // Every row-unit error, captured before the batch reports it as skipped:
    // a lost compare-and-set returns normally, so this must stay empty.
    const rowFailures: Array<{ rowId?: string; code?: string }> = [];
    poller.__setReceiptPollerSeamForTests(async (phase, detail) => {
      if (detail.tenantId !== tenantId) return;
      if (phase === "row-failed") {
        rowFailures.push({
          rowId: detail.rowId,
          code: (detail.error as { code?: string } | undefined)?.code,
        });
        return;
      }
      if (phase === "selected") {
        expect([...(detail.rowIds ?? [])].sort()).toEqual([...ids].sort());
        if (detail.options === first) {
          await firstSelected.hook();
          return [ids[0], ids[1]];
        }
        await secondSelected.hook();
        return [ids[1], ids[0]];
      }
      if (phase !== "transition-audited") return;
      if (detail.options === first && detail.rowId === ids[0]) await holdFirstOnA.hook();
      if (detail.options === second && detail.rowId === ids[1]) await holdSecondOnB.hook();
    });
    const outcome = (run: Promise<unknown>) =>
      run.then(
        (value) => ({ ok: true as const, value }),
        (error: unknown) => ({ ok: false as const, code: (error as { code?: string })?.code }),
      );
    try {
      const runs = [outcome(poller.pollTenantTransactionReceipts(tenantId, first))];
      await firstSelected.reached;
      runs.push(outcome(poller.pollTenantTransactionReceipts(tenantId, second)));
      await secondSelected.reached;
      // First takes row A, appends its audit (chain lock) and pauses.
      firstSelected.release();
      const firstPid = await holdFirstOnA.reached;
      // Second takes row B, then waits for the chain the first holds. In the
      // old single-transaction batch the first would next wait on row B while
      // still holding the chain: a cycle, 40P01.
      secondSelected.release();
      // The first wait is on the audit chain (an advisory lock), not on a
      // config tuple: both delivery FK key shares on the sealed config are
      // compatible, and nothing writes the config row.
      const { pid: secondPid, locktype } = await waitBlockedBy(firstPid);
      expect(locktype).toBe("advisory");
      holdFirstOnA.release();
      // First committed A and released row A and the chain before touching
      // row B, so second now holds row B and the chain while first waits on
      // row B: one direction only, never a cycle. The waiter is whichever app
      // backend PostgreSQL reports as blocked by second's backend; a new unit
      // need not reuse first's connection.
      expect(await holdSecondOnB.reached).toBe(secondPid);
      const firstWaiter = await waiterBlockedBy(secondPid);
      expect(firstWaiter).not.toBe(secondPid);
      holdSecondOnB.release();
      const [one, two] = await Promise.all(runs);
      // No 40P01: both schedulers finish normally.
      expect(one).toEqual({
        ok: true,
        value: { checked: 2, confirmed: 1, reverted: 0, pending: 0, skipped: 1 },
      });
      expect(two).toEqual({
        ok: true,
        value: { checked: 2, confirmed: 1, reverted: 0, pending: 0, skipped: 1 },
      });
      // Each skip is a lost race, not a swallowed error (no 40P01 or other).
      expect(rowFailures).toEqual([]);
    } finally {
      // Never strand a paused production unit on an assertion failure.
      for (const gate of [firstSelected, secondSelected, holdFirstOnA, holdSecondOnB]) {
        gate.release();
      }
      poller.__setReceiptPollerSeamForTests(null);
    }
    const rows =
      await inspector`select id, status from transactions where agent_id=${agentId} order by id`;
    expect(rows.map((row) => ({ ...row }))).toEqual(
      [...ids].sort().map((id) => ({ id, status: "confirmed" })),
    );
    const audits = await inspector`select resource_id, action from audit_events
      where tenant_id=${tenantId} order by resource_id`;
    expect(audits.map((row) => ({ ...row }))).toEqual(
      [...ids].sort().map((resource_id) => ({ resource_id, action: "transaction.confirmed" })),
    );
    expect(dispatched.sort()).toEqual([...ids].sort().map((id) => `${id}:transaction.confirmed`));
    // Exactly one durable, due, unsent delivery per committed transition.
    const deliveries = await inspector`select event_type, status, attempts,
      payload->'data'->>'transaction_id' as transaction_id, secret like 'stwd_whsec_v1:%' as sealed
      from webhook_deliveries where tenant_id=${tenantId} order by transaction_id`;
    expect(deliveries.map((row) => ({ ...row }))).toEqual(
      [...ids].sort().map((transaction_id) => ({
        event_type: "transaction.confirmed",
        status: "pending",
        attempts: 0,
        transaction_id,
        sealed: true,
      })),
    );
    expect(
      await runInternalJobForTenant(tenantId, "receipt-chain-proof", () =>
        verifyAuditChain(tenantId, { requireHead: true }),
      ),
    ).toEqual({ valid: true, count: 2 });
  }, 40_000);

  // Shared setup for the delivery-intent schedules below: rows a restricted
  // app-role poller finalizes, with a scripted receipt per hash.
  function receiptClientFor(statusByHash: Record<string, "success" | "reverted">) {
    return {
      async getTransactionReceipt({ hash }: { hash: `0x${string}` }) {
        return {
          blockHash: `0x${"01".repeat(32)}`,
          blockNumber: 100n,
          status: statusByHash[hash.toLowerCase()] ?? "success",
          transactionHash: hash,
          gasUsed: 21_000n,
          effectiveGasPrice: 1n,
        } as never;
      },
      async getBlockNumber() {
        return 100n;
      },
    };
  }
  async function seedReceiptTenant(
    rows: Array<{ id: string; hash: string; userOperation?: boolean }>,
    configs: Array<{ url: string; secret: string; events: string[] }>,
    existing?: { tenantId: string; agentId: string },
  ) {
    const tenantId = existing?.tenantId ?? `rp-${crypto.randomUUID()}`;
    const agentId = existing?.agentId ?? `a-${crypto.randomUUID()}`;
    const configIds: string[] = [];
    await inspector.begin(async (tx) => {
      if (!existing) {
        await tx`insert into tenants (id,name,api_key_hash) values (${tenantId},'Receipts',${tenantId})`;
        await tx`insert into agents (id,tenant_id,name,wallet_address) values (${agentId},${tenantId},'Receipts',${target})`;
      }
      for (const row of rows) {
        const payload = row.userOperation
          ? { type: "user_operation", userOperationHash: `0x${"ab".repeat(32)}`, broadcast: true }
          : { type: "transaction", broadcast: true };
        await tx`insert into transactions (id,agent_id,status,to_address,value,chain_id,tx_hash,action_type,action_payload)
          values (${row.id},${agentId},'broadcast',${target},'1',8453,${row.hash},${row.userOperation ? "user_operation" : "transaction"},${JSON.stringify(payload)}::text::jsonb)`;
      }
      for (const config of configs) {
        const [created] = await tx`insert into webhook_configs (tenant_id,url,secret,events)
          values (${tenantId},${config.url},${config.secret},${JSON.stringify(config.events)}::text::jsonb) returning id`;
        configIds.push(String(created?.id));
      }
    });
    return { tenantId, agentId, configIds };
  }
  function sqlState(error: unknown): string | undefined {
    let current = error;
    for (let depth = 0; depth < 4 && current && typeof current === "object"; depth++) {
      const candidate = current as { code?: unknown; cause?: unknown };
      if (typeof candidate.code === "string") return candidate.code;
      current = candidate.cause;
    }
    return undefined;
  }
  async function receiptOutcome(tenantId: string, agentId: string) {
    const rows =
      await inspector`select id, status from transactions where agent_id=${agentId} order by id`;
    const audits = await inspector`select resource_id, action from audit_events
      where tenant_id=${tenantId} and resource_type='transaction' order by resource_id, action`;
    const deliveries = await inspector`select webhook_config_id::text as config, event_type,
      payload->'data'->>'transaction_id' as transaction_id, secret like 'stwd_whsec_v1:%' as sealed
      from webhook_deliveries where tenant_id=${tenantId} order by transaction_id, event_type`;
    const strip = <T extends object>(list: readonly T[]) => list.map((row) => ({ ...row }));
    return { rows: strip(rows), audits: strip(audits), deliveries: strip(deliveries) };
  }

  // Two legacy plaintext configs and two pollers whose events reach them in
  // opposite orders. A config-row compare-and-set upgrade would hold A while
  // waiting on B and vice versa (40P01). The poller writes only key shares.
  test("two pollers over two legacy plaintext configs in opposite event orders never deadlock", async () => {
    const poller = await import("../services/transaction-receipt-poller");
    const ids = ["lg-ok", "lg-rev"].map((id) => `${id}-${suffix}`) as [string, string];
    const hashes = [`0x${"c3".repeat(32)}`, `0x${"d4".repeat(32)}`] as [string, string];
    const { tenantId, agentId, configIds } = await seedReceiptTenant(
      ids.map((id, index) => ({ id, hash: hashes[index]!, userOperation: true })),
      [
        {
          url: "https://receiver.example.test/legacy-a",
          secret: "legacy-plaintext-a",
          events: ["transaction.confirmed", "user_operation.failed"],
        },
        {
          url: "https://receiver.example.test/legacy-b",
          secret: "legacy-plaintext-b",
          events: ["transaction.execution_reverted", "user_operation.completed"],
        },
      ],
    );
    const client = receiptClientFor({ [hashes[0]]: "success", [hashes[1]]: "reverted" });
    const ok = { clientFactory: () => client };
    const rev = { clientFactory: () => client };
    const okSelected = barrier();
    const okFirst = barrier();
    const revFirst = barrier();
    const rowFailures: Array<string | undefined> = [];
    poller.__setReceiptPollerSeamForTests(async (phase, detail) => {
      if (detail.tenantId !== tenantId) return;
      if (phase === "row-failed") {
        rowFailures.push(sqlState(detail.error));
        return;
      }
      if (phase === "selected") {
        if (detail.options === ok) {
          await okSelected.hook();
          return [ids[0]];
        }
        return [ids[1]];
      }
      if (phase !== "lifecycle-intent" || detail.stage !== "after") return;
      // Each poller pauses after its FIRST event's deliveries, so both hold
      // their first config before either writes its second.
      if (detail.options === ok && detail.eventType === "transaction.confirmed")
        await okFirst.hook();
      if (detail.options === rev && detail.eventType === "transaction.execution_reverted")
        await revFirst.hook();
    });
    try {
      const okRun = poller.pollTenantTransactionReceipts(tenantId, ok);
      await okSelected.reached;
      okSelected.release();
      await okFirst.reached;
      const revRun = poller.pollTenantTransactionReceipts(tenantId, rev);
      await revFirst.reached;
      // Both pollers hold their first event's delivery and FK key share.
      okFirst.release();
      revFirst.release();
      expect(await okRun).toMatchObject({ checked: 1, confirmed: 1 });
      expect(await revRun).toMatchObject({ checked: 1, reverted: 1 });
      expect(rowFailures).toEqual([]);
    } finally {
      for (const gate of [okSelected, okFirst, revFirst]) gate.release();
      poller.__setReceiptPollerSeamForTests(null);
    }
    const outcome = await receiptOutcome(tenantId, agentId);
    expect(outcome.rows).toEqual([
      { id: ids[0], status: "confirmed" },
      { id: ids[1], status: "failed" },
    ]);
    const [a, b] = configIds;
    expect(outcome.deliveries).toEqual([
      { config: a, event_type: "transaction.confirmed", transaction_id: ids[0], sealed: true },
      { config: b, event_type: "user_operation.completed", transaction_id: ids[0], sealed: true },
      {
        config: b,
        event_type: "transaction.execution_reverted",
        transaction_id: ids[1],
        sealed: true,
      },
      { config: a, event_type: "user_operation.failed", transaction_id: ids[1], sealed: true },
    ]);
    // The poller never rewrote a config row; the snapshots alone are sealed.
    const stored =
      await inspector`select secret from webhook_configs where tenant_id=${tenantId} order by url`;
    expect(stored.map((row) => row.secret)).toEqual(["legacy-plaintext-a", "legacy-plaintext-b"]);
  }, 30_000);

  // A config update concurrent with a subscribed poll. The poller holds its
  // row (8) and the delivery FK key share on the config (9) and next needs
  // the audit chain (10).
  // - An update of non-key columns locks the row FOR NO KEY UPDATE, which is
  //   compatible with that key share: it commits while the poll is paused.
  // - An update of the url (a unique index column) needs FOR UPDATE. It must
  //   take the config row before the chain; taking the chain first closes a
  //   cycle with the poller.
  test("a webhook config update concurrent with a subscribed poll commits both, config before audit", async () => {
    const poller = await import("../services/transaction-receipt-poller");
    const f = await fixture(1);
    const rowId = `cfg-race-${suffix}`;
    const { configIds } = await seedReceiptTenant(
      [{ id: rowId, hash: `0x${"e5".repeat(32)}` }],
      [
        {
          url: "https://receiver.example.test/config-race",
          secret: encryptWebhookSecret("config-race-secret"),
          events: ["transaction.confirmed"],
        },
      ],
      { tenantId: f.tenantId, agentId: f.agentId },
    );
    const configId = configIds[0]!;
    const options = { clientFactory: () => receiptClientFor({}) };
    const held = barrier();
    const rowFailures: Array<string | undefined> = [];
    poller.__setReceiptPollerSeamForTests(async (phase, detail) => {
      if (detail.tenantId !== f.tenantId) return;
      if (phase === "row-failed") {
        rowFailures.push(sqlState(detail.error));
        return;
      }
      if (phase === "selected") return [rowId];
      if (phase === "lifecycle-intent" && detail.stage === "after") await held.hook();
    });
    let update: Promise<Response> | undefined;
    const movedUrl = `https://93.184.216.34/config-race-moved-${suffix}`;
    try {
      const run = poller.pollTenantTransactionReceipts(f.tenantId, options);
      const pollerPid = await held.reached;
      const described = await f.client.request(
        `/webhooks/${configId}`,
        f.tokens[1]!,
        f.tenantId,
        { description: "rotated during a poll" },
        { method: "PUT" },
      );
      expect(described.status).toBe(200);
      update = f.client.request(
        `/webhooks/${configId}`,
        f.tokens[1]!,
        f.tenantId,
        { url: movedUrl },
        { method: "PUT" },
      );
      // The url update waits on the config row the poller key-shares, holding
      // no audit chain lock yet: no advisory lock is held by its backend.
      const { pid: updatePid, locktype } = await waitBlockedBy(pollerPid);
      expect(locktype).not.toBe("advisory");
      const [chain] = await inspector`select count(*)::int as n from pg_locks
        where pid=${updatePid} and locktype='advisory' and granted`;
      expect(chain?.n).toBe(0);
      held.release();
      expect(await run).toMatchObject({ checked: 1, confirmed: 1 });
      expect((await update).status).toBe(200);
      expect(rowFailures).toEqual([]);
    } finally {
      held.release();
      poller.__setReceiptPollerSeamForTests(null);
      await update?.catch(() => undefined);
    }
    const [config] =
      await inspector`select description, url from webhook_configs where id=${configId}`;
    expect({ ...config }).toEqual({ description: "rotated during a poll", url: movedUrl });
    const outcome = await receiptOutcome(f.tenantId, f.agentId);
    expect(outcome.rows).toContainEqual({ id: rowId, status: "confirmed" });
    expect(outcome.deliveries).toEqual([
      {
        config: configId,
        event_type: "transaction.confirmed",
        transaction_id: rowId,
        sealed: true,
      },
    ]);
    const audits = await inspector`select action from audit_events
      where tenant_id=${f.tenantId} and (resource_id=${rowId} or resource_id=${configId})`;
    expect(audits.map((row) => row.action)).toEqual(
      expect.arrayContaining([
        "transaction.confirmed",
        "webhook.update.authorized",
        "webhook.update",
      ]),
    );
  }, 30_000);

  // A database failure while writing the delivery intent (here a lock
  // timeout on the config row) must not commit the transition without it.
  test("a lock timeout on the delivery intent rolls back the transition; the next poll commits it once", async () => {
    const poller = await import("../services/transaction-receipt-poller");
    const rowId = `lt-${suffix}`;
    const { tenantId, agentId, configIds } = await seedReceiptTenant(
      [{ id: rowId, hash: `0x${"f6".repeat(32)}` }],
      [
        {
          url: "https://receiver.example.test/lock-timeout",
          secret: encryptWebhookSecret("lock-timeout-secret"),
          events: ["transaction.confirmed"],
        },
      ],
    );
    const configId = configIds[0]!;
    const pollOptions = { clientFactory: () => receiptClientFor({}) };
    const rowFailures: Array<string | undefined> = [];
    let shortenLockTimeout = true;
    poller.__setReceiptPollerSeamForTests(async (phase, detail) => {
      if (detail.tenantId !== tenantId) return;
      if (phase === "row-failed") {
        rowFailures.push(sqlState(detail.error));
        return;
      }
      // Bound the delivery INSERT's wait on this unit's own transaction.
      if (phase === "lifecycle-intent" && detail.stage === "before" && shortenLockTimeout)
        await getDb().execute(sql`set local lock_timeout = '300ms'`);
    });
    const holder = createPostgresClient(isolatedUrl.href, options);
    try {
      await holder.begin(async (tx) => {
        // A conflicting lock on the config row: the FK key share must wait.
        await tx`select id from webhook_configs where id=${configId} for update`;
        expect(await poller.pollTenantTransactionReceipts(tenantId, pollOptions)).toMatchObject({
          checked: 1,
          confirmed: 0,
          skipped: 1,
        });
      });
      expect(rowFailures).toEqual(["55P03"]);
      expect(await receiptOutcome(tenantId, agentId)).toEqual({
        rows: [{ id: rowId, status: "broadcast" }],
        audits: [],
        deliveries: [],
      });
      shortenLockTimeout = false;
      expect(await poller.pollTenantTransactionReceipts(tenantId, pollOptions)).toMatchObject({
        checked: 1,
        confirmed: 1,
      });
      expect(await poller.pollTenantTransactionReceipts(tenantId, pollOptions)).toMatchObject({
        checked: 0,
      });
    } finally {
      poller.__setReceiptPollerSeamForTests(null);
      await holder.end({ timeout: 2 });
    }
    expect(rowFailures).toEqual(["55P03"]);
    expect(await receiptOutcome(tenantId, agentId)).toEqual({
      rows: [{ id: rowId, status: "confirmed" }],
      audits: [{ resource_id: rowId, action: "transaction.confirmed" }],
      deliveries: [
        {
          config: configId,
          event_type: "transaction.confirmed",
          transaction_id: rowId,
          sealed: true,
        },
      ],
    });
  }, 30_000);
  // ── Webhook writers: config row (class 9) before the audit chain (10) ──
  // docs/design/966-s2-lock-inventory.md, "Webhook writers".
  async function seedWebhook(tenantId: string, name: string, events: string[], secret?: string) {
    const [row] = await inspector`insert into webhook_configs (tenant_id,url,secret,events)
      values (${tenantId},${`https://${name}-${suffix}.example.invalid/hook`},
        ${secret ?? encryptWebhookSecret(`${name}-secret`)},${JSON.stringify(events)}::text::jsonb)
      returning id::text as id, url`;
    return { id: String(row?.id), url: String(row?.url) };
  }
  async function grantedAdvisoryLocks(pid: number) {
    const [row] = await inspector`select count(*)::int as n from pg_locks
      where pid=${pid} and locktype='advisory' and granted`;
    return Number(row?.n);
  }
  const errorCodeOf = (response: Response) => ({
    status: response.status,
    code: response.headers.get(ERROR_CODE_HEADER),
  });

  test("a worker skips a paused manual retry while DELETE waits on another config's dependent", async () => {
    const { __setRetryLockedHookForTests } = await import("../routes/webhooks");
    const { runInternalJobForTenant } = await import("../services/tenant-job");
    const f = await fixture(1);
    const seedChain = async (name: string) => {
      const config = await seedWebhook(f.tenantId, name, [
        "wallet_action.transfer.succeeded",
        "intent.executed",
      ]);
      const predecessor = crypto.randomUUID();
      const dependent = crypto.randomUUID();
      await inspector`insert into webhook_deliveries
        (id, tenant_id, webhook_config_id, event_type, payload, url, status, attempts, next_retry_at, predecessor_delivery_id)
        values (${predecessor},${f.tenantId},${config.id},'wallet_action.transfer.succeeded','{}',${config.url},'dead',5,now(),null),
               (${dependent},${f.tenantId},${config.id},'intent.executed','{}',${config.url},'pending',0,now(),${predecessor})`;
      return { ...config, dependent };
    };
    const x = await seedChain("delete-x");
    const y = await seedChain("retry-y");
    const retryLocked = barrier();
    const workerStarted = barrier();
    let processed = false;
    let finish = () => {};
    const holdCommit = new Promise<void>((resolve) => {
      finish = resolve;
    });
    const tick = (pause: boolean) =>
      f.client.run(() =>
        runInternalJobForTenant(f.tenantId, "webhook-retry", async () => {
          if (pause) await workerStarted.hook();
          const results = await new PersistentQueue().processQueue();
          if (pause) {
            processed = true;
            await holdCommit;
          }
          return results;
        }),
      );
    __setRetryLockedHookForTests(retryLocked.hook);
    const retry = f.client.request(
      `/webhooks/deliveries/${y.dependent}/retry`,
      f.tokens[1]!,
      f.tenantId,
      {},
    );
    let worker: ReturnType<typeof tick> | undefined;
    let remove: Promise<Response> | undefined;
    try {
      const retryPid = await retryLocked.reached;
      expect(await grantedAdvisoryLocks(retryPid)).toBe(0);
      worker = tick(true);
      const workerPid = await workerStarted.reached;
      workerStarted.release();
      // On the old UPDATE the worker instead stalls on Y after taking X.
      // Proceed in either case so the real three-way schedule runs on both.
      const until = performance.now() + 5000;
      while (!processed) {
        const [row] =
          await inspector`select ${retryPid}::int = any(pg_blocking_pids(${workerPid})) as blocked`;
        if (row?.blocked) break;
        if (performance.now() > until) throw new Error("Worker did not reach terminalization");
        await Bun.sleep(10);
      }
      remove = f.client.request(`/webhooks/${x.id}`, f.tokens[2]!, f.tenantId, undefined, {
        method: "DELETE",
      });
      const deletion = await waitBlockedBy(workerPid);
      expect(new Set([retryPid, workerPid, deletion.pid]).size).toBe(3);
      expect(deletion.locktype).toBe("transactionid");
      expect(await grantedAdvisoryLocks(deletion.pid)).toBeGreaterThan(0);
      retryLocked.release();
      const waiting = await waitBlockedBy(deletion.pid);
      expect(waiting).toEqual({ pid: retryPid, locktype: "advisory" });
      finish();
      const [sent, deleted, retried] = await Promise.all([worker, remove, retry]);
      expect(sent).toEqual([]);
      expect(errorCodeOf(deleted)).toEqual({ status: 200, code: null });
      expect(errorCodeOf(retried)).toEqual({ status: 200, code: null });
    } finally {
      retryLocked.release();
      workerStarted.release();
      finish();
      __setRetryLockedHookForTests(null);
      await Promise.allSettled([worker, remove, retry]);
    }
    const state = async () =>
      (
        await inspector`select webhook_config_id as config, status, attempts
      from webhook_deliveries where id in (${x.dependent},${y.dependent}) order by url`
      ).map((row) => ({ ...row }));
    const detached = { config: null, status: "dead", attempts: 0 };
    expect(await state()).toEqual([detached, { config: y.id, status: "pending", attempts: 0 }]);
    expect(await tick(false)).toEqual([]);
    expect(await state()).toEqual([detached, { config: y.id, status: "dead", attempts: 0 }]);
  }, 30_000);

  // The r5 schedule. Before the fix the test send appended its authorization
  // (chain held) and only then needed the config key share for its delivery
  // row, while the update held the config row and waited for the chain:
  // 40P01. Now the send holds its key share before the chain, and an update
  // that changes no key column takes a lock compatible with that key share.
  test("a test send paused after its authorization and a config update both commit", async () => {
    const dispatch = await import("../services/webhook-dispatch");
    const f = await fixture(1);
    const config = await seedWebhook(f.tenantId, "test-vs-put", ["tx.signed"]);
    const authorized = barrier();
    dispatch.__setWebhookDispatchSeamForTests(async (phase, detail) => {
      if (phase === "authorized-send" && detail.tenantId === f.tenantId) await authorized.hook();
    });
    let send: Promise<Response> | undefined;
    let update: Promise<Response> | undefined;
    try {
      send = f.client.request(`/webhooks/${config.id}/test`, f.tokens[1]!, f.tenantId, {});
      const sendPid = await authorized.reached;
      // The paused send holds the chain and the key share on the sealed config.
      expect(await grantedAdvisoryLocks(sendPid)).toBe(1);
      update = f.client.request(
        `/webhooks/${config.id}`,
        f.tokens[2]!,
        f.tenantId,
        { description: "updated during a test send" },
        { method: "PUT" },
      );
      // The update is not blocked by the key share: its only wait is the chain.
      const waiting = await waitBlockedBy(sendPid);
      expect(waiting.locktype).toBe("advisory");
      authorized.release();
      expect(errorCodeOf(await send)).toEqual({ status: 202, code: null });
      expect(errorCodeOf(await update)).toEqual({ status: 200, code: null });
    } finally {
      authorized.release();
      dispatch.__setWebhookDispatchSeamForTests(null);
      await Promise.allSettled([send, update]);
    }
    const [stored] = await inspector`select description from webhook_configs where id=${config.id}`;
    expect(stored?.description).toBe("updated during a test send");
    const deliveries = await inspector`select webhook_config_id::text as config, event_type,
      secret like 'stwd_whsec_v1:%' as sealed from webhook_deliveries where tenant_id=${f.tenantId}`;
    expect(deliveries.map((row) => ({ ...row }))).toEqual([
      { config: config.id, event_type: "webhook.test", sealed: true },
    ]);
    const audits = await inspector`select action from audit_events
      where tenant_id=${f.tenantId} and action like 'webhook.%' order by seq`;
    expect(audits.map((row) => row.action)).toEqual([
      "webhook.test_send.authorized",
      "webhook.test_send",
      "webhook.update.authorized",
      "webhook.update",
    ]);
  }, 30_000);

  // Deletion must conflict with the key share. It waits for the config row
  // while holding no chain lock, so the send finishes first and neither fails.
  test("a config deletion waits for a paused test send on the config row, holding no chain lock", async () => {
    const dispatch = await import("../services/webhook-dispatch");
    const f = await fixture(1);
    const config = await seedWebhook(f.tenantId, "test-vs-delete", ["tx.signed"]);
    const authorized = barrier();
    dispatch.__setWebhookDispatchSeamForTests(async (phase, detail) => {
      if (phase === "authorized-send" && detail.tenantId === f.tenantId) await authorized.hook();
    });
    let send: Promise<Response> | undefined;
    let remove: Promise<Response> | undefined;
    try {
      send = f.client.request(`/webhooks/${config.id}/test`, f.tokens[1]!, f.tenantId, {});
      const sendPid = await authorized.reached;
      remove = f.client.request(`/webhooks/${config.id}`, f.tokens[2]!, f.tenantId, undefined, {
        method: "DELETE",
      });
      const waiting = await waitBlockedBy(sendPid);
      expect(waiting.locktype).not.toBe("advisory");
      expect(await grantedAdvisoryLocks(waiting.pid)).toBe(0);
      authorized.release();
      expect(errorCodeOf(await send)).toEqual({ status: 202, code: null });
      expect(errorCodeOf(await remove)).toEqual({ status: 200, code: null });
    } finally {
      authorized.release();
      dispatch.__setWebhookDispatchSeamForTests(null);
      await Promise.allSettled([send, remove]);
    }
    expect(await inspector`select id from webhook_configs where id=${config.id}`).toHaveLength(0);
    // The committed test delivery survives the deletion, detached from it.
    const deliveries = await inspector`select webhook_config_id, event_type
      from webhook_deliveries where tenant_id=${f.tenantId}`;
    expect(deliveries.map((row) => ({ ...row }))).toEqual([
      { webhook_config_id: null, event_type: "webhook.test" },
    ]);
  }, 30_000);

  // An audit-first request (intent creation appends, then raises its event)
  // takes no config lock at all: the fan-out runs after the request commits,
  // in a unit of its own that reads the configs again.
  test("an audit-first fan-out runs after its request commits and revalidates against update and deletion", async () => {
    const dispatch = await import("../services/webhook-dispatch");
    const f = await fixture(1);
    const config = await seedWebhook(f.tenantId, "fan-out", ["intent.created"]);
    const movedUrl = `https://93.184.216.34/fan-out-moved-${suffix}`;
    let gate = barrier();
    dispatch.__setWebhookDispatchSeamForTests(async (phase, detail) => {
      if (phase === "fan-out" && detail.tenantId === f.tenantId) await gate.hook();
    });
    const createIntent = () =>
      f.client.request("/intents", f.tokens[1]!, f.tenantId, {
        intentType: "rpc",
        agentId: f.agentId,
        payload: {},
      });
    const committedIntents = async () =>
      Number(
        (
          await inspector`select count(*)::int as n from audit_events
            where tenant_id=${f.tenantId} and action='intent.create'`
        )[0]?.n,
      );
    const pending: Array<Promise<Response>> = [];
    try {
      const first = createIntent();
      pending.push(first);
      const fanOutPid = await gate.reached;
      // The request transaction has committed and released the chain; no
      // delivery exists yet and the fan-out backend holds no chain lock.
      expect(await committedIntents()).toBe(1);
      expect(await grantedAdvisoryLocks(fanOutPid)).toBe(0);
      expect(
        await inspector`select id from webhook_deliveries where tenant_id=${f.tenantId}`,
      ).toHaveLength(0);
      const update = await f.client.request(
        `/webhooks/${config.id}`,
        f.tokens[2]!,
        f.tenantId,
        { url: movedUrl },
        { method: "PUT" },
      );
      expect(errorCodeOf(update)).toEqual({ status: 200, code: null });
      gate.release();
      expect(errorCodeOf(await first)).toEqual({ status: 201, code: null });
      // The delivery was recorded against the configuration as committed.
      const deliveries = await inspector`select webhook_config_id::text as config, event_type, url
        from webhook_deliveries where tenant_id=${f.tenantId}`;
      expect(deliveries.map((row) => ({ ...row }))).toEqual([
        { config: config.id, event_type: "intent.created", url: movedUrl },
      ]);

      gate = barrier();
      const second = createIntent();
      pending.push(second);
      await gate.reached;
      expect(await committedIntents()).toBe(2);
      const remove = await f.client.request(
        `/webhooks/${config.id}`,
        f.tokens[2]!,
        f.tenantId,
        undefined,
        { method: "DELETE" },
      );
      expect(errorCodeOf(remove)).toEqual({ status: 200, code: null });
      gate.release();
      expect(errorCodeOf(await second)).toEqual({ status: 201, code: null });
    } finally {
      gate.release();
      dispatch.__setWebhookDispatchSeamForTests(null);
      await Promise.allSettled(pending);
    }
    // The deleted endpoint received nothing for the second event.
    expect(
      await inspector`select id from webhook_deliveries
        where tenant_id=${f.tenantId} and event_type='intent.created'`,
    ).toHaveLength(1);
  }, 30_000);

  // A deferred fan-out records A, then B. B's recording can wait on its
  // config past A's lease, and the retry worker may own A by then. The old
  // sender must renew its exact claim before any HTTP, or leave A alone.
  async function lostClaimSchedule(
    mode: "config-deleted" | "worker-delivered",
  ): Promise<{ hits: string[]; sends: Array<{ id: string; renewed: boolean }>; a: string }> {
    const dispatch = await import("../services/webhook-dispatch");
    const { runInternalJobForTenant } = await import("../services/tenant-job");
    const f = await fixture(1);
    const hits: string[] = [];
    let bHit = () => {};
    const bReceived = new Promise<void>((resolve) => {
      bHit = resolve;
    });
    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch(req) {
        const path = new URL(req.url).pathname;
        hits.push(path);
        if (path === "/b") bHit();
        return new Response("ok");
      },
    });
    const [aId, bId] = [crypto.randomUUID(), crypto.randomUUID()].sort();
    const base = `http://127.0.0.1:${server.port}`;
    await inspector`insert into webhook_configs (id,tenant_id,url,secret,events,max_retries)
      values (${aId!},${f.tenantId},${`${base}/a`},${encryptWebhookSecret("lost-a")},'["intent.created"]'::jsonb,
              ${mode === "worker-delivered" ? 0 : 5}),
             (${bId!},${f.tenantId},${`${base}/b`},${encryptWebhookSecret("lost-b")},'["intent.created"]'::jsonb,5)`;
    const saved = {
      insecure: process.env.STEWARD_ALLOW_INSECURE_WEBHOOK_URLS,
      priv: process.env.STEWARD_ALLOW_PRIVATE_WEBHOOK_NETWORKS,
    };
    process.env.STEWARD_ALLOW_INSECURE_WEBHOOK_URLS = "true";
    process.env.STEWARD_ALLOW_PRIVATE_WEBHOOK_NETWORKS = "true";
    const aRecorded = barrier();
    const sends: Array<{ id: string; renewed: boolean }> = [];
    let bothDecided = () => {};
    const decided = new Promise<void>((resolve) => {
      bothDecided = resolve;
    });
    let firstRecorded: string | undefined;
    dispatch.__setWebhookDispatchSeamForTests(async (phase, detail) => {
      if (detail.tenantId !== f.tenantId || !detail.deliveryId) return;
      if (phase === "fan-out-recorded" && firstRecorded === undefined) {
        firstRecorded = detail.deliveryId;
        await aRecorded.hook();
      }
      if (phase === "fan-out-send") {
        sends.push({ id: detail.deliveryId, renewed: detail.renewed === true });
        if (sends.length === 2) bothDecided();
      }
    });
    // The worker really sends: in the delivered mode A gets exactly one call.
    const workerDispatcher = new WebhookDispatcher({
      maxRetries: 0,
      allowPrivateNetwork: true,
      allowInsecureHttp: true,
    });
    let intent: Promise<Response> | undefined;
    try {
      intent = f.client.request("/intents", f.tokens[1]!, f.tenantId, {
        intentType: "rpc",
        agentId: f.agentId,
        payload: {},
      });
      await aRecorded.reached;
      const [a] = await inspector`select id::text as id, webhook_config_id::text as config, status
        from webhook_deliveries where tenant_id=${f.tenantId}`;
      expect({ ...a }).toEqual({ id: firstRecorded, config: aId, status: "processing" });
      // A's lease expires while B's recording is held.
      await inspector`update webhook_deliveries set next_retry_at = now() - interval '1 second'
        where id=${firstRecorded!}`;
      if (mode === "config-deleted") {
        const remove = await f.client.request(
          `/webhooks/${aId}`,
          f.tokens[2]!,
          f.tenantId,
          undefined,
          {
            method: "DELETE",
          },
        );
        expect(errorCodeOf(remove)).toEqual({ status: 200, code: null });
      }
      const worked = await f.client.run(() =>
        runInternalJobForTenant(f.tenantId, "webhook-retry", () =>
          new PersistentQueue(workerDispatcher).processQueue(),
        ),
      );
      expect(worked).toHaveLength(1);
      const [terminal] = await inspector`select status, claim_token from webhook_deliveries
        where id=${firstRecorded!}`;
      expect(terminal?.status).toBe(mode === "config-deleted" ? "dead" : "delivered");
      expect(terminal?.claim_token).toBeNull();
      aRecorded.release();
      expect(errorCodeOf(await intent)).toEqual({ status: 201, code: null });
      await decided;
      await bReceived;
      for (let attempt = 0; attempt < 500; attempt++) {
        const [b] = await inspector`select status from webhook_deliveries
          where tenant_id=${f.tenantId} and id<>${firstRecorded!}`;
        if (b && b.status !== "processing") break;
        await Bun.sleep(10);
      }
    } finally {
      aRecorded.release();
      dispatch.__setWebhookDispatchSeamForTests(null);
      await Promise.allSettled([intent]);
      if (saved.insecure === undefined) delete process.env.STEWARD_ALLOW_INSECURE_WEBHOOK_URLS;
      else process.env.STEWARD_ALLOW_INSECURE_WEBHOOK_URLS = saved.insecure;
      if (saved.priv === undefined) delete process.env.STEWARD_ALLOW_PRIVATE_WEBHOOK_NETWORKS;
      else process.env.STEWARD_ALLOW_PRIVATE_WEBHOOK_NETWORKS = saved.priv;
      server.stop(true);
    }
    const rows = await inspector`select id::text as id, webhook_config_id::text as config, status,
      attempts, last_error from webhook_deliveries where tenant_id=${f.tenantId}
      order by (id=${firstRecorded!}) desc`;
    const expectedA =
      mode === "config-deleted"
        ? {
            config: null,
            status: "dead",
            attempts: 1,
            last_error: "Webhook delivery is missing original configuration snapshot",
          }
        : { config: aId, status: "delivered", attempts: 1, last_error: null };
    expect(rows.map((row) => ({ ...row }))).toEqual([
      { id: firstRecorded, ...expectedA },
      { id: expect.any(String), config: bId, status: "delivered", attempts: 1, last_error: null },
    ]);
    return { hits, sends, a: firstRecorded! };
  }

  test("a deferred sender whose claim the worker revoked after deletion never sends to the deleted config", async () => {
    const { hits, sends, a } = await lostClaimSchedule("config-deleted");
    expect(hits).toEqual(["/b"]);
    expect(sends.find((send) => send.id === a)).toEqual({ id: a, renewed: false });
    expect(sends.filter((send) => send.renewed)).toHaveLength(1);
  }, 30_000);

  test("a deferred sender never repeats a delivery the worker already made", async () => {
    const { hits, sends, a } = await lostClaimSchedule("worker-delivered");
    expect(hits).toEqual(["/a", "/b"]);
    expect(sends.find((send) => send.id === a)).toEqual({ id: a, renewed: false });
    expect(sends.filter((send) => send.renewed)).toHaveLength(1);
  }, 30_000);

  // The token is unchanged, but A's row is held by a plain row lock until its
  // short lease has run out. Once released, the renewal must judge expiry on
  // fresh database time and decline. The worker is then the only sender.
  test("a deferred sender whose lease ran out behind a row lock declines and only the worker sends", async () => {
    const dispatch = await import("../services/webhook-dispatch");
    const { runInternalJobForTenant } = await import("../services/tenant-job");
    const f = await fixture(1);
    const hits: string[] = [];
    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch(req) {
        hits.push(new URL(req.url).pathname);
        return new Response("ok");
      },
    });
    const [aId, bId] = [crypto.randomUUID(), crypto.randomUUID()].sort();
    const base = `http://127.0.0.1:${server.port}`;
    await inspector`insert into webhook_configs (id,tenant_id,url,secret,events)
      values (${aId!},${f.tenantId},${`${base}/a`},${encryptWebhookSecret("held-a")},'["intent.created"]'::jsonb),
             (${bId!},${f.tenantId},${`${base}/b`},${encryptWebhookSecret("held-b")},'["intent.created"]'::jsonb)`;
    const saved = {
      insecure: process.env.STEWARD_ALLOW_INSECURE_WEBHOOK_URLS,
      priv: process.env.STEWARD_ALLOW_PRIVATE_WEBHOOK_NETWORKS,
    };
    process.env.STEWARD_ALLOW_INSECURE_WEBHOOK_URLS = "true";
    process.env.STEWARD_ALLOW_PRIVATE_WEBHOOK_NETWORKS = "true";
    const aRecorded = barrier();
    let firstRecorded: string | undefined;
    let aDecided = (_renewed: boolean) => {};
    const aDecision = new Promise<boolean>((resolve) => {
      aDecided = resolve;
    });
    dispatch.__setWebhookDispatchSeamForTests(async (phase, detail) => {
      if (detail.tenantId !== f.tenantId || !detail.deliveryId) return;
      if (phase === "fan-out-recorded" && firstRecorded === undefined) {
        firstRecorded = detail.deliveryId;
        await aRecorded.hook();
      }
      if (phase === "fan-out-send" && detail.deliveryId === firstRecorded) {
        aDecided(detail.renewed === true);
      }
    });
    const holder = createPostgresClient(isolatedUrl.href, options);
    let intent: Promise<Response> | undefined;
    let aRenewed: boolean | undefined;
    try {
      intent = f.client.request("/intents", f.tokens[1]!, f.tenantId, {
        intentType: "rpc",
        agentId: f.agentId,
        payload: {},
      });
      await aRecorded.reached;
      // A short live lease, then a plain row lock that does not change A.
      await inspector`update webhook_deliveries
        set next_retry_at = clock_timestamp() + interval '1500 milliseconds'
        where id=${firstRecorded!} and status='processing'`;
      await holder.begin(async (tx) => {
        const [held] = await tx`select pg_backend_pid()::int as pid from webhook_deliveries
          where id=${firstRecorded!} for update`;
        // The request drains its detached sends before it answers, so it
        // is awaited only after the row is released.
        aRecorded.release();
        // The renewal of A is now waiting on the held row.
        expect((await waitBlockedBy(Number(held?.pid))).locktype).toBe("transactionid");
        // Hold the lock until the lease has passed on the database clock.
        await tx`select pg_sleep(greatest(0, extract(epoch from next_retry_at - clock_timestamp())) + 0.05)
          from webhook_deliveries where id=${firstRecorded!}`;
      });
      aRenewed = await aDecision;
      expect(errorCodeOf(await intent)).toEqual({ status: 201, code: null });
      const worked = await f.client.run(() =>
        runInternalJobForTenant(f.tenantId, "webhook-retry", () =>
          new PersistentQueue(
            new WebhookDispatcher({
              maxRetries: 0,
              allowPrivateNetwork: true,
              allowInsecureHttp: true,
            }),
          ).processQueue(),
        ),
      );
      expect(worked).toHaveLength(1);
      for (let attempt = 0; attempt < 500 && !hits.includes("/b"); attempt++) await Bun.sleep(10);
    } finally {
      aRecorded.release();
      dispatch.__setWebhookDispatchSeamForTests(null);
      await Promise.allSettled([intent]);
      await holder.end({ timeout: 2 });
      if (saved.insecure === undefined) delete process.env.STEWARD_ALLOW_INSECURE_WEBHOOK_URLS;
      else process.env.STEWARD_ALLOW_INSECURE_WEBHOOK_URLS = saved.insecure;
      if (saved.priv === undefined) delete process.env.STEWARD_ALLOW_PRIVATE_WEBHOOK_NETWORKS;
      else process.env.STEWARD_ALLOW_PRIVATE_WEBHOOK_NETWORKS = saved.priv;
      server.stop(true);
    }
    // One call to A, from the worker; B was sent by the fan-out.
    expect([...hits].sort()).toEqual(["/a", "/b"]);
    expect(aRenewed).toBe(false);
    const [a] = await inspector`select status, attempts, claim_token from webhook_deliveries
      where id=${firstRecorded!}`;
    expect({ ...a }).toEqual({ status: "delivered", attempts: 1, claim_token: null });
  }, 30_000);

  // Two completed intent recoveries reach two legacy plaintext configs in
  // opposite orders. An in-place secret upgrade would hold X while waiting on
  // Y and the reverse (40P01). The outbox takes only compatible key shares.
  test("two intent success outboxes over legacy configs in opposite orders never deadlock", async () => {
    const dispatch = await import("../services/webhook-dispatch");
    const { __enqueueIntentSuccessWebhooksForTests } = await import("../routes/intents");
    const { runInternalJobForTenant } = await import("../services/tenant-job");
    const f = await fixture(1);
    const x = await seedWebhook(
      f.tenantId,
      "outbox-x",
      ["wallet_action.transfer.succeeded", "intent.executed"],
      "legacy-plaintext-x",
    );
    const y = await seedWebhook(
      f.tenantId,
      "outbox-y",
      ["wallet_action.send_calls.succeeded", "intent.executed"],
      "legacy-plaintext-y",
    );
    const transferFirst = barrier();
    const callsFirst = barrier();
    dispatch.__setWebhookDispatchSeamForTests(async (phase, detail) => {
      if (phase !== "outbox-event" || detail.tenantId !== f.tenantId) return;
      if (detail.eventType === "wallet_action.transfer.succeeded") await transferFirst.hook();
      if (detail.eventType === "wallet_action.send_calls.succeeded") await callsFirst.hook();
    });
    const outbox = (handler: string, intentId: string) =>
      runInternalJobForTenant(f.tenantId, "intent-outbox-proof", () =>
        __enqueueIntentSuccessWebhooksForTests(
          getDb(),
          f.tenantId,
          f.agentId,
          { handler, actionId: intentId },
          { id: intentId, intentType: "wallet_action", status: "executed" } as never,
        ),
      );
    const ids = [`ob-transfer-${suffix}`, `ob-calls-${suffix}`] as const;
    const runs: Array<Promise<void>> = [];
    try {
      runs.push(outbox("wallet_action.transfer", ids[0]));
      await transferFirst.reached;
      runs.push(outbox("wallet_action.send_calls", ids[1]));
      await callsFirst.reached;
      // Each unit holds its first config; each now needs the other's.
      transferFirst.release();
      callsFirst.release();
      expect(await Promise.allSettled(runs)).toEqual([
        { status: "fulfilled", value: undefined },
        { status: "fulfilled", value: undefined },
      ]);
    } finally {
      transferFirst.release();
      callsFirst.release();
      dispatch.__setWebhookDispatchSeamForTests(null);
      await Promise.allSettled(runs);
    }
    const deliveries = await inspector`select webhook_config_id::text as config, event_type,
      payload->'data'->>'intent_id' as intent, secret like 'stwd_whsec_v1:%' as sealed,
      predecessor_delivery_id is not null as ordered
      from webhook_deliveries where tenant_id=${f.tenantId} order by intent, event_type, config`;
    const expected = [
      { config: x.id, event_type: "intent.executed", intent: ids[1], ordered: false },
      { config: y.id, event_type: "intent.executed", intent: ids[1], ordered: true },
      {
        config: y.id,
        event_type: "wallet_action.send_calls.succeeded",
        intent: ids[1],
        ordered: false,
      },
      { config: x.id, event_type: "intent.executed", intent: ids[0], ordered: true },
      { config: y.id, event_type: "intent.executed", intent: ids[0], ordered: false },
      {
        config: x.id,
        event_type: "wallet_action.transfer.succeeded",
        intent: ids[0],
        ordered: false,
      },
    ].map((row) => ({ ...row, sealed: true }));
    const key = (row: { intent: string; event_type: string; config: string }) =>
      `${row.intent}|${row.event_type}|${row.config}`;
    expect(
      deliveries
        .map((row) => ({ ...row }))
        .sort((a, b) => key(a as never).localeCompare(key(b as never))),
    ).toEqual(expected.sort((a, b) => key(a).localeCompare(key(b))) as never);
    // The outbox never rewrote a config row; only the snapshots are sealed.
    const stored = await inspector`select secret from webhook_configs
      where id in (${x.id}::uuid, ${y.id}::uuid) order by secret`;
    expect(stored.map((row) => row.secret)).toEqual(["legacy-plaintext-x", "legacy-plaintext-y"]);
  }, 30_000);

  // Two updates move two different configs to the same unused URL. Both pass
  // the unlocked check; the loser must get the 409, not the unique violation.
  test("concurrent updates to the same URL answer one 200 and one 409", async () => {
    const f = await fixture(1);
    const first = await seedWebhook(f.tenantId, "url-a", ["tx.signed"]);
    const second = await seedWebhook(f.tenantId, "url-b", ["tx.signed"]);
    const contested = `https://93.184.216.34/url-contested-${suffix}`;
    const holder = createPostgresClient(isolatedUrl.href, options);
    const updates: Array<Promise<Response>> = [];
    try {
      await holder.begin(async (tx) => {
        // Hold the tenant chain so both updates lock their own row, pass the
        // first URL check and then queue on the chain.
        await tx`select pg_advisory_xact_lock(hashtextextended(${`steward_audit_${f.tenantId}`}, 0))`;
        const holderPid = Number((await tx`select pg_backend_pid() as pid`)[0]?.pid);
        for (const [index, config] of [first, second].entries()) {
          updates.push(
            f.client.request(
              `/webhooks/${config.id}`,
              f.tokens[index + 1]!,
              f.tenantId,
              { url: contested },
              { method: "PUT" },
            ),
          );
        }
        const until = performance.now() + 6000;
        let waiters = 0;
        while (waiters < 2 && performance.now() < until) {
          const [row] = await inspector`select count(*)::int as n from pg_locks l
            where not l.granted and l.locktype='advisory'
              and ${holderPid}::int = any(pg_blocking_pids(l.pid))`;
          waiters = Number(row?.n);
          if (waiters < 2) await Bun.sleep(15);
        }
        expect(waiters).toBe(2);
      });
      const outcomes = (await Promise.all(updates)).map(errorCodeOf);
      expect(outcomes.sort((a, b) => a.status - b.status)).toEqual([
        { status: 200, code: null },
        { status: 409, code: null },
      ]);
    } finally {
      await Promise.allSettled(updates);
      await holder.end({ timeout: 2 });
    }
    const urls = await inspector`select url from webhook_configs
      where id in (${first.id}::uuid, ${second.id}::uuid)`;
    expect(urls.filter((row) => row.url === contested)).toHaveLength(1);
  }, 30_000);
  test("mounted Solana reconcile releases a busy config claim and records the event once on retry", async () => {
    const f = await fixture(1);
    const config = await seedWebhook(f.tenantId, "solana-busy", ["tx.signed"]);
    const txId = crypto.randomUUID();
    const signature = "1".repeat(64);
    await inspector`insert into transactions
      (id,agent_id,status,to_address,value,chain_id,tx_hash,action_type,action_payload)
      values (${txId},${f.agentId},'broadcast',${target},'123',101,${signature},'solana_transaction',
        '{"type":"solana_transaction","recoveryEffectsState":"pending"}'::jsonb)`;
    const reconcile = () =>
      f.client.request(
        `/vault/${f.agentId}/transactions/${txId}/reconcile-solana`,
        f.tokens[1]!,
        f.tenantId,
        {},
      );
    const state = async () => {
      const [row] =
        await inspector`select status, tx_hash, action_payload->>'recoveryEffectsState' as effects,
        action_payload ? 'recoveryEffectsToken' as token, action_payload ? 'recoveryEffectsLeaseUntil' as lease,
        (select count(*)::int from webhook_deliveries where webhook_config_id=${config.id} and event_type='tx.signed') as deliveries,
        (select count(*)::int from audit_events where tenant_id=${f.tenantId} and resource_id=${txId} and action='vault.sign.solana.effects_completed') as audits
        from transactions where id=${txId}`;
      return { ...row };
    };
    const anchored = { status: "broadcast", tx_hash: signature, token: false, lease: false };
    await inspector.begin(async (tx) => {
      await tx`select id from webhook_configs where id=${config.id} for update`;
      const busy = await reconcile();
      expect(errorCodeOf(busy)).toEqual({ status: 409, code: null });
      expect(await busy.json()).toEqual({
        ok: false,
        error: "Solana recovery accounting is being completed; retry",
      });
    });
    expect(await state()).toEqual({ ...anchored, effects: "pending", deliveries: 0, audits: 0 });
    expect(errorCodeOf(await reconcile())).toEqual({ status: 200, code: null });
    expect(errorCodeOf(await reconcile())).toEqual({ status: 200, code: null });
    expect(await state()).toEqual({ ...anchored, effects: "complete", deliveries: 1, audits: 1 });
    expect(f.effects.calls).toBe(0);
  }, 30_000);

  // A recovery path that records its delivery inside a tenant transaction may
  // already hold the audit chain, so it must never WAIT for a config row. It
  // key-shares the matching configs with SKIP LOCKED and refuses instead.
  test("a durable in-transaction dispatch refuses a config that is exclusively locked instead of waiting", async () => {
    const dispatch = await import("../services/webhook-dispatch");
    const { runInternalJobForTenant } = await import("../services/tenant-job");
    const f = await fixture(1);
    const config = await seedWebhook(f.tenantId, "durable-busy", ["tx.signed"]);
    const durable = (key: string) =>
      runInternalJobForTenant(f.tenantId, "durable-dispatch-proof", () =>
        dispatch.dispatchWebhookDurably(f.tenantId, f.agentId, "tx_signed", { txId: key }, key),
      );
    const holder = createPostgresClient(isolatedUrl.href, options);
    try {
      await holder.begin(async (tx) => {
        await tx`select id from webhook_configs where id=${config.id}::uuid for update`;
        const started = performance.now();
        await expect(durable(`busy-${suffix}`)).rejects.toBeInstanceOf(
          dispatch.WebhookConfigBusyError,
        );
        // Refused at once: far below the 8 second lock timeout of the fixture.
        expect(performance.now() - started).toBeLessThan(4000);
      });
    } finally {
      await holder.end({ timeout: 2 });
    }
    expect(
      await inspector`select id from webhook_deliveries where tenant_id=${f.tenantId}`,
    ).toHaveLength(0);
    // Unlocked, the same call records exactly one sealed delivery, once.
    await durable(`free-${suffix}`);
    await durable(`free-${suffix}`);
    const deliveries = await inspector`select webhook_config_id::text as config, event_type,
      secret like 'stwd_whsec_v1:%' as sealed from webhook_deliveries where tenant_id=${f.tenantId}`;
    expect(deliveries.map((row) => ({ ...row }))).toEqual([
      { config: config.id, event_type: "tx.signed", sealed: true },
    ]);
  }, 30_000);
});
