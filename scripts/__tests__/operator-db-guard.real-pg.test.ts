import {
  afterAll,
  beforeAll,
  beforeEach,
  describe,
  expect,
  setDefaultTimeout,
  test,
} from "bun:test";
import { isolatedRlsDatabase } from "../../packages/api/src/__tests__/isolated-rls-database";
import { createPostgresClient } from "../../packages/db/src/client";
import { type EncryptedKey, KeyStore } from "../../packages/vault/src/keystore";
import { assertOperatorDatabase } from "../lib/operator-db-guard";

// Whole-database operator scripts against activated four-role RLS. Without the
// guard the application login reads 0 protected rows, every dry run passes,
// and only the global accounts table rotates (mixed roots, then an outage).
setDefaultTimeout(300_000);

const source = process.env.DATABASE_URL;
const real = Boolean(source && /^postgres(?:ql)?:\/\//.test(source));
const suite = real ? describe : describe.skip;
const A = { pw: "opguard-master-A-aaaaaaaaaaaaaaaa", salt: "aa".repeat(16) };
const B = { pw: "opguard-master-B-bbbbbbbbbbbbbbbb", salt: "bb".repeat(16) };
const tenant = "opguard-tenant";
const agent = "opguard-agent";
const keyCtx = { tenantId: tenant, agentId: agent, chainFamily: "evm", venue: null } as const;
const secretCtx = (name: string) => ({ tenantId: tenant, name, version: 1 });

suite("operator DB guard on activated RLS (real PostgreSQL)", () => {
  const iso = real ? isolatedRlsDatabase(source as string, "operator_guard") : undefined;
  let admin: ReturnType<typeof createPostgresClient>;
  const { roles, login } = iso ?? ({} as NonNullable<typeof iso>);

  function run(script: string, role: string, ...args: string[]) {
    const proc = Bun.spawnSync(["bun", "run", `scripts/${script}.ts`, ...args], {
      cwd: new URL("../../", import.meta.url).pathname,
      // Bun's test timer cannot interrupt a synchronous child waiting on Postgres.
      stdin: "ignore",
      timeout: 20_000,
      killSignal: "SIGKILL",
      env: {
        PATH: process.env.PATH ?? "",
        HOME: process.env.HOME ?? "",
        NODE_ENV: "production",
        DATABASE_URL: login(role),
        STEWARD_AUDIT_HMAC_KEY: "ab".repeat(32),
        STEWARD_MASTER_PASSWORD: A.pw,
        STEWARD_KDF_SALT: A.salt,
        STEWARD_MASTER_PASSWORD_NEW: B.pw,
        STEWARD_KDF_SALT_NEW: B.salt,
      },
    });
    expect(proc.exitedDueToTimeout ?? false).toBe(false);
    expect(proc.signalCode ?? null).toBeNull();
    expect(proc.exitCode).not.toBeNull();
    const out = `${proc.stdout}${proc.stderr}`;
    expect(out).not.toContain(login(role));
    return { code: proc.exitCode, out };
  }

  // Which roots authenticate each seeded row (admin bypasses RLS).
  async function roots() {
    const who = (enc: EncryptedKey, domain?: "secret-vault", ctx?: object) =>
      Object.entries({ A, B })
        .filter(([, r]) => {
          try {
            new KeyStore(r.pw, r.salt, domain).decrypt(enc, ctx as never);
            return true;
          } catch {
            return false;
          }
        })
        .map(([n]) => n)
        .join("") || "none";
    const [k] = await admin`select * from encrypted_keys where agent_id = ${agent}`;
    const [ck] = await admin`select * from encrypted_chain_keys where agent_id = ${agent}`;
    const ss = await admin`select * from secrets where tenant_id = ${tenant} order by name`;
    const [acc] = await admin`select * from accounts where provider_account_id = ${tenant}`;
    const [{ audits }] = await admin`select count(*)::int as audits from audit_events`;
    const out: Record<string, string | number> = {
      keys: who(k as EncryptedKey, undefined, keyCtx),
      chain: who(ck as EncryptedKey, undefined, keyCtx),
      accounts: who({
        ciphertext: acc.access_token_encrypted,
        iv: acc.access_token_iv,
        tag: acc.access_token_tag,
        salt: acc.access_token_salt,
      }),
      audits,
    };
    for (const s of ss) {
      const enc = { ciphertext: s.ciphertext, iv: s.iv, tag: s.auth_tag, salt: s.salt };
      out[s.name] =
        `${who(enc, "secret-vault", secretCtx(s.name))}/${who(enc, undefined, secretCtx(s.name))}`;
    }
    return out;
  }

  // Fresh root-A ciphertext for every seeded row.
  function rootA() {
    const sign = new KeyStore(A.pw, A.salt);
    return {
      k: sign.encrypt(`0x${"11".repeat(32)}`, keyCtx),
      ck: sign.encrypt(`0x${"22".repeat(32)}`, keyCtx),
      secrets: [
        ["domain", new KeyStore(A.pw, A.salt, "secret-vault").encrypt("d", secretCtx("domain"))],
        ["legacy", sign.encrypt("l", secretCtx("legacy"))],
      ] as const,
      acc: sign.encrypt("oauth-token"),
    };
  }

  beforeAll(async () => {
    if (!iso) return;
    await iso.activate();
    admin = createPostgresClient(iso.isolatedUrl.href, iso.options);
    const { k, ck, secrets, acc } = rootA();
    await admin.begin(async (tx) => {
      await tx`insert into tenants (id, name, api_key_hash) values (${tenant}, ${tenant}, ${tenant})`;
      await tx`insert into agents (id, tenant_id, name, wallet_address) values (${agent}, ${tenant}, ${agent}, ${`0x${"ab".repeat(20)}`})`;
      await tx`insert into encrypted_keys (agent_id, ciphertext, iv, tag, salt) values (${agent}, ${k.ciphertext}, ${k.iv}, ${k.tag}, ${k.salt})`;
      await tx`insert into encrypted_chain_keys (agent_id, chain_family, ciphertext, iv, tag, salt) values (${agent}, 'evm', ${ck.ciphertext}, ${ck.iv}, ${ck.tag}, ${ck.salt})`;
      for (const [name, e] of secrets) {
        await tx`insert into secrets (tenant_id, name, ciphertext, iv, auth_tag, salt, version) values (${tenant}, ${name}, ${e.ciphertext}, ${e.iv}, ${e.tag}, ${e.salt}, 1)`;
      }
      const [u] = await tx`insert into users (email) values ('opguard@example.com') returning id`;
      await tx`insert into accounts (user_id, provider, provider_account_id, access_token_encrypted, access_token_iv, access_token_tag, access_token_salt) values (${u.id}, 'github', ${tenant}, ${acc.ciphertext}, ${acc.iv}, ${acc.tag}, ${acc.salt})`;
    });
  });

  // Every test starts from the root-A seed (legacy secret undomained), so no
  // test depends on another having run first (bun test --randomize, -t).
  beforeEach(async () => {
    if (!iso) return;
    const { k, ck, secrets, acc } = rootA();
    await admin.begin(async (tx) => {
      await tx`update encrypted_keys set ciphertext = ${k.ciphertext}, iv = ${k.iv}, tag = ${k.tag}, salt = ${k.salt} where agent_id = ${agent}`;
      await tx`update encrypted_chain_keys set ciphertext = ${ck.ciphertext}, iv = ${ck.iv}, tag = ${ck.tag}, salt = ${ck.salt} where agent_id = ${agent}`;
      for (const [name, e] of secrets) {
        await tx`update secrets set ciphertext = ${e.ciphertext}, iv = ${e.iv}, auth_tag = ${e.tag}, salt = ${e.salt} where tenant_id = ${tenant} and name = ${name}`;
      }
      await tx`update accounts set access_token_encrypted = ${acc.ciphertext}, access_token_iv = ${acc.iv}, access_token_tag = ${acc.tag}, access_token_salt = ${acc.salt} where provider_account_id = ${tenant}`;
    });
  });

  afterAll(async () => {
    await iso?.dispose(() => admin?.end());
  });

  const seeded = { keys: "A", chain: "A", accounts: "A", domain: "A/none", legacy: "none/A" };

  test("app and platform logins are refused before any read or write, dry run included", async () => {
    const before = await roots();
    expect(before).toEqual({ ...seeded, audits: before.audits });
    for (const role of [roles.app, roles.platform]) {
      for (const args of [["--dry-run"], ["--confirm"]]) {
        const { code, out } = run("rotate-master-password", role, ...args);
        expect(code).toBe(1);
        expect(out).toContain("OPERATOR_DB_ROLE_REFUSED");
        expect(out).not.toContain("[rotate]");
      }
      const legacy = run("migrate-legacy-secret-root", role, "--confirm");
      expect(legacy.code).toBe(1);
      expect(legacy.out).toContain("OPERATOR_DB_ROLE_REFUSED");
      expect(legacy.out).not.toContain("scanned=");
    }
    // accounts (no RLS) included, and no completion audit event.
    expect(await roots()).toEqual(before);
  });

  test("the migrator login migrates the legacy secret, then rotates everything to B", async () => {
    const legacy = run("migrate-legacy-secret-root", roles.migration, "--confirm");
    expect(legacy.code).toBe(0);
    expect(legacy.out).toContain("scanned=2 migrated=1 already=1 failed=0 (dry-run)");
    expect(await roots()).toMatchObject({ ...seeded, legacy: "A/none" });

    expect(run("rotate-master-password", roles.migration, "--confirm").code).toBe(0);
    const rerun = run("rotate-master-password", roles.migration, "--dry-run");
    expect(rerun.code).toBe(0);
    for (const [table, n] of [
      ["encrypted_keys", 1],
      ["encrypted_chain_keys", 1],
      ["secrets", 2],
      ["accounts", 1],
    ] as const) {
      expect(rerun.out).toContain(`${table}: rotated=0 already=${n} failed=0`);
    }
    expect(await roots()).toMatchObject({
      keys: "B",
      chain: "B",
      accounts: "B",
      domain: "B/none",
      legacy: "B/none",
    });
  });

  // Catalog-shape cases. Each starts from, and restores, the activated shape.
  const RLS_TABLES = [
    "encrypted_keys",
    "encrypted_chain_keys",
    "agents",
    "secrets",
    "tenant_request_signing_keys",
    "pending_proxy_requests",
    "tenant_configs",
    "webhook_configs",
  ];
  async function dryRunAsMigrator() {
    const r = run("rotate-master-password", roles.migration, "--dry-run");
    return { ...r, keysLine: "encrypted_keys: rotated=1 already=0 failed=0" };
  }
  // A fresh migrator session, so a role-level search_path applies. The default
  // relation is unqualified, exactly as the scripts' drizzle queries are.
  async function migratorSeesSecrets(relation = "secrets") {
    const c = createPostgresClient(login(roles.migration), iso?.options);
    try {
      const [{ n }] = await c.unsafe(`select count(*)::int as n from ${relation}`);
      return n as number;
    } finally {
      await c.end();
    }
  }
  async function restoreActivated() {
    for (const table of RLS_TABLES) {
      await admin.unsafe(`alter table ${table} enable row level security`);
      await admin.unsafe(`alter table ${table} force row level security`);
    }
    await admin
      .unsafe(
        `create policy steward_migration_maintenance on secrets for all to ${roles.migration} using (true) with check (true)`,
      )
      .catch(() => {});
  }

  test("a restrictive policy reaching the owner directly or through membership is refused", async () => {
    const group = `${roles.migration}_grp`;
    try {
      expect(await migratorSeesSecrets()).toBe(2);
      for (const [target, setup] of [
        [roles.migration, []],
        [
          group,
          [
            `create role ${group} nologin`,
            `grant ${group} to ${roles.migration} with inherit true`,
          ],
        ],
        ["public", []],
      ] as const) {
        for (const statement of setup) await admin.unsafe(statement);
        await admin.unsafe(
          `create policy opguard_narrow on secrets as restrictive for select to ${target} using (false)`,
        );
        // The narrowing is real: the owner now reads 0 secrets.
        expect(await migratorSeesSecrets()).toBe(0);
        const { code, out } = await dryRunAsMigrator();
        expect(code).toBe(1);
        expect(out).toContain("OPERATOR_DB_ROLE_REFUSED");
        await admin.unsafe("drop policy opguard_narrow on secrets");
      }
    } finally {
      await admin.unsafe("drop policy if exists opguard_narrow on secrets");
      await admin.unsafe(`drop role if exists ${group}`);
    }
  });

  test("an owner without the maintenance policy passes only when RLS is unforced or off", async () => {
    try {
      // Pre-activation shape with RLS forced: owner reads 0, refused.
      await admin.unsafe("drop policy steward_migration_maintenance on secrets");
      expect(await migratorSeesSecrets()).toBe(0);
      expect((await dryRunAsMigrator()).out).toContain("OPERATOR_DB_ROLE_REFUSED");
      // RLS enabled but not forced: owners bypass it and read every row.
      for (const table of RLS_TABLES)
        await admin.unsafe(`alter table ${table} no force row level security`);
      expect(await migratorSeesSecrets()).toBe(2);
      const unforced = await dryRunAsMigrator();
      expect(unforced.code).toBe(0);
      expect(unforced.out).toContain(unforced.keysLine);
      // RLS off (before activation), FORCE flag restored.
      for (const table of RLS_TABLES) {
        await admin.unsafe(`alter table ${table} force row level security`);
        await admin.unsafe(`alter table ${table} disable row level security`);
      }
      const off = await dryRunAsMigrator();
      expect(off.code).toBe(0);
      expect(off.out).toContain(off.keysLine);
    } finally {
      await restoreActivated();
    }
    expect(await migratorSeesSecrets()).toBe(2);
  });

  test("the guard checks the table the script resolves through search_path, and only public", async () => {
    const shadow = "opguard_shadow";
    const scriptSees = () => run("migrate-legacy-secret-root", roles.migration, "--dry-run");
    const refused = (r: { code: number | null; out: string }) => {
      expect(r.code).toBe(1);
      expect(r.out).toContain("OPERATOR_DB_ROLE_REFUSED");
      expect(r.out).not.toContain("scanned=");
    };
    try {
      await admin.unsafe(`create schema ${shadow}`);
      await admin.unsafe(`grant usage on schema ${shadow} to ${roles.migration}`);
      await admin.unsafe(`create table ${shadow}.secrets (like public.secrets including all)`);
      await admin.unsafe(`alter table ${shadow}.secrets owner to ${roles.migration}`);
      await admin.unsafe(`insert into ${shadow}.secrets select * from public.secrets`);
      await admin.unsafe(`alter role ${roles.migration} set search_path = ${shadow}, public`);

      // Shadow first with RLS off, public FORCED without the maintenance
      // policy: the script would read and rewrite the shadow copy (2 rows) and
      // report success while public (0 visible) keeps the old root. Refused.
      await admin.unsafe("drop policy steward_migration_maintenance on public.secrets");
      expect(await migratorSeesSecrets()).toBe(2);
      expect(await migratorSeesSecrets("public.secrets")).toBe(0);
      refused(scriptSees());
      await restoreActivated();

      // Inverse: public is fully readable, but the script would read the
      // FORCED shadow table and see 0 rows. Refused, never a silent pass.
      await admin.unsafe(`alter table ${shadow}.secrets enable row level security`);
      await admin.unsafe(`alter table ${shadow}.secrets force row level security`);
      expect(await migratorSeesSecrets()).toBe(0);
      expect(await migratorSeesSecrets("public.secrets")).toBe(2);
      refused(scriptSees());

      // A superuser session resolving to the shadow table is refused as well.
      await admin.unsafe(`set search_path = ${shadow}, public`);
      try {
        await expect(assertOperatorDatabase(admin, ["secrets"], {})).rejects.toThrow(
          "OPERATOR_DB_ROLE_REFUSED",
        );
      } finally {
        await admin.unsafe("reset search_path");
      }

      // With no shadow table the same search_path resolves to public: pass.
      await admin.unsafe(`drop table ${shadow}.secrets`);
      expect(await migratorSeesSecrets()).toBe(2);
      const resolved = scriptSees();
      expect(resolved.code).toBe(0);
      expect(resolved.out).toContain("scanned=2 migrated=1 already=1 failed=0 (dry-run)");
    } finally {
      await admin.unsafe(`alter role ${roles.migration} reset search_path`);
      await admin.unsafe(`drop schema if exists ${shadow} cascade`);
      await restoreActivated();
    }
    expect(await migratorSeesSecrets()).toBe(2);
  });
});
