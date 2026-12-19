import { afterAll, beforeAll, describe, expect, setDefaultTimeout, test } from "bun:test";
import { isolatedRlsDatabase } from "../../packages/api/src/__tests__/isolated-rls-database";
import { createPostgresClient } from "../../packages/db/src/client";
import { type EncryptedKey, KeyStore } from "../../packages/vault/src/keystore";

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

  beforeAll(async () => {
    if (!iso) return;
    await iso.activate();
    admin = createPostgresClient(iso.isolatedUrl.href, iso.options);
    const sign = new KeyStore(A.pw, A.salt);
    const k = sign.encrypt(`0x${"11".repeat(32)}`, keyCtx);
    const ck = sign.encrypt(`0x${"22".repeat(32)}`, keyCtx);
    const dom = new KeyStore(A.pw, A.salt, "secret-vault").encrypt("d", secretCtx("domain"));
    const leg = sign.encrypt("l", secretCtx("legacy"));
    const acc = sign.encrypt("oauth-token");
    await admin.begin(async (tx) => {
      await tx`insert into tenants (id, name, api_key_hash) values (${tenant}, ${tenant}, ${tenant})`;
      await tx`insert into agents (id, tenant_id, name, wallet_address) values (${agent}, ${tenant}, ${agent}, ${`0x${"ab".repeat(20)}`})`;
      await tx`insert into encrypted_keys (agent_id, ciphertext, iv, tag, salt) values (${agent}, ${k.ciphertext}, ${k.iv}, ${k.tag}, ${k.salt})`;
      await tx`insert into encrypted_chain_keys (agent_id, chain_family, ciphertext, iv, tag, salt) values (${agent}, 'evm', ${ck.ciphertext}, ${ck.iv}, ${ck.tag}, ${ck.salt})`;
      for (const [name, e] of [
        ["domain", dom],
        ["legacy", leg],
      ] as const) {
        await tx`insert into secrets (tenant_id, name, ciphertext, iv, auth_tag, salt, version) values (${tenant}, ${name}, ${e.ciphertext}, ${e.iv}, ${e.tag}, ${e.salt}, 1)`;
      }
      const [u] = await tx`insert into users (email) values ('opguard@example.com') returning id`;
      await tx`insert into accounts (user_id, provider, provider_account_id, access_token_encrypted, access_token_iv, access_token_tag, access_token_salt) values (${u.id}, 'github', ${tenant}, ${acc.ciphertext}, ${acc.iv}, ${acc.tag}, ${acc.salt})`;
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

  test("the owner needs the exact maintenance policy, or RLS still off (pre-activation)", async () => {
    const dry = () => run("rotate-master-password", roles.migration, "--dry-run");
    // A restrictive policy narrows the maintenance policy, so it is refused.
    await admin.unsafe(
      `create policy opguard_narrow on secrets as restrictive for select to ${roles.migration} using (false)`,
    );
    expect(dry().out).toContain("OPERATOR_DB_ROLE_REFUSED");
    await admin.unsafe("drop policy opguard_narrow on secrets");
    // Pre-activation shape: no maintenance policy. Refused while RLS is on...
    await admin.unsafe("drop policy steward_migration_maintenance on secrets");
    expect(dry().out).toContain("OPERATOR_DB_ROLE_REFUSED");
    // ...and allowed once RLS is off on every table the script reads.
    for (const table of [
      "encrypted_keys",
      "encrypted_chain_keys",
      "agents",
      "secrets",
      "tenant_request_signing_keys",
      "pending_proxy_requests",
      "tenant_configs",
      "webhook_configs",
    ]) {
      await admin.unsafe(`alter table ${table} disable row level security`);
    }
    const { code, out } = dry();
    expect(code).toBe(0);
    expect(out).toContain("encrypted_keys: rotated=0 already=1 failed=0");
  });
});
