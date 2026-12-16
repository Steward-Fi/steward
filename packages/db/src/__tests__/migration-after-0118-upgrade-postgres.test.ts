import { expect, setDefaultTimeout, test } from "bun:test";
import { cp, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { readMigrationFiles } from "drizzle-orm/migrator";
import { drizzle } from "drizzle-orm/postgres-js";
import { migrate } from "drizzle-orm/postgres-js/migrator";
import postgres from "postgres";
import { runMigrations } from "../migrate";

setDefaultTimeout(180_000);

const migrations = new URL("../../drizzle", import.meta.url).pathname;
const testWithPostgres = process.env.DATABASE_URL ? test : test.skip;

const recoveryTags = [
  "0119_signed_artifact_retirement",
  "0120_monero_pre_relay_lifecycle",
  "0121_trade_order_recovery",
  "0122_provider_action_audit_outbox_delivery",
];

async function ledger(db: postgres.Sql) {
  return Array.from(
    await db<{ hash: string; created_at: string }[]>`
    SELECT hash, created_at::text FROM drizzle.__drizzle_migrations ORDER BY id
  `,
  );
}

async function publicColumns(db: postgres.Sql) {
  return Array.from(
    await db`
    SELECT table_name, column_name, ordinal_position, udt_name, is_nullable, column_default
    FROM information_schema.columns WHERE table_schema = 'public'
    ORDER BY table_name, ordinal_position
  `,
  );
}

testWithPostgres("upgrades the exact shipped 0118 ledger without rewriting history", async () => {
  const originalDatabaseUrl = process.env.DATABASE_URL!;
  const maintenanceUrl = new URL(originalDatabaseUrl);
  maintenanceUrl.pathname = "/postgres";
  const admin = postgres(maintenanceUrl.toString(), { max: 1 });
  const created: string[] = [];
  async function createDatabase(label: string) {
    const name = `steward_${label}_${crypto.randomUUID().replaceAll("-", "")}`;
    await admin`CREATE DATABASE ${admin(name)}`;
    created.push(name);
    const url = new URL(originalDatabaseUrl);
    url.pathname = `/${name}`;
    return url.toString();
  }

  const migrationsAt0118 = await mkdtemp(join(tmpdir(), "steward-migrations-0118-"));

  try {
    const journal = JSON.parse(
      await readFile(join(migrations, "meta", "_journal.json"), "utf8"),
    ) as { entries: Array<{ tag: string; when: number }> };
    // Journal position matters: 0114_passkey_rp_provenance came after 0118.
    const tip = journal.entries.findIndex(
      ({ tag }) => tag === "0118_generic_intent_execution_delete_fence",
    );
    expect(tip).toBeGreaterThan(0);
    const shippedEntries = journal.entries.slice(0, tip + 1);
    expect(
      shippedEntries.filter(({ when }) => when === 1787306400000).map(({ tag }) => tag),
    ).toEqual([
      "0114_durable_wallet_claim_account_audit",
      "0118_generic_intent_execution_delete_fence",
    ]);
    const tags = journal.entries.map(({ tag }) => tag);
    const pending = tags.slice(shippedEntries.length);
    expect(pending.slice(0, recoveryTags.length)).toEqual(recoveryTags);
    const expectedLedger = readMigrationFiles({ migrationsFolder: migrations }).map(
      ({ hash, folderMillis }) => ({ hash, created_at: String(folderMillis) }),
    );

    await cp(migrations, migrationsAt0118, { recursive: true });
    await writeFile(
      join(migrationsAt0118, "meta", "_journal.json"),
      `${JSON.stringify({ ...journal, entries: shippedEntries }, null, 2)}\n`,
    );

    const targetUrl = await createDatabase("after_0118");
    const freshUrl = await createDatabase("fresh");
    const target = postgres(targetUrl, { max: 1 });
    const fresh = postgres(freshUrl, { max: 1 });
    try {
      await migrate(drizzle(target), { migrationsFolder: migrationsAt0118 });
      expect(await ledger(target)).toEqual(expectedLedger.slice(0, shippedEntries.length));

      process.env.DATABASE_URL = targetUrl;
      expect((await runMigrations()).applied).toEqual(pending);
      expect((await runMigrations()).applied).toEqual([]);
      expect(await ledger(target)).toEqual(expectedLedger);

      process.env.DATABASE_URL = freshUrl;
      expect((await runMigrations()).applied).toEqual(tags);
      expect(await ledger(fresh)).toEqual(expectedLedger);
      expect(await publicColumns(target)).toEqual(await publicColumns(fresh));

      const [shape] = await target<
        {
          artifact_retired: boolean;
          monero_delete_fence: boolean;
          trade_recovery: string | null;
          outbox_claim: boolean;
        }[]
      >`
        SELECT
          EXISTS (
            SELECT 1
            FROM pg_enum value
            JOIN pg_type type ON type.oid = value.enumtypid
            WHERE type.typname = 'transaction_status' AND value.enumlabel = 'retired'
          ) AS artifact_retired,
          EXISTS (
            SELECT 1 FROM pg_trigger
            WHERE tgname = 'steward_guard_approved_agent_delete' AND NOT tgisinternal
          ) AS monero_delete_fence,
          to_regclass('public.trade_order_recoveries')::text AS trade_recovery,
          EXISTS (
            SELECT 1 FROM information_schema.columns
            WHERE table_schema = 'public'
              AND table_name = 'provider_action_audit_outbox'
              AND column_name = 'claim_token'
          ) AS outbox_claim
      `;
      expect(shape).toEqual({
        artifact_retired: true,
        monero_delete_fence: true,
        trade_recovery: "trade_order_recoveries",
        outbox_claim: true,
      });
    } finally {
      await Promise.all([target.end({ timeout: 5 }), fresh.end({ timeout: 5 })]);
    }
  } finally {
    process.env.DATABASE_URL = originalDatabaseUrl;
    for (const name of created) {
      await admin`DROP DATABASE IF EXISTS ${admin(name)} WITH (FORCE)`;
    }
    await admin.end({ timeout: 5 });
    await rm(migrationsAt0118, { recursive: true, force: true });
  }
});
