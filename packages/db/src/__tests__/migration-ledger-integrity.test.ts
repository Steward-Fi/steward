import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import {
  assertCoreMigrationLedgerIntegrity,
  type CoreMigrationLedgerRow,
  LEGACY_BACKFILL_TIP_TAG,
} from "../migrate";

interface JournalEntry {
  idx: number;
  tag: string;
  when: number;
}

const migrations = new URL("../../drizzle/", import.meta.url);
const journal = JSON.parse(readFileSync(new URL("meta/_journal.json", migrations), "utf8")) as {
  entries: JournalEntry[];
};

function row(entry: JournalEntry, id: number): CoreMigrationLedgerRow {
  const sql = readFileSync(new URL(`${entry.tag}.sql`, migrations));
  return {
    id,
    hash: createHash("sha256").update(sql).digest("hex"),
    created_at: entry.when,
  };
}

function rows(entries: JournalEntry[]): CoreMigrationLedgerRow[] {
  return entries.map((entry, index) => row(entry, index + 1));
}

const migratedDatabase = {
  tenantsExists: true,
  auditEventsExists: true,
  legacyFingerprintMatches: true,
  userObjectCount: 250,
};

describe("core migration ledger integrity", () => {
  test("inspects and rejects the target before creating migration bookkeeping", () => {
    const source = readFileSync(new URL("../migrate.ts", import.meta.url), "utf8");
    const inspect = source.indexOf("to_regclass('drizzle.__drizzle_migrations')");
    const validate = source.indexOf(
      "assertCoreMigrationLedgerIntegrity(existingRows, journal, databaseShape, {",
    );
    const mutate = source.indexOf("await tx.execute(sql`CREATE SCHEMA drizzle`)");
    expect(inspect).toBeGreaterThan(0);
    expect(validate).toBeGreaterThan(inspect);
    expect(mutate).toBeGreaterThan(validate);
    expect(source).toContain("FROM pg_namespace namespace");
    expect(source).toContain("FROM pg_proc routine");
    expect(source).toContain("FROM pg_type type_inventory");
    expect(source).toContain("digital_asset_account_wallet_lifecycles");
    expect(source).toContain("pregenerated_wallet_claim_lifecycles");
    expect(source).toContain("steward_guard_generic_intent_execution_delete()");
    expect(source).toContain("AS user_object_count");
  });

  test("binds bundled plugin ledger prefixes to their durable schema effects", () => {
    const source = readFileSync(new URL("../migrate.ts", import.meta.url), "utf8");
    expect(source).toContain('tag: "0000_capabilities"');
    expect(source).toContain('name: "capability_grants"');
    expect(source).toContain('tag: "0002_agent_grant_lifecycle"');
    expect(source).toContain('name: "capability_grants_agent_fence"');
    expect(source).toContain('tag: "0003_tenant_rls_policies"');
    expect(source).toContain('kind: "policy"');
    expect(source).toContain('tag: "0004_capability_rate_limit_buckets"');
    expect(source).toContain('name: "capability_rate_limit_buckets"');
    expect(source).toContain('name: "capability_rate_limit_bucket_agent_fence()"');
    expect(source).toContain('name: "capability_rate_limit_bucket_agent_fence"');
    expect(source).toContain('tag: "0005_activated_rls_inheritance"');
    expect(source).toContain('tag: "0006_maintenance_policy_reconciliation"');
    expect(source).toContain('roles: "relation_owner"');
    expect(source).toContain("policy.polpermissive = expected.policy_permissive");
    expect(source).toContain("policy.polroles = ARRAY[0::oid]");
    expect(source).toContain("schema does not match its applied migration prefix");
  });

  test("preserves the shipped capabilities tenant-policy identity", () => {
    const pluginMigrations = new URL("../../../plugin-capabilities/drizzle/", import.meta.url);
    const shippedPolicy = readFileSync(new URL("0003_tenant_rls_policies.sql", pluginMigrations));
    expect(createHash("sha256").update(shippedPolicy).digest("hex")).toBe(
      "0d45006776d6c932d36eeec87811b98b24e3d1fb388af6aafd8109b70ae1bc2b",
    );
    const shippedInheritance = readFileSync(
      new URL("0005_activated_rls_inheritance.sql", pluginMigrations),
    );
    expect(createHash("sha256").update(shippedInheritance).digest("hex")).toBe(
      "ea0288cd9de6ca8413dd8cfaea518b24df24c0012ce4720edb5f94e285c15e79",
    );
    const pluginJournal = JSON.parse(
      readFileSync(new URL("meta/_journal.json", pluginMigrations), "utf8"),
    ) as { entries: JournalEntry[] };
    expect(pluginJournal.entries[4]?.tag).toBe("0004_capability_rate_limit_buckets");
    expect(pluginJournal.entries[5]).toMatchObject({
      idx: 5,
      tag: "0005_activated_rls_inheritance",
      when: 1787250000001,
    });
    expect(pluginJournal.entries.at(-1)?.tag).toBe("0008_validate_hourly_reservation");
    expect(pluginJournal.entries[6]).toMatchObject({
      idx: 6,
      tag: "0006_maintenance_policy_reconciliation",
      when: 1787439000001,
    });
  });

  test("accepts a genuinely empty database before the first migration", () => {
    expect(() =>
      assertCoreMigrationLedgerIntegrity([], journal, {
        tenantsExists: false,
        auditEventsExists: false,
        legacyFingerprintMatches: false,
        userObjectCount: 0,
      }),
    ).not.toThrow();
  });

  test("accepts a complete Steward journal and the bounded legacy backfill prefix", () => {
    expect(() =>
      assertCoreMigrationLedgerIntegrity(rows(journal.entries), journal, migratedDatabase, {
        requireComplete: true,
      }),
    ).not.toThrow();

    const legacyTip = journal.entries.findIndex((entry) => entry.tag === LEGACY_BACKFILL_TIP_TAG);
    expect(legacyTip).toBeGreaterThan(0);
    expect(() =>
      assertCoreMigrationLedgerIntegrity(
        rows(journal.entries.slice(0, legacyTip + 1)),
        journal,
        migratedDatabase,
      ),
    ).not.toThrow();
  });

  test("rejects unrelated and ahead rows before Drizzle can trust their timestamp", () => {
    const poisoned = [
      ...rows(journal.entries.slice(0, 3)),
      { id: 999, hash: "f".repeat(64), created_at: journal.entries.at(-1)!.when + 1 },
    ];
    expect(() => assertCoreMigrationLedgerIntegrity(poisoned, journal, migratedDatabase)).toThrow(
      /not owned by this Steward build/,
    );
  });

  test("rejects a missing migration below the recorded cutoff", () => {
    const missing = rows(
      journal.entries.filter((entry) => entry.tag !== "0111_tenant_rls_policy_install"),
    );
    expect(() => assertCoreMigrationLedgerIntegrity(missing, journal, migratedDatabase)).toThrow(
      /missing 0111_tenant_rls_policy_install below its recorded cutoff/,
    );
  });

  test("admits only the shipped 0114/0118 timestamp collision to the repair transaction", () => {
    const successor = journal.entries.findIndex(
      (entry) => entry.tag === "0118_generic_intent_execution_delete_fence",
    );
    const predecessor = journal.entries.findIndex(
      (entry) => entry.tag === "0114_durable_wallet_claim_account_audit",
    );
    expect(successor).toBeGreaterThan(predecessor);
    expect(journal.entries[successor]?.when).toBe(journal.entries[predecessor]?.when);
    const predecessorOnly = rows(journal.entries.slice(0, successor));

    expect(() =>
      assertCoreMigrationLedgerIntegrity(predecessorOnly, journal, migratedDatabase),
    ).toThrow(/missing 0118_generic_intent_execution_delete_fence below its recorded cutoff/);
    expect(() =>
      assertCoreMigrationLedgerIntegrity(predecessorOnly, journal, migratedDatabase, {
        allowShippedTimestampCollision: true,
      }),
    ).not.toThrow();
  });

  test("only the shipped collision successor may be recorded late", () => {
    const entries = [...journal.entries];
    const successor = entries.findIndex(
      (entry) => entry.tag === "0118_generic_intent_execution_delete_fence",
    );
    expect(successor).toBeGreaterThan(0);
    expect(entries.length).toBeGreaterThan(successor + 2);
    const [repair] = entries.splice(successor, 1);
    const validate = () =>
      assertCoreMigrationLedgerIntegrity(rows(entries), journal, migratedDatabase, {
        requireComplete: true,
      });

    // A repair at the tip must stay valid after later upgrades too.
    entries.push(repair);
    expect(validate).not.toThrow();
    entries.pop();
    entries.splice(successor + 1, 0, repair);
    expect(validate).not.toThrow();

    // A late 0118 must not hide disorder across the repair or precede 0114.
    [entries[successor], entries[successor + 2]] = [entries[successor + 2], entries[successor]];
    expect(validate).toThrow(/not in checked-in Steward order/);
    entries.splice(0, entries.length, ...journal.entries);
    [entries[successor - 1], entries[successor]] = [entries[successor], entries[successor - 1]];
    expect(validate).toThrow(/not in checked-in Steward order/);
  });

  test("rejects wrong, shared, and ambiguous legacy database shapes", () => {
    expect(() =>
      assertCoreMigrationLedgerIntegrity(rows(journal.entries), journal, {
        ...migratedDatabase,
        tenantsExists: false,
      }),
    ).toThrow(/wrong database/);
    expect(() =>
      assertCoreMigrationLedgerIntegrity([], journal, {
        tenantsExists: false,
        auditEventsExists: false,
        legacyFingerprintMatches: false,
        userObjectCount: 1,
        unapprovedObjectCount: 1,
      }),
    ).toThrow(/shared database/);

    expect(() =>
      assertCoreMigrationLedgerIntegrity([], journal, {
        tenantsExists: false,
        auditEventsExists: false,
        legacyFingerprintMatches: false,
        userObjectCount: 0,
        unapprovedObjectCount: 1,
      }),
    ).toThrow(/shared database/);

    // The namespaced core ledger is authoritative. A stale public Drizzle
    // journal is just another legacy public relation when Steward's own root
    // and fingerprint prove the bounded psql-era backfill path.
    expect(() =>
      assertCoreMigrationLedgerIntegrity([], journal, {
        tenantsExists: true,
        auditEventsExists: true,
        legacyFingerprintMatches: true,
        userObjectCount: 251,
      }),
    ).not.toThrow();
  });

  test("rejects a malformed namespaced ledger before trusting its rows", () => {
    expect(() =>
      assertCoreMigrationLedgerIntegrity([], journal, {
        tenantsExists: false,
        auditEventsExists: false,
        legacyFingerprintMatches: false,
        userObjectCount: 0,
        unapprovedObjectCount: 0,
        coreLedgerExists: true,
        coreLedgerShapeMatches: false,
      }),
    ).toThrow(/does not match Steward's migration-ledger shape/);
  });

  test("rejects foreign inventory even beside an otherwise valid Steward ledger", () => {
    expect(() =>
      assertCoreMigrationLedgerIntegrity(rows(journal.entries), journal, {
        ...migratedDatabase,
        unapprovedObjectCount: 1,
        alwaysRejectedObjectCount: 1,
        coreLedgerExists: true,
        coreLedgerShapeMatches: true,
      }),
    ).toThrow(/outside the verified Steward and provider inventories/);
  });

  test("rejects claimed legacy-tip state without its complete schema fingerprint", () => {
    expect(() =>
      assertCoreMigrationLedgerIntegrity(rows(journal.entries), journal, {
        ...migratedDatabase,
        auditEventsExists: false,
      }),
    ).toThrow(/complete legacy schema fingerprint does not match/);
    expect(() =>
      assertCoreMigrationLedgerIntegrity([], journal, {
        tenantsExists: true,
        auditEventsExists: true,
        legacyFingerprintMatches: false,
        userObjectCount: 2,
      }),
    ).toThrow(/does not match the complete legacy schema fingerprint/);
  });

  test("validates explicit positive migration timeout bounds", async () => {
    const { resolveMigrationTimeouts } = await import("../migrate");
    expect(
      resolveMigrationTimeouts({
        STEWARD_MIGRATION_CONNECT_TIMEOUT_SECONDS: "3",
        STEWARD_MIGRATION_LOCK_TIMEOUT_MS: "4000",
        STEWARD_MIGRATION_STATEMENT_TIMEOUT_MS: "5000",
        STEWARD_MIGRATION_OVERALL_TIMEOUT_MS: "6000",
      }),
    ).toEqual({ connectSeconds: 3, advisoryLockMs: 4000, statementMs: 5000, overallMs: 6000 });
    expect(() =>
      resolveMigrationTimeouts({ STEWARD_MIGRATION_CONNECT_TIMEOUT_SECONDS: "0" }),
    ).toThrow(/positive integer/);
    expect(() =>
      resolveMigrationTimeouts({
        STEWARD_MIGRATION_LOCK_TIMEOUT_MS: "7000",
        STEWARD_MIGRATION_OVERALL_TIMEOUT_MS: "6000",
      }),
    ).toThrow(/must not exceed/);
  });

  test("requires the full checked-in journal after the migrator returns", () => {
    const legacyTip = journal.entries.findIndex((entry) => entry.tag === LEGACY_BACKFILL_TIP_TAG);
    expect(() =>
      assertCoreMigrationLedgerIntegrity(
        rows(journal.entries.slice(0, legacyTip + 1)),
        journal,
        migratedDatabase,
        { requireComplete: true },
      ),
    ).toThrow(/returned with an incomplete Steward journal/);
  });
});
