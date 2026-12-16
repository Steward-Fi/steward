import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { readMigrationFiles } from "drizzle-orm/migrator";

interface JournalEntry {
  idx: number;
  tag: string;
  when: number;
}

interface Journal {
  entries: JournalEntry[];
}

const migrationsFolder = join(import.meta.dir, "..", "..", "drizzle");

const SHIPPED_TIP_TAG = "0118_generic_intent_execution_delete_fence";
const SHIPPED_0114_TAG = "0114_durable_wallet_claim_account_audit";
const LATE_0114_TAG = "0114_passkey_rp_provenance";
// Shipped history: the post-0118 migrations already released, in journal
// order. Never edit or reorder these entries; only append a tag here once its
// migration ships in a release. Unreleased migrations appended after the last
// entry are covered by the journal-derived checks below without editing this.
const SHIPPED_PENDING_PREFIX = [
  "0119_signed_artifact_retirement",
  "0120_monero_pre_relay_lifecycle",
  "0121_trade_order_recovery",
  "0122_provider_action_audit_outbox_delivery",
  "0123_personal_lifecycle_invariants",
  LATE_0114_TAG,
  "0124_personal_lifecycle_rls_followup",
  "0125_transactions_execution_ref",
  "0126_agents_protected_signer",
  "0127_application_principals",
  "0128_safe_orchestrator",
  "0129_delegation_chains",
  "0130_personal_tenant_protected_agent_guard",
  "0131_agents_generation",
  "0132_delegation_grantor_type",
];
const RECOVERY_PREFIX = SHIPPED_PENDING_PREFIX.slice(0, 4);

function describeEntry(entry: JournalEntry): string {
  return `${entry.tag} (when ${entry.when})`;
}

describe("merged migration gap backfill", () => {
  test("applies every merged gap migration after an existing 0118 ledger tip", () => {
    const journal = JSON.parse(
      readFileSync(join(migrationsFolder, "meta", "_journal.json"), "utf8"),
    ) as Journal;
    const tipPosition = journal.entries.findIndex((entry) => entry.tag === SHIPPED_TIP_TAG);
    const existingTip = journal.entries[tipPosition];
    if (!existingTip) throw new Error("merged 0118 migration is missing from the journal");

    // Drizzle chooses pending PostgreSQL migrations by comparing every journal
    // timestamp with the greatest already-recorded created_at value, then
    // applies them in journal (file) order. The shipped 0114 and 0118 ledger
    // identities are immutable; corrective work discovered afterward must be
    // appended after the existing 0118 tip with a strictly later timestamp.
    const migrations = readMigrationFiles({ migrationsFolder });
    expect(migrations.length).toBe(journal.entries.length);
    const pending = migrations.flatMap((migration, position) => {
      if (!(existingTip.when < migration.folderMillis)) return [];
      const entry = journal.entries[position];
      if (!entry || entry.when !== migration.folderMillis) {
        throw new Error(
          `migration at journal position ${position} does not match its journal entry`,
        );
      }
      return [entry.tag];
    });

    const appended = journal.entries.slice(tipPosition + 1);
    const shippedPrefix = journal.entries.slice(0, tipPosition + 1);

    // No silent skips: an entry appended after the 0118 tip whose timestamp is
    // not after the tip is never selected on an upgraded database.
    const silentlySkipped = appended
      .filter((entry) => entry.when <= existingTip.when)
      .map(
        (entry) => `${describeEntry(entry)} is not after the 0118 tip (when ${existingTip.when})`,
      );
    expect(silentlySkipped).toEqual([]);

    // Shipped history is preserved: no released post-0118 migration may be
    // deleted, renamed, or reordered.
    expect(pending.slice(0, SHIPPED_PENDING_PREFIX.length)).toEqual(SHIPPED_PENDING_PREFIX);

    // Recovery ordering: the recovery migrations lead the pending set in this
    // order by both journal position and timestamp.
    expect(pending.slice(0, RECOVERY_PREFIX.length)).toEqual(RECOVERY_PREFIX);
    const recoveryByTimestamp = journal.entries
      .filter((entry) => RECOVERY_PREFIX.includes(entry.tag))
      .sort((left, right) => left.when - right.when)
      .map((entry) => entry.tag);
    expect(recoveryByTimestamp).toEqual(RECOVERY_PREFIX);

    // Appended timestamps must strictly increase in journal order, otherwise a
    // database stopped partway through would skip the earlier-timestamped
    // successor once the later one is recorded.
    const outOfOrder = appended.flatMap((entry, position) => {
      const previous = position === 0 ? existingTip : appended[position - 1];
      if (!previous || entry.when > previous.when) return [];
      return [`${describeEntry(entry)} is not after its predecessor ${describeEntry(previous)}`];
    });
    expect(outOfOrder).toEqual([]);

    // No unexpected inclusions from the shipped ledger prefix.
    const leakedShipped = shippedPrefix
      .filter((entry) => entry.when > existingTip.when)
      .map((entry) => `${describeEntry(entry)} is at or before the 0118 tip but would be pending`);
    expect(leakedShipped).toEqual([]);

    // Pending is exactly the appended suffix, in journal order.
    expect(pending).toEqual(appended.map((entry) => entry.tag));

    // The known out-of-order identity: the late 0114 passkey migration is
    // appended after the tip and pending, while the shipped 0114 is not.
    const late0114Position = journal.entries.findIndex((entry) => entry.tag === LATE_0114_TAG);
    expect(late0114Position).toBeGreaterThan(tipPosition);
    expect(pending).toContain(LATE_0114_TAG);
    expect(journal.entries.some((entry) => entry.tag === SHIPPED_0114_TAG)).toBe(true);
    expect(pending).not.toContain(SHIPPED_0114_TAG);
  });
});
