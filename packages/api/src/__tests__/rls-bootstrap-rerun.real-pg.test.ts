import { afterAll, beforeAll, describe, expect, setDefaultTimeout, test } from "bun:test";
import { assertRlsDeploymentSafety, createPostgresClient } from "@stwd/db";
import { drizzle } from "drizzle-orm/postgres-js";
import { assertRlsPolicySafety } from "../../../db/src/rls-deployment-safety";
import { isolatedRlsDatabase } from "./isolated-rls-database";

// rls-bootstrap.sql must not deadlock with autovacuum (CI flake F2). Its ACL
// statements rewrite pg_class tuples, and an autovacuum worker that holds
// ShareUpdateExclusiveLock on a table waits on that tuple for its stats
// update. If bootstrap then requests AccessExclusiveLock on the same table
// (ALTER ... OWNER TO), the two wait on each other. The script therefore
// skips already-owned objects, so a re-run takes no AccessExclusiveLock on
// them, and locks drifted tables before its first catalog write. Drifted
// objects must still be re-owned. The proof replays the full deployment chain
// on a disposable database, never the shared CI schema.
setDefaultTimeout(240_000);

const source = process.env.DATABASE_URL;
if (!source || source.startsWith("file:") || process.env.STEWARD_PGLITE_MEMORY) {
  throw new Error("RLS bootstrap re-run proof requires a real PostgreSQL DATABASE_URL");
}

const isolated = isolatedRlsDatabase(source, "bootstrap_rerun");
const { isolatedUrl, roles, options } = isolated;
const inspector = createPostgresClient(isolatedUrl.href, options);
const reader = createPostgresClient(isolatedUrl.href, { ...options, statementTimeoutMs: 60_000 });
// Stands in for an autovacuum worker on the ledger table. Its own lock_timeout
// bounds a wait on bootstrap's transaction below the script's 10s timeout.
const holder = createPostgresClient(isolatedUrl.href, {
  ...options,
  lockTimeoutMs: 5000,
  statementTimeoutMs: 60_000,
});

interface OwnershipSummary {
  tables: number;
  tables_owned: number;
  sequences: number;
  sequences_owned: number;
  types: number;
  types_owned: number;
}

async function ownership(): Promise<OwnershipSummary> {
  const [row] = await inspector<OwnershipSummary[]>`
    SELECT
      count(*) FILTER (WHERE c.relkind IN ('r', 'p'))::int AS tables,
      count(*) FILTER (
        WHERE c.relkind IN ('r', 'p') AND pg_get_userbyid(c.relowner) = ${roles.migration}
      )::int AS tables_owned,
      count(*) FILTER (WHERE c.relkind = 'S')::int AS sequences,
      count(*) FILTER (
        WHERE c.relkind = 'S' AND pg_get_userbyid(c.relowner) = ${roles.migration}
      )::int AS sequences_owned,
      (SELECT count(*)::int FROM pg_type t JOIN pg_namespace tn ON tn.oid = t.typnamespace
        WHERE tn.nspname = 'public' AND t.typtype IN ('e', 'd')) AS types,
      (SELECT count(*)::int FROM pg_type t JOIN pg_namespace tn ON tn.oid = t.typnamespace
        WHERE tn.nspname = 'public' AND t.typtype IN ('e', 'd')
          AND pg_get_userbyid(t.typowner) = ${roles.migration}) AS types_owned
    FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname IN ('public', 'drizzle') AND c.relkind IN ('r', 'p', 'S')
  `;
  return row as OwnershipSummary;
}

function expectFullyOwned(summary: OwnershipSummary) {
  expect(summary.tables).toBeGreaterThan(0);
  expect(summary.sequences).toBeGreaterThan(0);
  expect(summary.types).toBeGreaterThan(0);
  expect(summary).toEqual({
    ...summary,
    tables_owned: summary.tables,
    sequences_owned: summary.sequences,
    types_owned: summary.types,
  });
}

/**
 * Re-run rls-bootstrap.sql while another session holds AccessShareLock on
 * every migration-role-owned table in its scope. A no-op `ALTER TABLE ...
 * OWNER TO` would queue behind that reader until the script's lock_timeout
 * fails it. Returns the relations the reader held.
 */
async function rerunBootstrapBehindReader(): Promise<string[]> {
  return reader.begin(async (tx) => {
    const held = await tx<{ relation: string }[]>`
      SELECT format('%I.%I', n.nspname, c.relname) AS relation
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace
      WHERE n.nspname IN ('public', 'drizzle') AND c.relkind IN ('r', 'p')
        AND pg_get_userbyid(c.relowner) = ${roles.migration}
      ORDER BY 1
    `;
    const relations = held.map((row) => row.relation);
    expect(relations.length).toBeGreaterThan(0);
    await tx.unsafe(`LOCK TABLE ${relations.join(", ")} IN ACCESS SHARE MODE`);
    // Any AccessExclusiveLock request on a held table would queue behind this
    // reader until the script's lock_timeout fails the whole bootstrap.
    await isolated.operator("rls-bootstrap", isolatedUrl.href);
    // The reader still holds every lock it took, so nothing displaced it.
    const [lockRow] = await tx<{ locked: number }[]>`
      SELECT count(*)::int AS locked FROM pg_locks
      WHERE pid = pg_backend_pid() AND locktype = 'relation'
        AND mode = 'AccessShareLock' AND granted
        AND relation = ANY(${relations}::regclass[])
    `;
    expect(lockRow?.locked).toBe(relations.length);
    return relations;
  });
}

describe("rls-bootstrap re-run ownership pass", () => {
  beforeAll(async () => {
    await isolated.activate();
  });

  afterAll(async () => {
    await isolated.dispose(async () => {
      await Promise.allSettled([inspector.end(), reader.end(), holder.end()]);
    });
  });

  test("activation establishes migration ownership and app readiness detects maintenance policy drift", async () => {
    // The first bootstrap ran against admin-owned objects in the same
    // transaction that created the migration role, so this also proves the
    // first-run path still re-owns everything.
    expectFullyOwned(await ownership());

    const app = createPostgresClient(isolated.login(roles.app), options);
    const db = drizzle(app);
    const expectations = {
      expectedRole: roles.app,
      expectedPlatformRole: roles.platform,
      expectedMigrationRole: roles.migration,
      expectedBootstrapRole: roles.bootstrap,
    };
    // TODO: After the tenant_set_user_deactivation digest and ledger fixes from
    // nyx/steward-migrate-collision-ledger-order (90631a64) land, use the full
    // deployment gate for positive checks too and remove the policy-phase import.
    const policyReadiness = () => assertRlsPolicySafety(db, expectations, new Set(["core"]));
    const drift = "RLS_DEPLOYMENT_MAINTENANCE_POLICY_DRIFT";
    try {
      await policyReadiness();
      await inspector`ALTER POLICY steward_migration_maintenance ON public.agents TO PUBLIC USING (true)`;
      await expect(assertRlsDeploymentSafety(db, expectations)).rejects.toThrow(drift);
      await inspector`ALTER POLICY steward_migration_maintenance ON public.agents TO ${inspector(roles.migration)}`;
      await policyReadiness();
      await inspector`DROP POLICY steward_migration_maintenance ON public.agents`;
      await expect(assertRlsDeploymentSafety(db, expectations)).rejects.toThrow(drift);
      await inspector`CREATE POLICY steward_migration_maintenance ON public.agents
        FOR ALL TO ${inspector(roles.migration)} USING (true) WITH CHECK (true)`;
      await policyReadiness();

      // Removing all parentheses from this false expression would spell "true".
      await inspector`CREATE FUNCTION public.ue() RETURNS boolean LANGUAGE sql AS 'SELECT false'`;
      await inspector`CREATE FUNCTION public.tr(boolean) RETURNS boolean LANGUAGE sql AS 'SELECT $1'`;
      await inspector`ALTER POLICY steward_migration_maintenance ON public.agents USING (tr(ue()))`;
      await expect(assertRlsDeploymentSafety(db, expectations)).rejects.toThrow(drift);
      // Activation drops and recreates maintenance policies before verifying them.
      await isolated.operator("rls-activate", isolated.login(roles.migration));
      await policyReadiness();
      await inspector`DROP FUNCTION public.tr(boolean), public.ue()`;
    } finally {
      await app.end();
    }
  });

  test("a re-run takes no AccessExclusiveLock on already-owned tables", async () => {
    const before = await ownership();
    const relations = await rerunBootstrapBehindReader();
    expect(relations).toContain("drizzle.__drizzle_migrations");
    expect(relations.length).toBe(before.tables);
    expect(await ownership()).toEqual(before);
  });

  test("a re-run still re-owns drifted tables, sequences, and types", async () => {
    // Pick a public table that owns a serial sequence (ALTER TABLE ... OWNER
    // recurses to it, as an out-of-band ownership change would) and an enum.
    const [drift] = await inspector<
      { tbl: string | null; seq: string | null; typ: string | null }[]
    >`
      SELECT
        (SELECT format('%I.%I', tn.nspname, t.relname) FROM pg_class s
          JOIN pg_depend d ON d.classid = 'pg_class'::regclass AND d.objid = s.oid
            AND d.refclassid = 'pg_class'::regclass AND d.deptype = 'a'
          JOIN pg_class t ON t.oid = d.refobjid
          JOIN pg_namespace tn ON tn.oid = t.relnamespace
          WHERE s.relkind = 'S' AND tn.nspname = 'public' AND t.relkind = 'r'
          ORDER BY t.relname, s.relname LIMIT 1) AS tbl,
        (SELECT format('%I.%I', sn.nspname, s.relname) FROM pg_class s
          JOIN pg_namespace sn ON sn.oid = s.relnamespace
          JOIN pg_depend d ON d.classid = 'pg_class'::regclass AND d.objid = s.oid
            AND d.refclassid = 'pg_class'::regclass AND d.deptype = 'a'
          JOIN pg_class t ON t.oid = d.refobjid
          JOIN pg_namespace tn ON tn.oid = t.relnamespace
          WHERE s.relkind = 'S' AND tn.nspname = 'public' AND t.relkind = 'r'
          ORDER BY t.relname, s.relname LIMIT 1) AS seq,
        (SELECT format('%I.%I', n.nspname, t.typname) FROM pg_type t
          JOIN pg_namespace n ON n.oid = t.typnamespace
          WHERE n.nspname = 'public' AND t.typtype = 'e' ORDER BY t.typname LIMIT 1) AS typ
    `;
    const { tbl, seq, typ } = drift ?? {};
    if (!tbl || !seq || !typ) throw new Error("expected a serial-owning table and an enum");
    // Drift to the connected administrator, which is what out-of-band
    // operator DDL leaves behind.
    await inspector.unsafe(`ALTER TABLE ${tbl} OWNER TO CURRENT_USER`);
    await inspector.unsafe(`ALTER TYPE ${typ} OWNER TO CURRENT_USER`);
    // A standalone sequence is not re-owned through any table, so only the
    // ALTER SEQUENCE branch can repair it.
    const standalone = "public.bootstrap_rerun_standalone_seq";
    await inspector.unsafe(`CREATE SEQUENCE ${standalone}`);
    await inspector.unsafe("ALTER SCHEMA drizzle OWNER TO CURRENT_USER");
    const drifted = await ownership();
    expect(drifted.tables_owned).toBe(drifted.tables - 1);
    expect(drifted.sequences_owned).toBe(drifted.sequences - 2);
    expect(drifted.types_owned).toBe(drifted.types - 1);

    // The reader holds only the still-owned tables, so the re-run takes its
    // exclusive lock on the drifted table alone.
    const relations = await rerunBootstrapBehindReader();
    expect(relations).not.toContain(tbl);
    expect(relations.length).toBe(drifted.tables - 1);

    const [resolved] = await inspector<
      { tbl: string; seq: string; standalone: string; typ: string; schema: string }[]
    >`
      SELECT
        (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = ${tbl}::regclass) AS tbl,
        (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = ${seq}::regclass) AS seq,
        (SELECT pg_get_userbyid(relowner) FROM pg_class
          WHERE oid = ${standalone}::regclass) AS standalone,
        (SELECT pg_get_userbyid(typowner) FROM pg_type WHERE oid = ${typ}::regtype) AS typ,
        (SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname = 'drizzle') AS schema
    `;
    expect(resolved).toEqual({
      tbl: roles.migration,
      seq: roles.migration,
      standalone: roles.migration,
      typ: roles.migration,
      schema: roles.migration,
    });
    expectFullyOwned(await ownership());
  });

  test("a drifted ledger table is locked before its catalog entry is written, so autovacuum cannot deadlock it", async () => {
    const ledger = "drizzle.__drizzle_migrations";
    await inspector.unsafe(`ALTER TABLE ${ledger} OWNER TO CURRENT_USER`);
    let bootstrap: Promise<unknown> | undefined;
    await holder.begin(async (tx) => {
      const [self] = await tx<{ pid: number }[]>`SELECT pg_backend_pid() AS pid`;
      // Autovacuum's VACUUM ANALYZE holds this mode for the whole run.
      await tx.unsafe(`LOCK TABLE ${ledger} IN SHARE UPDATE EXCLUSIVE MODE`);
      // Settle into a value so a failure surfaces at the assertion below,
      // not as an unhandled rejection while the holder is still open.
      bootstrap = isolated.operator("rls-bootstrap", isolatedUrl.href).then(
        () => null,
        (error: unknown) => error,
      );
      // Bootstrap must now be queued for AccessExclusiveLock behind the holder.
      let waiting = 0;
      for (let attempt = 0; attempt < 200 && waiting === 0; attempt += 1) {
        const [row] = await inspector<{ waiting: number }[]>`
          SELECT count(*)::int AS waiting FROM pg_locks
          WHERE locktype = 'relation' AND relation = ${ledger}::regclass
            AND mode = 'AccessExclusiveLock' AND NOT granted AND pid <> ${self?.pid ?? 0}
        `;
        waiting = row?.waiting ?? 0;
        if (waiting === 0) await new Promise((resolve) => setTimeout(resolve, 25));
      }
      expect(waiting).toBe(1);
      // Autovacuum's final stats update rewrites the ledger's pg_class row. If
      // bootstrap had already rewritten that row (the ledger GRANT) before
      // queueing for the relation, this would wait on bootstrap's transaction
      // and close a deadlock cycle.
      const [locked] = await tx<{ oid: number }[]>`
        SELECT oid::int AS oid FROM pg_class WHERE oid = ${ledger}::regclass FOR UPDATE
      `;
      expect(locked?.oid).toBeGreaterThan(0);
    });
    expect(await bootstrap).toBeNull();
    const [owner] = await inspector<{ owner: string }[]>`
      SELECT pg_get_userbyid(relowner) AS owner FROM pg_class WHERE oid = ${ledger}::regclass
    `;
    expect(owner?.owner).toBe(roles.migration);
    expectFullyOwned(await ownership());
  });

  test("a drifted partitioned parent does not lock its already-owned partitions", async () => {
    // LOCK TABLE recurses to partitions unless ONLY is given, but ALTER TABLE
    // ... OWNER TO does not. The lock prepass must match the ownership pass,
    // so a reader of an already-owned partition never blocks bootstrap.
    const parent = "drizzle.bootstrap_rerun_parent";
    const child = "drizzle.bootstrap_rerun_child";
    await inspector.unsafe(`CREATE TABLE ${parent} (k integer) PARTITION BY RANGE (k)`);
    await inspector.unsafe(`CREATE TABLE ${child} PARTITION OF ${parent} DEFAULT`);
    await inspector.unsafe(`ALTER TABLE ONLY ${child} OWNER TO ${roles.migration}`);
    const ownerOf = async (relation: string) => {
      const [row] = await inspector<{ owner: string }[]>`
        SELECT pg_get_userbyid(relowner) AS owner FROM pg_class WHERE oid = ${relation}::regclass
      `;
      return row?.owner;
    };
    expect(await ownerOf(parent)).not.toBe(roles.migration);
    expect(await ownerOf(child)).toBe(roles.migration);

    const outcome = await reader.begin(async (tx) => {
      await tx.unsafe(`LOCK TABLE ONLY ${child} IN ACCESS SHARE MODE`);
      // An AccessExclusiveLock request on the child would queue behind this
      // reader until the script's lock_timeout fails the whole bootstrap.
      const result = await isolated.operator("rls-bootstrap", isolatedUrl.href).then(
        () => null,
        (error: unknown) => error,
      );
      const [held] = await tx<{ locked: number }[]>`
        SELECT count(*)::int AS locked FROM pg_locks
        WHERE pid = pg_backend_pid() AND locktype = 'relation'
          AND mode = 'AccessShareLock' AND granted AND relation = ${child}::regclass
      `;
      return { result, locked: held?.locked };
    });
    expect(outcome).toEqual({ result: null, locked: 1 });
    expect(await ownerOf(parent)).toBe(roles.migration);
    expect(await ownerOf(child)).toBe(roles.migration);
  });
});
