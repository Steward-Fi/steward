/**
 * PGLite adapter for Steward — runs Postgres in-process via WASM.
 *
 * Use this for local / desktop mode (Electrobun) where no external
 * PostgreSQL server is available.
 *
 * Environment detection:
 *   - STEWARD_DB_MODE=pglite  → always use PGLite
 *   - No DATABASE_URL set     → fall back to PGLite
 *   - STEWARD_PGLITE_PATH    → persistence directory (default ~/.steward/data)
 *   - STEWARD_PGLITE_MEMORY  → if "true", use in-memory (no persistence)
 */

import { createHash, randomUUID } from "node:crypto";
import { existsSync } from "node:fs";
import { chmod, lstat, mkdir, readdir, readFile, rename, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { PGlite } from "@electric-sql/pglite";
import { drizzle } from "drizzle-orm/pglite";

import * as schema from "./schema";
import * as schemaAuth from "./schema-auth";

export type PGLiteDb = ReturnType<typeof drizzle<typeof schema & typeof schemaAuth>>;

let globalPGLite: { client: PGlite; db: PGLiteDb } | undefined;

/**
 * Resolve the data directory for PGLite persistence.
 */
export function getDataDir(): string {
  if (process.env.STEWARD_PGLITE_PATH) {
    return resolve(process.env.STEWARD_PGLITE_PATH);
  }
  return join(homedir(), ".steward", "data");
}

/**
 * Determine whether PGLite should be used based on environment variables.
 */
export function shouldUsePGLite(): boolean {
  if (process.env.STEWARD_DB_MODE === "pglite") return true;
  if (!process.env.DATABASE_URL) return true;
  return false;
}

/**
 * Run all SQL migration files from the drizzle/ folder in lexicographic order.
 *
 * This reads every *.sql file (excluding meta/), splits on the Drizzle
 * statement-breakpoint marker, and executes each statement sequentially.
 * The `__steward_migrations` table tracks which files have already been applied
 * so restarts with a persistent data dir don't re-run migrations.
 */
async function runPGLiteMigrations(client: PGlite): Promise<void> {
  const migrationsFolder = new URL("../drizzle", import.meta.url).pathname;

  // Create tracking table
  await client.exec(`
    CREATE TABLE IF NOT EXISTS __steward_migrations (
      tag TEXT PRIMARY KEY,
      applied_at TIMESTAMP WITH TIME ZONE DEFAULT now()
    );
  `);

  // Get already-applied migrations
  const applied = await client.query<{ tag: string }>(
    "SELECT tag FROM __steward_migrations ORDER BY tag",
  );
  const appliedSet = new Set(applied.rows.map((r) => r.tag));

  // Read all SQL files (skip meta/ directory and non-.sql)
  const files = await readdir(migrationsFolder);
  const sqlFiles = files.filter((f) => f.endsWith(".sql") && !f.startsWith(".")).sort();

  for (const file of sqlFiles) {
    const tag = file.replace(/\.sql$/, "");
    if (appliedSet.has(tag)) continue;

    const filePath = join(migrationsFolder, file);
    const sql = await readFile(filePath, "utf-8");

    // Split on Drizzle's statement-breakpoint marker, or fall back to semicolons
    const statements = sql.includes("--> statement-breakpoint")
      ? sql.split("--> statement-breakpoint")
      : [sql];

    for (const stmt of statements) {
      const trimmed = stmt.trim();
      if (!trimmed || trimmed === "--") continue;
      try {
        await client.exec(trimmed);
      } catch (err: unknown) {
        const message = err instanceof Error ? err.message : String(err);
        // Ignore "already exists" errors for idempotent migrations
        if (message.includes("already exists") || message.includes("duplicate key")) {
          continue;
        }
        throw new Error(
          `Migration ${file} failed: ${message}\nStatement: ${trimmed.slice(0, 200)}`,
        );
      }
    }

    await client.query("INSERT INTO __steward_migrations (tag) VALUES ($1)", [tag]);
    console.log(`[pglite] Applied migration: ${file}`);
  }
}

/**
 * Fingerprint the installed PGlite build without importing its package.json
 * subpath, which the package `exports` map does not expose under every loader.
 */
async function pgliteVersionFingerprint(): Promise<string> {
  let dir = dirname(fileURLToPath(import.meta.resolve("@electric-sql/pglite")));
  for (let depth = 0; depth < 6; depth += 1) {
    try {
      const pkg = JSON.parse(await readFile(join(dir, "package.json"), "utf8")) as {
        name?: unknown;
        version?: unknown;
      };
      if (pkg.name === "@electric-sql/pglite" && typeof pkg.version === "string") {
        return pkg.version;
      }
    } catch {
      // keep walking up
    }
    const parent = dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return "unknown";
}

/** Cache only the freshly migrated fixture, never a caller's database. */
async function createTestClient(): Promise<PGlite> {
  const dir =
    process.env.STEWARD_PGLITE_SNAPSHOT_DIR ?? join(homedir(), ".cache", "steward", "pglite-tests");
  const migrations = new URL("../drizzle/", import.meta.url);
  const files = (await readdir(migrations)).filter((file) => file.endsWith(".sql")).sort();
  const hash = createHash("sha256").update(await pgliteVersionFingerprint());
  for (const file of [...files, "meta/_journal.json"]) {
    hash
      .update(file)
      .update("\0")
      .update(await readFile(new URL(file, migrations)))
      .update("\0");
  }
  const path = join(dir, `${hash.digest("hex")}.tar`);
  if (existsSync(path)) {
    const loadDataDir = new Blob([new Uint8Array(await readFile(path))]);
    return new PGlite({ dataDir: "memory://", loadDataDir });
  }
  const client = new PGlite("memory://");
  try {
    await runPGLiteMigrations(client);
    await client.exec("CHECKPOINT");
    const snapshot = await client.dumpDataDir("none");
    await mkdir(dir, { recursive: true, mode: 0o700 });
    const tmp = `${path}.${randomUUID()}.tmp`;
    await writeFile(tmp, new Uint8Array(await snapshot.arrayBuffer()), { flag: "wx", mode: 0o600 });
    await rename(tmp, path);
    return client;
  } catch (error) {
    await client.close();
    throw error;
  }
}

function bindPGLite(client: PGlite): { client: PGlite; db: PGLiteDb } {
  const db = drizzle(client, {
    schema: { ...schema, ...schemaAuth },
  });

  return { client, db };
}

export async function buildReplayTemplate(): Promise<Blob> {
  const client = new PGlite("memory://");
  try {
    await runPGLiteMigrations(client);
    await client.exec("CHECKPOINT");
    return await client.dumpDataDir("none");
  } finally {
    await client.close();
  }
}

/** Each replay harness shares one pristine image, never a caller's database. */
export function makeReplayDbFactory(buildTemplate = buildReplayTemplate) {
  let replayTemplate: Promise<Blob> | undefined;

  return async function createReplayPGLiteDb(): Promise<{ client: PGlite; db: PGLiteDb }> {
    if (!replayTemplate) {
      const template = buildTemplate().catch((error) => {
        if (replayTemplate === template) replayTemplate = undefined;
        throw error;
      });
      replayTemplate = template;
    }
    const loadDataDir = await replayTemplate;
    const client = await PGlite.create({ dataDir: "memory://", loadDataDir });
    return bindPGLite(client);
  };
}

/**
 * Create a PGLite-backed Drizzle instance.
 *
 * @param dataDir - directory for persistence, or "memory://" for in-memory
 */
export async function createPGLiteDb(dataDir?: string): Promise<{ client: PGlite; db: PGLiteDb }> {
  const useMemory = process.env.STEWARD_PGLITE_MEMORY === "true";

  let connectionTarget: string;
  if (useMemory || dataDir === "memory://") {
    connectionTarget = "memory://";
  } else {
    const dir = dataDir ?? getDataDir();
    // SEC-090: the data directory holds encrypted wallet keys, refresh-token
    // hashes, webhook secrets, and audit chains — it must be owner-only.
    // chmod unconditionally so directories created before this guard (or by
    // hand with a permissive umask) are tightened on next start.
    if (!existsSync(dir)) {
      await mkdir(dir, { recursive: true, mode: 0o700 });
      console.log(`[pglite] Created data directory: ${dir}`);
    }
    const dataDirStat = await lstat(dir);
    if (dataDirStat.isSymbolicLink()) {
      throw new Error(`[pglite] Refusing symbolic-link data directory: ${dir}`);
    }
    if (!dataDirStat.isDirectory()) {
      throw new Error(`[pglite] Data path is not a directory: ${dir}`);
    }
    await chmod(dir, 0o700);
    connectionTarget = dir;
  }

  console.log(`[pglite] Initializing PGLite at: ${connectionTarget}`);
  const client =
    connectionTarget === "memory://" &&
    process.env.NODE_ENV === "test" &&
    process.env.STEWARD_PGLITE_SNAPSHOT !== "0"
      ? await createTestClient()
      : new PGlite(connectionTarget);

  // Run migrations
  await runPGLiteMigrations(client);

  return bindPGLite(client);
}

/**
 * Get or create the global PGLite DB singleton.
 * Mirrors the getDb() / getSql() pattern from client.ts.
 */
export async function getPGLiteDb(): Promise<PGLiteDb> {
  if (!globalPGLite) {
    globalPGLite = await createPGLiteDb();
  }
  return globalPGLite.db;
}

export async function getPGLiteClient(): Promise<PGlite> {
  if (!globalPGLite) {
    globalPGLite = await createPGLiteDb();
  }
  return globalPGLite.client;
}

export async function closePGLiteDb(): Promise<void> {
  if (!globalPGLite) return;
  await globalPGLite.client.close();
  globalPGLite = undefined;
}
