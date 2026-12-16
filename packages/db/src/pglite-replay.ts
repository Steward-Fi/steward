/**
 * Test harness only. Exposed as the `@stwd/db/pglite-replay` subpath for the
 * invariants ITF replay adapters; production code imports `@stwd/db/pglite`.
 */
import { PGlite } from "@electric-sql/pglite";
import { bindPGLite, type PGLiteDb, runPGLiteMigrations } from "./pglite";

/** Migrate a throwaway in-memory database and return its data directory image. */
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

// Replay runs both inside and outside NODE_ENV=test. Keep the process-local
// template independent of the on-disk unit test fixture cache.
/** Each caller owns a new database and must close its client. */
export const createReplayPGLiteDb = makeReplayDbFactory();
