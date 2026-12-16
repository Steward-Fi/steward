import { makeReplayDbFactory } from "./pglite";

// Replay runs both inside and outside NODE_ENV=test. Keep the process-local
// template independent of the on-disk unit test fixture cache.
/** Test harness only. Each caller owns a new database and must close its client. */
export const createReplayPGLiteDb = makeReplayDbFactory();
