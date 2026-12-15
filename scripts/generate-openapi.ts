#!/usr/bin/env bun
/**
 * Root convenience entry point for regenerating the OpenAPI artifacts.
 *
 * The single generator implementation lives in `packages/api`. This script only
 * delegates to `bun run openapi` in that package, which refreshes:
 *
 *   - docs/openapi.json                      (runtime document)
 *   - docs/api-reference/openapi.json        (Mintlify copy)
 *   - packages/sdk/src/generated/api-types.ts (SDK API types)
 *
 * Do not add generation logic here; change `packages/api/scripts/` instead so
 * there is exactly one source of truth.
 */
import { resolve } from "node:path";

const apiDir = resolve(import.meta.dir, "../packages/api");

const result = Bun.spawnSync([process.execPath, "run", "openapi"], {
  cwd: apiDir,
  stdio: ["inherit", "inherit", "inherit"],
});

process.exit(result.exitCode ?? 1);
