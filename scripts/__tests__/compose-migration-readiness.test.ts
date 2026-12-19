/**
 * Every shipped Compose service that boots the API as production with
 * SKIP_MIGRATIONS must also choose a migration readiness mode, otherwise
 * packages/api/src/index.ts throws at module load. The CI Compose E2E runs with
 * NODE_ENV=test, so only this static check exercises the production env.
 *
 * Each service environment is interpolated the way Compose does for an operator
 * who sets only the required secrets, then fed to the real startup resolver.
 */
import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { resolveStewardMigrationReadinessConfig } from "../../packages/api/src/services/steward-release-readiness";

const ROOT = join(import.meta.dir, "..", "..");

type ComposeService = { environment?: Record<string, unknown> | string[] };

function composeFiles(): string[] {
  const glob = new Bun.Glob("**/*compose*.{yml,yaml}");
  return [...glob.scanSync({ cwd: ROOT, dot: false })]
    .filter((path) => !path.includes("node_modules/"))
    .sort();
}

// Unset optional variables take their default; required (`:?`) variables are
// present at runtime, so they resolve to a placeholder.
function interpolate(value: string): string {
  return value
    .replace(
      /\$\{[A-Za-z_][A-Za-z0-9_]*(?:(:?-)([^}]*)|(:?\?)[^}]*)?\}/g,
      (_, def, fallback, req) => (def ? fallback : req ? "required-placeholder" : ""),
    )
    .replaceAll("$$", "$");
}

function serviceEnvironment(service: ComposeService): Record<string, string> {
  const raw = service.environment ?? {};
  const entries = Array.isArray(raw)
    ? raw.map((item) => {
        const index = item.indexOf("=");
        return index < 0 ? [item, ""] : [item.slice(0, index), item.slice(index + 1)];
      })
    : Object.entries(raw).map(([key, value]) => [key, value == null ? "" : String(value)]);
  return Object.fromEntries(entries.map(([key, value]) => [key, interpolate(value)]));
}

function productionSkipMigrationServices() {
  const found: { file: string; service: string; env: Record<string, string> }[] = [];
  for (const file of composeFiles()) {
    const parsed = Bun.YAML.parse(readFileSync(join(ROOT, file), "utf8")) as {
      services?: Record<string, ComposeService>;
    };
    for (const [service, definition] of Object.entries(parsed.services ?? {})) {
      const env = serviceEnvironment(definition);
      // The runtime image sets ENV NODE_ENV=production, so an unset value is production.
      const production = (env.NODE_ENV ?? "production") === "production";
      const skips = env.SKIP_MIGRATIONS === "1" || env.SKIP_MIGRATIONS === "true";
      if (production && skips)
        found.push({ file, service, env: { NODE_ENV: "production", ...env } });
    }
  }
  return found;
}

describe("Compose production migration readiness", () => {
  test("interpolation follows Compose defaults for an operator-supplied env", () => {
    expect(interpolate("${NODE_ENV:-production}")).toBe("production");
    expect(interpolate("${MODE-drizzle}")).toBe("drizzle");
    expect(interpolate("${SECRET:?SECRET required}")).toBe("required-placeholder");
    expect(interpolate("${OPTIONAL}")).toBe("");
    expect(interpolate("a$$b")).toBe("a$b");
  });

  test("covers every shipped production API profile", () => {
    const services = productionSkipMigrationServices().map(
      ({ file, service }) => `${file}#${service}`,
    );
    expect(services).toEqual(
      expect.arrayContaining([
        "deploy/docker-compose.yml#steward",
        "deploy/enterprise-reference/docker-compose.yml#steward-api",
        "deploy/institutional/docker-compose.institutional.yml#steward-api",
        "docker-compose.yml#steward-api",
      ]),
    );
  });

  test("each production SKIP_MIGRATIONS service passes the startup resolver in drizzle mode", () => {
    for (const { file, service, env } of productionSkipMigrationServices()) {
      let config: ReturnType<typeof resolveStewardMigrationReadinessConfig> | string;
      try {
        config = resolveStewardMigrationReadinessConfig(env);
      } catch (error) {
        config = `${file}#${service}: ${(error as Error).message}`;
      }
      // These stacks run the ordinary Drizzle migrate jobs; steward-owned needs
      // the core-repair ledger that Compose does not provision.
      expect(config).toEqual({ mode: "drizzle" });
    }
  });
});
