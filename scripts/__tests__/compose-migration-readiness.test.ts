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

type ComposeService = {
  environment?: Record<string, unknown> | string[];
  extends?: unknown;
};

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

// Compose merges an extended service's environment under the child's. Resolve
// same-file `extends: { service }` and refuse every other form, so a service
// cannot hide its environment from this check.
function effectiveEnvironment(
  services: Record<string, ComposeService>,
  name: string,
  seen: string[] = [],
): Record<string, string> {
  const definition = services[name];
  if (!definition) throw new Error(`unknown service ${name}`);
  if (seen.includes(name)) throw new Error(`extends cycle at ${name}`);
  const own = serviceEnvironment(definition);
  if (definition.extends === undefined) return own;
  const ext = definition.extends as { service?: unknown; file?: unknown } | string;
  if (typeof ext !== "object" || ext === null || ext.file !== undefined) {
    throw new Error(`${name}: unsupported extends form ${JSON.stringify(ext)}`);
  }
  if (typeof ext.service !== "string" || !services[ext.service]) {
    throw new Error(`${name}: extends unknown service ${JSON.stringify(ext.service)}`);
  }
  return { ...effectiveEnvironment(services, ext.service, [...seen, name]), ...own };
}

function productionSkipMigrationServicesIn(file: string, services: Record<string, ComposeService>) {
  const found: { file: string; service: string; env: Record<string, string> }[] = [];
  for (const service of Object.keys(services)) {
    const env = effectiveEnvironment(services, service);
    // The runtime image sets ENV NODE_ENV=production, so an unset value is production.
    const production = (env.NODE_ENV ?? "production") === "production";
    const skips = env.SKIP_MIGRATIONS === "1" || env.SKIP_MIGRATIONS === "true";
    if (production && skips) found.push({ file, service, env: { NODE_ENV: "production", ...env } });
  }
  return found;
}

function productionSkipMigrationServices() {
  return composeFiles().flatMap((file) => {
    const parsed = Bun.YAML.parse(readFileSync(join(ROOT, file), "utf8")) as {
      services?: Record<string, ComposeService>;
    };
    return productionSkipMigrationServicesIn(file, parsed.services ?? {});
  });
}

describe("Compose production migration readiness", () => {
  test("interpolation follows Compose defaults for an operator-supplied env", () => {
    expect(interpolate("${NODE_ENV:-production}")).toBe("production");
    expect(interpolate("${MODE-drizzle}")).toBe("drizzle");
    expect(interpolate("${SECRET:?SECRET required}")).toBe("required-placeholder");
    expect(interpolate("${OPTIONAL}")).toBe("");
    expect(interpolate("a$$b")).toBe("a$b");
  });

  test("same-file extends is resolved and any other form fails loudly", () => {
    const base = { environment: { NODE_ENV: "production", SKIP_MIGRATIONS: "true" } };
    const [inherited] = productionSkipMigrationServicesIn("fixture.yml", {
      base: { environment: { PORT: "1" } },
      api: { extends: { service: "base" }, environment: base.environment },
      child: { extends: { service: "api" } },
    }).filter(({ service }) => service === "child");
    expect(inherited?.env.SKIP_MIGRATIONS).toBe("true");
    for (const extendsForm of [
      { file: "other.yml", service: "base" },
      { service: "missing" },
      "base",
    ]) {
      expect(() =>
        productionSkipMigrationServicesIn("fixture.yml", {
          base,
          api: { extends: extendsForm },
        }),
      ).toThrow(/extends/);
    }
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
