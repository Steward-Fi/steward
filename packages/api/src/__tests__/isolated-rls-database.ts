import { createPostgresClient } from "@stwd/db";
import { fixtureSecrets, redactedTail, runSecretStatement } from "./pg-output-redaction";

/** Random per-run suffix shared by the isolated database and its roles. */
export function isolatedRlsSuffix() {
  return crypto.randomUUID().replaceAll("-", "").slice(0, 16);
}

/**
 * Database and role names for one isolated run. Each name is interpolated as an
 * unquoted identifier, so the prefix is restricted and sized to leave room for
 * the 17-byte suffix within PostgreSQL's 63-byte identifier limit.
 */
export function isolatedRlsNames(prefix: string, suffix: string) {
  if (!/^[a-z][a-z0-9_]{0,45}$/.test(prefix)) {
    throw new Error("Invalid isolated database prefix");
  }
  return {
    database: `${prefix}_${suffix}`,
    roles: {
      app: `app_${suffix}`,
      platform: `platform_${suffix}`,
      migration: `migration_${suffix}`,
      bootstrap: `bootstrap_${suffix}`,
    },
  };
}

/** The part of the control client that teardown uses. */
export interface IsolatedRlsControl {
  unsafe(query: string): PromiseLike<unknown>;
  end(): PromiseLike<unknown>;
}

/**
 * Close the test clients, then always attempt the drop. A failure to close a
 * client must not leak the isolated database or roles: `with (force)`
 * terminates any connection left open. The database is dropped first because
 * the roles own objects in it, then every role drop is attempted on its own so
 * one failure does not leak the rest. The control connection is always ended.
 * A single failure is rethrown unchanged; several are aggregated in operation
 * order (close, database, roles, end).
 */
export async function disposeIsolatedRlsDatabase(
  control: IsolatedRlsControl,
  {
    database,
    roles,
    createdDatabase,
    closeClients,
  }: {
    database: string;
    roles: Record<string, string>;
    createdDatabase: boolean;
    closeClients?: () => Promise<unknown>;
  },
) {
  const errors: unknown[] = [];
  let closeFailed = false;
  try {
    await closeClients?.();
  } catch (error) {
    errors.push(error);
    closeFailed = true;
  }
  if (createdDatabase) {
    const drops = [
      `drop database ${database} with (force)`,
      ...Object.values(roles).map((role) => `drop role if exists ${role}`),
    ];
    for (const drop of drops) {
      try {
        await control.unsafe(drop);
      } catch (error) {
        errors.push(error);
      }
    }
  }
  let message = closeFailed
    ? "Closing isolated RLS clients and dropping the isolated database both failed"
    : "Dropping the isolated RLS database and roles failed";
  try {
    await control.end();
  } catch (error) {
    errors.push(error);
    message = "Ending the isolated RLS control connection and earlier cleanup failed";
  }
  if (errors.length === 1) throw errors[0];
  if (errors.length > 1) throw new AggregateError(errors, message);
}

/** Replay the deployment chain on a disposable database, never the shared CI schema. */
export function isolatedRlsDatabase(
  source: string,
  prefix: string,
  { additionalSecrets = [] }: { additionalSecrets?: readonly string[] } = {},
) {
  // Integration's service login is the migration administrator. Never run the
  // operations under test as that identity or change the shared service schema.
  const suffix = isolatedRlsSuffix();
  const { database, roles } = isolatedRlsNames(prefix, suffix);
  const passwords = Object.fromEntries(
    [roles.app, roles.platform, roles.migration].map((role) => [role, crypto.randomUUID()]),
  );
  const isolatedUrl = new URL(source);
  isolatedUrl.pathname = `/${database}`;
  function login(role: string) {
    const url = new URL(isolatedUrl);
    url.username = role;
    url.password = passwords[role];
    return url.href;
  }
  const options = {
    max: 1,
    lockTimeoutMs: 8000,
    statementTimeoutMs: 15000,
    connectTimeoutSeconds: 5,
  };
  const control = createPostgresClient(source, options);
  // Every connection string and generated password this fixture knows about.
  function knownSecrets(): string[] {
    const roleUrls = [roles.app, roles.platform, roles.migration].map(login);
    return fixtureSecrets(
      [source, isolatedUrl, ...roleUrls],
      [...Object.values(passwords), ...additionalSecrets],
    );
  }

  async function command(label: string, args: string[], env: Record<string, string>) {
    const child = Bun.spawn(args, {
      cwd: new URL("../../../../", import.meta.url).pathname,
      env: { ...process.env, ...env },
      stdout: "pipe",
      stderr: "pipe",
    });
    const [code, stdout, stderr] = await Promise.all([
      child.exited,
      new Response(child.stdout).text(),
      new Response(child.stderr).text(),
    ]);
    if (code !== 0) {
      const tail = (text: string) => redactedTail(text, knownSecrets());
      throw new Error(
        `${label} failed with exit code ${code}\n--- stderr tail ---\n${tail(stderr)}\n--- stdout tail ---\n${tail(stdout)}`,
      );
    }
  }

  // Run one checked-in operator script with the fixture role names.
  const operator = (file: string, connectionString: string) => {
    const url = new URL(connectionString);
    const password = decodeURIComponent(url.password);
    url.password = "";
    return command(
      file,
      [
        "psql",
        "--no-psqlrc",
        "--dbname",
        url.href,
        ...Object.entries(roles).flatMap(([kind, role]) => ["-v", `steward_${kind}_role=${role}`]),
        "-f",
        `scripts/postgres/${file}.sql`,
      ],
      { PGPASSWORD: password },
    );
  };

  let createdDatabase = false;
  async function activate() {
    await control.unsafe(`create database ${database}`);
    createdDatabase = true;
    // Mirror the canonical docker-compose activation chain
    // (docs/runbooks/institutional-self-hosting.md 3.2, docker-compose.yml):
    // admin through 0112, bootstrap, prepare-0113, migrator through 0113,
    // upgrade-pre, migrator through 0129 (the already-deployed release), then
    // 0130 and 0131 as the restricted migrator, bootstrap-final, upgrade-final, activate.
    const migrate = (label: string, url: string, throughTag?: string) =>
      command(
        label,
        throughTag
          ? [
              "bun",
              "-e",
              `import { runMigrations } from "./packages/db/src/migrate"; await runMigrations({throughTag: ${JSON.stringify(throughTag)}});`,
            ]
          : ["bun", "packages/db/src/migrate.ts"],
        { DATABASE_URL: url },
      );
    await migrate(
      "admin migration through 0112",
      isolatedUrl.href,
      "0112_rls_activation_release_gates",
    );
    await operator("rls-bootstrap", isolatedUrl.href);
    for (const role of [roles.app, roles.platform, roles.migration]) {
      await runSecretStatement(`alter role ${role} password`, () =>
        control.unsafe(`alter role ${role} password '${passwords[role]}'`),
      );
    }
    await operator("rls-prepare-personal-lifecycle", isolatedUrl.href);
    await migrate(
      "restricted migration through 0113",
      login(roles.migration),
      "0113_personal_tenant_account_lifecycle",
    );
    await operator("rls-upgrade-personal-lifecycle", isolatedUrl.href);
    await migrate(
      "restricted migration through 0129",
      login(roles.migration),
      "0129_delegation_chains",
    );
    await operator("rls-bootstrap", isolatedUrl.href);
    await operator("rls-upgrade-personal-lifecycle", isolatedUrl.href);
    await migrate("restricted 0130 and 0131 migrations", login(roles.migration));
    await operator("rls-bootstrap", isolatedUrl.href);
    await operator("rls-upgrade-personal-lifecycle", isolatedUrl.href);
    // Activation requires both current_user and session_user to be the migrator.
    await operator("rls-activate", login(roles.migration));
  }
  function dispose(closeClients?: () => Promise<unknown>) {
    return disposeIsolatedRlsDatabase(control, {
      database,
      roles,
      createdDatabase,
      closeClients,
    });
  }
  return { database, suffix, isolatedUrl, login, roles, options, activate, operator, dispose };
}
