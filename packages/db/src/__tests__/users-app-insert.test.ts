import { expect, test } from "bun:test";
import { resolve } from "node:path";
import { getTableColumns } from "drizzle-orm";
import { APP_USERS_INSERT_COLUMNS } from "../rls-deployment-safety";
import { users } from "../schema-auth";
import { appInsertableUsers, insertAppUser } from "../users-app-insert";

const root = resolve(import.meta.dir, "../../../..");

// Include non-literal values: excess-property checks alone would allow these.
function checkInsertTypes(db: Parameters<typeof insertAppUser>[0]) {
  const deactivated = { email: "closed@example.test", deactivatedAt: new Date() };
  // @ts-expect-error global deactivation is not an app write
  insertAppUser(db, deactivated);
  // @ts-expect-error revocation is not an app write
  insertAppUser(db, { tokensRevokedBefore: 0 });
  const rows: PromiseLike<(typeof users.$inferSelect)[]> = insertAppUser(db, { email: null });
  return rows;
}
void checkInsertTypes;

test("app users projection, readiness, bootstrap grant and activation manifest agree", async () => {
  const columns = Object.values(getTableColumns(appInsertableUsers))
    .map((c) => c.name)
    .sort();
  expect(columns).toEqual([...APP_USERS_INSERT_COLUMNS]);
  const bootstrap = await Bun.file(resolve(root, "scripts/postgres/rls-bootstrap.sql")).text();
  const grant = bootstrap
    .replaceAll(/'\s*'/g, "")
    .match(/GRANT INSERT\s*\(([^)]+)\)\s+ON public\.users TO %I',\s*:'steward_app_role'/);
  expect(grant?.[1].split(/,\s*/).sort()).toEqual(columns);
  const activation = await Bun.file(resolve(root, "scripts/postgres/rls-activate.sql")).text();
  const tuples =
    activation.match(
      /'column:public\.users\.'[^;]+?FROM \(VALUES([\s\S]*?)\) user_columns\(/,
    )?.[1] ?? "";
  expect(Array.from(tuples.matchAll(/\('([^']+)',\s*'INSERT'\)/g), (m) => m[1]).sort()).toEqual(
    columns,
  );
  const all = Object.values(getTableColumns(users))
    .map((c) => c.name)
    .sort();
  expect(all).toEqual([...columns, "deactivated_at", "tokens_revoked_before"].sort());
});

test("production user inserts must go through insertAppUser", async () => {
  const violations: string[] = [];
  for await (const path of new Bun.Glob("packages/*/src/**/*.{ts,tsx,js,jsx,mts,cts,mjs,cjs}").scan(
    root,
  )) {
    if (
      path.includes("/__tests__/") ||
      /\.(test|spec)\.[^.]+$/.test(path) ||
      path === "packages/invariants/src/replay/oidc-pkce-adapter.ts" ||
      path === "packages/db/src/users-app-insert.ts"
    )
      continue;
    const source = await Bun.file(resolve(root, path)).text();
    // Match direct users references, not aliased imports.
    if (/\binsert\s*\(\s*users\s*\)/.test(source)) violations.push(path);
  }
  expect(violations).toEqual([]);
});
