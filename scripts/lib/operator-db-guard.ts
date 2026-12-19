/**
 * Refuse an operator script whose DATABASE_URL role cannot see every row.
 *
 * Under activated RLS (FORCE, no tenant context) the application role reads 0
 * rows from every protected table, so a whole-database rotation would report
 * success while rotating nothing. A probe count cannot tell that apart from an
 * empty database, so this checks the catalog instead. Each table must be
 * readable in full by the connected role: superuser or BYPASSRLS, RLS not
 * enabled (before activation), table owner without FORCE (owners bypass
 * unforced RLS), or table owner with the exact owner-only
 * `steward_migration_maintenance` policy that scripts/postgres/rls-activate.sql
 * installs and verifies, and no restrictive policy that applies to the role
 * directly, through membership, or through PUBLIC.
 *
 * Each name is resolved the way the script's unqualified queries resolve it,
 * through the session search_path, and must land in `public`, the schema that
 * activation and the RLS manifests verify. A role or URL search_path that puts
 * a same-named table elsewhere first is refused: the script would rewrite that
 * table instead and report success while `public` keeps the old root.
 */
import type { createDb } from "../../packages/db/src/client";
import { hasPGLiteOverride } from "../../packages/db/src/client";
import {
  type RlsReadinessEnv,
  rlsPgliteRequested,
  rlsReadinessEnforced,
} from "../../packages/db/src/rls-readiness";

type CatalogClient = ReturnType<typeof createDb>["client"];

const ROLE_REFUSED =
  "OPERATOR_DB_ROLE_REFUSED: the DATABASE_URL role cannot read every row of the tables this script rewrites. " +
  "Run it with the migration (table owner) login, never the application or platform role. Nothing was read or written.";
const PGLITE_REFUSED =
  "OPERATOR_DB_PGLITE_WITHOUT_OVERRIDE: STEWARD_DB_MODE=pglite or STEWARD_PGLITE_MEMORY=true is set outside development or test. " +
  "Unset it; this script always connects to DATABASE_URL. Nothing was read or written.";

export class OperatorDbGuardError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "OperatorDbGuardError";
  }
}

export async function assertOperatorDatabase(
  client: CatalogClient,
  tables: readonly string[],
  env: RlsReadinessEnv = process.env,
): Promise<void> {
  if (rlsReadinessEnforced(env) && rlsPgliteRequested(env) && !hasPGLiteOverride()) {
    throw new OperatorDbGuardError(PGLITE_REFUSED);
  }
  const rows = await client<{ role: string; full: boolean | null }[]>`
    SELECT r.rolname AS role,
      c.oid IS NOT NULL AND (r.rolsuper OR r.rolbypassrls OR NOT c.relrowsecurity
      OR (c.relowner = r.oid AND NOT c.relforcerowsecurity) OR (
        c.relowner = r.oid
        AND EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid
          AND p.polname = 'steward_migration_maintenance' AND p.polcmd = '*' AND p.polpermissive
          AND p.polroles = ARRAY[r.oid]::oid[]
          AND pg_get_expr(p.polqual, p.polrelid) = 'true'
          AND pg_get_expr(p.polwithcheck, p.polrelid) = 'true')
        AND NOT EXISTS (SELECT 1 FROM pg_policy p, unnest(p.polroles) AS pr(oid)
          WHERE p.polrelid = c.oid AND NOT p.polpermissive
          AND (pr.oid = 0 OR pg_has_role(r.oid, pr.oid, 'USAGE')))
      )) AS full
    FROM unnest(string_to_array(${tables.join(",")}, ',')) AS t(name)
    CROSS JOIN pg_roles r
    LEFT JOIN pg_class c ON c.oid = to_regclass(quote_ident(t.name)) AND c.relkind IN ('r', 'p')
      AND c.relnamespace = 'public'::regnamespace
    WHERE r.rolname = current_user`;
  const appRole = env.STEWARD_APP_DATABASE_ROLE?.trim();
  if (
    rows.length !== tables.length ||
    rows.some((row) => row.full !== true || (appRole && row.role === appRole))
  ) {
    throw new OperatorDbGuardError(ROLE_REFUSED);
  }
}
