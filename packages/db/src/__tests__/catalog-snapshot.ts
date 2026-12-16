import type postgres from "postgres";

// Deterministic catalog snapshot used to prove that two databases reached the
// same schema by different migration paths. Every query renders catalog
// references as names (regclass, format_type, pg_get_*def, role names), never
// OIDs, because OIDs are allocated per database and legitimately differ.
// Database names and timestamps are never selected for the same reason.
// Data-dependent state (sequence last_value, row counts, relpages, reltuples,
// relfilenode, statistics) is excluded: it reflects rows written, not shape.

// Every schema that is not owned by the server itself. Discovering the set
// (instead of hard-coding public, steward_rls, steward_bootstrap and drizzle)
// means a schema that exists on only one side is itself reported as drift.
const userSchemas = `
  n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
  AND n.nspname NOT LIKE 'pg_temp_%'
  AND n.nspname NOT LIKE 'pg_toast_temp_%'
`;

// Each category selects a text `key` (the object identity) plus the compared
// attributes. Rows are sorted in JS by key and value so ordering never depends
// on the server collation.
const categories: ReadonlyArray<readonly [string, string]> = [
  [
    "schemas",
    `SELECT n.nspname AS key, pg_get_userbyid(n.nspowner) AS owner
     FROM pg_namespace n WHERE ${userSchemas}`,
  ],
  [
    "extensions",
    `SELECT e.extname AS key, e.extversion AS version, n.nspname AS schema
     FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace`,
  ],
  [
    "relations",
    `SELECT format('%I.%I', n.nspname, c.relname) AS key,
       c.relkind::text AS kind,
       c.relpersistence::text AS persistence,
       c.relrowsecurity AS row_security,
       c.relforcerowsecurity AS force_row_security,
       c.reloptions::text AS options,
       pg_get_userbyid(c.relowner) AS owner
     FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE ${userSchemas} AND c.relkind IN ('r', 'p', 'v', 'm', 'f')`,
  ],
  [
    "columns",
    `SELECT format('%I.%I.%I', n.nspname, c.relname, a.attname) AS key,
       a.attnum AS position,
       format_type(a.atttypid, a.atttypmod) AS type,
       a.attnotnull AS not_null,
       pg_get_expr(d.adbin, d.adrelid) AS default_expr,
       a.attidentity::text AS identity,
       a.attgenerated::text AS generated,
       CASE WHEN a.attcollation = 0 THEN NULL ELSE a.attcollation::regcollation::text END AS collation
     FROM pg_attribute a
     JOIN pg_class c ON c.oid = a.attrelid
     JOIN pg_namespace n ON n.oid = c.relnamespace
     LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
     WHERE ${userSchemas} AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
       AND a.attnum > 0 AND NOT a.attisdropped`,
  ],
  [
    "views",
    `SELECT format('%I.%I', n.nspname, c.relname) AS key,
       pg_get_viewdef(c.oid, true) AS definition
     FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE ${userSchemas} AND c.relkind IN ('v', 'm')`,
  ],
  [
    "indexes",
    `SELECT format('%I.%I', n.nspname, i.relname) AS key,
       pg_get_indexdef(i.oid) AS definition
     FROM pg_index x
     JOIN pg_class i ON i.oid = x.indexrelid
     JOIN pg_namespace n ON n.oid = i.relnamespace
     WHERE ${userSchemas}`,
  ],
  [
    "constraints",
    `SELECT format('%I.%s.%I', n.nspname,
         COALESCE(quote_ident(c.relname), 'type ' || quote_ident(t.typname)), k.conname) AS key,
       k.contype::text AS type,
       pg_get_constraintdef(k.oid, true) AS definition,
       k.condeferrable AS deferrable,
       k.condeferred AS deferred,
       k.convalidated AS validated,
       k.connoinherit AS no_inherit
     FROM pg_constraint k
     JOIN pg_namespace n ON n.oid = k.connamespace
     LEFT JOIN pg_class c ON c.oid = k.conrelid
     LEFT JOIN pg_type t ON t.oid = k.contypid
     WHERE ${userSchemas}`,
  ],
  [
    "policies",
    `SELECT format('%I.%I.%I', n.nspname, c.relname, p.polname) AS key,
       p.polcmd::text AS command,
       p.polpermissive AS permissive,
       ARRAY(
         SELECT role FROM (
           SELECT CASE WHEN r = 0 THEN 'public' ELSE pg_get_userbyid(r)::text END AS role
           FROM unnest(p.polroles) r
         ) roles ORDER BY role COLLATE "C"
       )::text AS roles,
       pg_get_expr(p.polqual, p.polrelid) AS using_expr,
       pg_get_expr(p.polwithcheck, p.polrelid) AS with_check
     FROM pg_policy p
     JOIN pg_class c ON c.oid = p.polrelid
     JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE ${userSchemas}`,
  ],
  [
    "triggers",
    // Internal triggers back FK constraints and are covered by "constraints".
    `SELECT format('%I.%I.%I', n.nspname, c.relname, t.tgname) AS key,
       pg_get_triggerdef(t.oid, true) AS definition,
       t.tgenabled::text AS enabled
     FROM pg_trigger t
     JOIN pg_class c ON c.oid = t.tgrelid
     JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE ${userSchemas} AND NOT t.tgisinternal`,
  ],
  [
    "routines",
    `SELECT format('%I.%I(%s)', n.nspname, p.proname,
         pg_get_function_identity_arguments(p.oid)) AS key,
       p.prokind::text AS kind,
       pg_get_function_result(p.oid) AS result,
       l.lanname AS language,
       md5(p.prosrc) AS body_md5,
       p.prosecdef AS security_definer,
       p.proconfig::text AS config,
       p.provolatile::text AS volatility,
       p.proisstrict AS strict,
       p.proleakproof AS leakproof,
       p.proparallel::text AS parallel,
       pg_get_userbyid(p.proowner) AS owner
     FROM pg_proc p
     JOIN pg_namespace n ON n.oid = p.pronamespace
     JOIN pg_language l ON l.oid = p.prolang
     WHERE ${userSchemas}`,
  ],
  [
    "types",
    // Enum labels are aggregated in enumsortorder, so a reordered or added
    // label is drift. Table row types are implied by "relations" and skipped.
    `SELECT format('%I.%I', n.nspname, t.typname) AS key,
       t.typtype::text AS kind,
       CASE WHEN t.typtype = 'd' THEN format_type(t.typbasetype, t.typtypmod) END AS base_type,
       t.typnotnull AS not_null,
       t.typdefault AS default_expr,
       ARRAY(
         SELECT e.enumlabel FROM pg_enum e WHERE e.enumtypid = t.oid ORDER BY e.enumsortorder
       )::text AS enum_labels,
       pg_get_userbyid(t.typowner) AS owner
     FROM pg_type t
     JOIN pg_namespace n ON n.oid = t.typnamespace
     LEFT JOIN pg_class c ON c.oid = t.typrelid
     WHERE ${userSchemas}
       AND t.typtype IN ('e', 'd', 'c', 'r', 'm')
       AND (c.oid IS NULL OR c.relkind = 'c')`,
  ],
  [
    "sequences",
    `SELECT format('%I.%I', n.nspname, c.relname) AS key,
       format_type(s.seqtypid, NULL) AS type,
       s.seqstart::text AS start,
       s.seqincrement::text AS increment,
       s.seqmin::text AS min,
       s.seqmax::text AS max,
       s.seqcache::text AS cache,
       s.seqcycle AS cycle,
       (
         SELECT format('%s.%I', d.refobjid::regclass::text, a.attname)
         FROM pg_depend d
         JOIN pg_attribute a ON a.attrelid = d.refobjid AND a.attnum = d.refobjsubid
         WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid
           AND d.refclassid = 'pg_class'::regclass AND d.deptype IN ('a', 'i')
       ) AS owned_by
     FROM pg_sequence s
     JOIN pg_class c ON c.oid = s.seqrelid
     JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE ${userSchemas}`,
  ],
  [
    "grants",
    // ACLs are exploded per grantee and privilege. A NULL ACL is normalized to
    // acldefault so "never touched" and "explicitly equal to the default" are
    // the same effective privileges and do not count as drift.
    `SELECT format('%s %s %s %s', o.object, pg_get_userbyid(a.grantor),
         CASE WHEN a.grantee = 0 THEN 'public' ELSE pg_get_userbyid(a.grantee) END,
         a.privilege_type) AS key,
       a.is_grantable AS grantable
     FROM (
       SELECT 'schema ' || quote_ident(n.nspname) AS object,
         COALESCE(n.nspacl, acldefault('n', n.nspowner)) AS acl
       FROM pg_namespace n WHERE ${userSchemas}
       UNION ALL
       SELECT 'relation ' || format('%I.%I', n.nspname, c.relname),
         COALESCE(c.relacl, acldefault(CASE WHEN c.relkind = 'S' THEN 's' ELSE 'r' END::"char", c.relowner))
       FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
       WHERE ${userSchemas} AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
       UNION ALL
       SELECT 'routine ' || format('%I.%I(%s)', n.nspname, p.proname,
           pg_get_function_identity_arguments(p.oid)),
         COALESCE(p.proacl, acldefault('f', p.proowner))
       FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
       WHERE ${userSchemas}
       UNION ALL
       SELECT 'type ' || format('%I.%I', n.nspname, t.typname),
         COALESCE(t.typacl, acldefault('T', t.typowner))
       FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
       WHERE ${userSchemas} AND t.typtype IN ('e', 'd', 'c', 'r', 'm') AND t.typrelid = 0
     ) o, aclexplode(o.acl) a`,
  ],
  [
    "default_privileges",
    `SELECT format('%s %s %s', pg_get_userbyid(d.defaclrole),
         COALESCE(n.nspname, '*'), d.defaclobjtype) AS key,
       d.defaclacl::text AS acl
     FROM pg_default_acl d LEFT JOIN pg_namespace n ON n.oid = d.defaclnamespace`,
  ],
  [
    "rules",
    // View _RETURN rules are covered by "views".
    `SELECT format('%I.%I.%I', n.nspname, c.relname, r.rulename) AS key,
       pg_get_ruledef(r.oid, true) AS definition
     FROM pg_rewrite r
     JOIN pg_class c ON c.oid = r.ev_class
     JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE ${userSchemas} AND r.rulename <> '_RETURN'`,
  ],
  [
    "event_triggers",
    `SELECT e.evtname AS key, e.evtevent AS event, e.evtenabled::text AS enabled,
       e.evttags::text AS tags, p.oid::regprocedure::text AS function
     FROM pg_event_trigger e JOIN pg_proc p ON p.oid = e.evtfoid`,
  ],
];

export const catalogCategories = categories.map(([name]) => name);

type Entry = { key: string; value: string };
export type CatalogSnapshot = Record<string, Entry[]>;

function byText(left: string, right: string) {
  return left < right ? -1 : left > right ? 1 : 0;
}

export async function catalogSnapshot(db: postgres.Sql): Promise<CatalogSnapshot> {
  const snapshot: CatalogSnapshot = {};
  for (const [name, query] of categories) {
    const rows = await db.unsafe<Array<Record<string, unknown>>>(query);
    snapshot[name] = Array.from(rows, (row) => {
      const { key, ...rest } = row;
      return { key: String(key), value: JSON.stringify(rest) };
    }).sort((left, right) => byText(left.key, right.key) || byText(left.value, right.value));
  }
  return snapshot;
}

function groupByKey(entries: Entry[]) {
  const grouped = new Map<string, string[]>();
  for (const { key, value } of entries) grouped.set(key, [...(grouped.get(key) ?? []), value]);
  return grouped;
}

// Returns null when equal, otherwise a short report naming the first
// differing category and only the entries that differ in it.
export function firstCatalogDifference(
  actualLabel: string,
  actual: CatalogSnapshot,
  expectedLabel: string,
  expected: CatalogSnapshot,
): string | null {
  for (const name of catalogCategories) {
    const left = groupByKey(actual[name] ?? []);
    const right = groupByKey(expected[name] ?? []);
    const lines: string[] = [];
    const keys = [...new Set([...left.keys(), ...right.keys()])].sort(byText);
    for (const key of keys) {
      const a = left.get(key);
      const b = right.get(key);
      if (!a) lines.push(`  only in ${expectedLabel}: ${key} ${b?.join(" | ")}`);
      else if (!b) lines.push(`  only in ${actualLabel}: ${key} ${a.join(" | ")}`);
      else if (a.join("\n") !== b.join("\n")) {
        lines.push(`  changed: ${key}`);
        lines.push(`    ${actualLabel}: ${a.join(" | ")}`);
        lines.push(`    ${expectedLabel}: ${b.join(" | ")}`);
      }
    }
    if (lines.length > 0) {
      return [`catalog drift in "${name}" (${actualLabel} vs ${expectedLabel}):`, ...lines].join(
        "\n",
      );
    }
  }
  return null;
}
