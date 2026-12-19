import { describe, expect, test } from "bun:test";
import { assertOperatorDatabase } from "../lib/operator-db-guard";

// A stand-in for the postgres.js tagged-template client: records whether the
// guard queried at all and returns the given catalog rows.
function catalog(rows: Array<{ role: string; full: boolean | null }>) {
  const state = { queried: false };
  const client = async () => {
    state.queried = true;
    return rows;
  };
  return { state, client: client as never };
}

const TABLES = ["secrets", "agents"];
const full = (role = "migrator") => TABLES.map(() => ({ role, full: true }));

describe("operator DB guard: PGlite flags without an installed override", () => {
  for (const [label, nodeEnv] of [
    ["production", { NODE_ENV: "production" }],
    ["unset", {}],
    ["empty", { NODE_ENV: "" }],
  ] as const) {
    for (const flag of [{ STEWARD_DB_MODE: "pglite" }, { STEWARD_PGLITE_MEMORY: "true" }]) {
      test(`refuses ${Object.keys(flag)[0]} with NODE_ENV ${label} before any query`, async () => {
        const { state, client } = catalog(full());
        await expect(
          assertOperatorDatabase(client, TABLES, { ...nodeEnv, ...flag }),
        ).rejects.toThrow("OPERATOR_DB_PGLITE_WITHOUT_OVERRIDE");
        expect(state.queried).toBe(false);
      });
    }
  }

  for (const NODE_ENV of ["test", "development"]) {
    test(`does not refuse the flag under explicit NODE_ENV=${NODE_ENV}`, async () => {
      const { state, client } = catalog(full());
      await assertOperatorDatabase(client, TABLES, { NODE_ENV, STEWARD_DB_MODE: "pglite" });
      expect(state.queried).toBe(true);
    });
  }
});

describe("operator DB guard: catalog verdict", () => {
  const env = { NODE_ENV: "production" };

  test("passes only when every table is fully readable", async () => {
    await assertOperatorDatabase(catalog(full()).client, TABLES, env);
    for (const rows of [
      [
        { role: "app", full: true },
        { role: "app", full: false },
      ],
      [
        { role: "app", full: true },
        { role: "app", full: null },
      ],
      // A missing table yields fewer rows than requested.
      [{ role: "migrator", full: true }],
    ]) {
      await expect(assertOperatorDatabase(catalog(rows).client, TABLES, env)).rejects.toThrow(
        "OPERATOR_DB_ROLE_REFUSED",
      );
    }
  });

  test("refuses the configured application role even if the catalog would pass", async () => {
    await expect(
      assertOperatorDatabase(catalog(full("app")).client, TABLES, {
        ...env,
        STEWARD_APP_DATABASE_ROLE: " app ",
      }),
    ).rejects.toThrow("OPERATOR_DB_ROLE_REFUSED");
  });
});
