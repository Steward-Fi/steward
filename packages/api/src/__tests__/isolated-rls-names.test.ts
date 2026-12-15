import { describe, expect, test } from "bun:test";
import { isolatedRlsNames, isolatedRlsSuffix } from "./isolated-rls-database";

// PostgreSQL truncates identifiers longer than NAMEDATALEN - 1 bytes.
const PG_IDENTIFIER_MAX_BYTES = 63;
const bytes = (name: string) => new TextEncoder().encode(name).length;

describe("isolated RLS fixture names", () => {
  test("accepts a 46-character prefix and keeps every identifier within 63 bytes", () => {
    const suffix = isolatedRlsSuffix();
    const { database, roles } = isolatedRlsNames("a".repeat(46), suffix);
    const names = [database, ...Object.values(roles)];
    expect(names).toHaveLength(5);
    expect(Object.keys(roles).sort()).toEqual(["app", "bootstrap", "migration", "platform"]);
    for (const name of names) {
      expect(name.endsWith(`_${suffix}`)).toBe(true);
      expect(bytes(name)).toBeLessThanOrEqual(PG_IDENTIFIER_MAX_BYTES);
    }
    // The longest prefix lands exactly on the limit, so any longer suffix fails here.
    expect(bytes(database)).toBe(PG_IDENTIFIER_MAX_BYTES);
  });

  test("uses a lowercase alphanumeric suffix of fixed length", () => {
    for (let i = 0; i < 20; i++) expect(isolatedRlsSuffix()).toMatch(/^[0-9a-f]{16}$/);
  });

  test.each([
    ["47 characters", "a".repeat(47)],
    ["uppercase", "Lock_order"],
    ["leading digit", "1lock_order"],
    ["hyphen", "lock-order"],
    ["empty", ""],
  ])("rejects a prefix with %s", (_case, prefix) => {
    expect(() => isolatedRlsNames(prefix, isolatedRlsSuffix())).toThrow(
      "Invalid isolated database prefix",
    );
  });
});
