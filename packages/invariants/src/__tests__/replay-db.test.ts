import { expect, it } from "bun:test";
import { tenants } from "@stwd/db";
import { createReplayPGLiteDb } from "@stwd/db/pglite-replay";

it("isolates committed rows between replay databases", async () => {
  const row = { id: "scratch", name: "scratch", apiKeyHash: "scratch" };
  const first = await createReplayPGLiteDb();
  try {
    await first.db.insert(tenants).values(row);
    expect(await first.db.select({ id: tenants.id }).from(tenants)).toEqual([{ id: row.id }]);
  } finally {
    await first.client.close();
  }

  const second = await createReplayPGLiteDb();
  try {
    expect(await second.db.select({ id: tenants.id }).from(tenants)).toEqual([]);
    await second.db.insert(tenants).values(row);
  } finally {
    await second.client.close();
  }
}, 30_000);
