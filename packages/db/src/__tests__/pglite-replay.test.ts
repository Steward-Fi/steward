import { expect, it, mock } from "bun:test";
import { buildReplayTemplate, makeReplayDbFactory } from "../pglite";

it("shares a failed template build and retries on the next call", async () => {
  const failure = new Error("injected replay snapshot failure");
  const build = mock(buildReplayTemplate).mockRejectedValueOnce(failure);
  const createReplayPGLiteDb = makeReplayDbFactory(build);
  const results = await Promise.allSettled([createReplayPGLiteDb(), createReplayPGLiteDb()]);
  expect(build).toHaveBeenCalledTimes(1);
  expect(results).toEqual([
    { status: "rejected", reason: failure },
    { status: "rejected", reason: failure },
  ]);

  const { client } = await createReplayPGLiteDb();
  try {
    expect(build).toHaveBeenCalledTimes(2);
    expect((await client.query("SELECT id FROM tenants")).rows).toEqual([]);
  } finally {
    await client.close();
  }
}, 30_000);
