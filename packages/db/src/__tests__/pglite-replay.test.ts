import { expect, it, mock } from "bun:test";
import { buildReplayTemplate, makeReplayDbFactory } from "../pglite-replay";

it("shares one successful template build across concurrent callers", async () => {
  const build = mock(buildReplayTemplate);
  const createReplayPGLiteDb = makeReplayDbFactory(build);
  const [first, second] = await Promise.all([createReplayPGLiteDb(), createReplayPGLiteDb()]);
  try {
    expect(build).toHaveBeenCalledTimes(1);
    expect(first.client).not.toBe(second.client);

    await first.client.exec("CREATE TABLE replay_isolation_probe (id int)");
    const probe = "SELECT to_regclass('replay_isolation_probe') AS t";
    expect((await first.client.query(probe)).rows).toEqual([{ t: "replay_isolation_probe" }]);
    expect((await second.client.query(probe)).rows).toEqual([{ t: null }]);
    expect((await second.client.query("SELECT id FROM tenants")).rows).toEqual([]);
  } finally {
    await Promise.all([first.client.close(), second.client.close()]);
  }

  const third = await createReplayPGLiteDb();
  try {
    expect(build).toHaveBeenCalledTimes(1);
    expect(
      (await third.client.query("SELECT to_regclass('replay_isolation_probe') AS t")).rows,
    ).toEqual([{ t: null }]);
  } finally {
    await third.client.close();
  }
}, 30_000);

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
