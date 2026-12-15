/**
 * Subprocess tests for the steward-approve bin: the real entry point is spawned
 * with piped stdin against a local Bun.serve mock API.
 */
import { afterEach, describe, expect, test } from "bun:test";
import { fileURLToPath } from "node:url";
import {
  AGENT,
  type MockApiOptions,
  startMockApi,
  TENANT,
  TOKEN,
  TX,
} from "./approve-cli-mock-api.ts";

const BIN = fileURLToPath(new URL("../bin/approve-cli.ts", import.meta.url));

let api: ReturnType<typeof startMockApi> | null = null;
afterEach(() => {
  api?.stop();
  api = null;
});

async function run(
  args: string[],
  opts: { stdin?: string; env?: Record<string, string | undefined>; api?: MockApiOptions } = {},
) {
  api = startMockApi(opts.api);
  const env: Record<string, string> = {
    PATH: process.env.PATH ?? "",
    HOME: process.env.HOME ?? "",
    STEWARD_API_URL: api.url,
    STEWARD_TENANT_ID: TENANT,
    STEWARD_TOKEN: TOKEN,
  };
  for (const [k, v] of Object.entries(opts.env ?? {})) {
    if (v === undefined) delete env[k];
    else env[k] = v;
  }
  const proc = Bun.spawn(["bun", BIN, ...args], {
    env,
    stdin: opts.stdin === undefined ? "ignore" : new TextEncoder().encode(opts.stdin),
    stdout: "pipe",
    stderr: "pipe",
  });
  const [stdout, stderr, code] = await Promise.all([
    new Response(proc.stdout).text(),
    new Response(proc.stderr).text(),
    proc.exited,
  ]);
  return { stdout, stderr, code, api };
}

function digestFrom(stdout: string): string {
  const line = stdout.split("\n").find((l) => l.startsWith("review digest:"));
  if (!line) throw new Error(`no digest in ${stdout}`);
  return line
    .replace("review digest:", "")
    .replace(/\((server|client)\)/, "")
    .trim();
}

describe("steward-approve bin", () => {
  test("show prints the review on stdout and exits 0", async () => {
    const r = await run(["show", AGENT, TX]);
    expect(r.code).toBe(0);
    expect(r.stdout).toContain("chain:          8453");
    expect(r.stdout).toContain("target (to):    0x1111111111111111111111111111111111111111");
    expect(r.stdout).toContain("value (wei):    1000000000000000");
    expect(r.stdout).toContain(`requested by:   agent:${AGENT}`);
    expect(r.stdout).toMatch(/review digest: {2}sha256:[0-9a-f]{64}/);
    expect(r.stdout + r.stderr).not.toContain(TOKEN);
  }, 20_000);

  test("approve with matching --confirm-digest succeeds", async () => {
    const shown = await run(["show", AGENT, TX]);
    const digest = digestFrom(shown.stdout);
    shown.api.stop();
    const r = await run(["approve", AGENT, TX, "--confirm-digest", digest]);
    expect(r.code).toBe(0);
    expect(r.stdout).toContain(`approved txId=${TX} txHash=0xfeedbeef`);
    expect(r.api.decisionPosts()).toHaveLength(1);
    expect(r.stdout + r.stderr).not.toContain(TOKEN);
  }, 20_000);

  test("mismatched --confirm-digest exits 6 and sends zero POSTs", async () => {
    const r = await run(["approve", AGENT, TX, "--confirm-digest", `sha256:${"f".repeat(64)}`]);
    expect(r.code).toBe(6);
    expect(r.api.decisionPosts()).toHaveLength(0);
  }, 20_000);

  test("interactive 'y' on stdin approves", async () => {
    const r = await run(["approve", AGENT, TX], { stdin: "y\n" });
    expect(r.code).toBe(0);
    expect(r.stderr).toContain('type "y" to confirm');
    expect(r.api.decisionPosts()).toHaveLength(1);
  }, 20_000);

  for (const [label, stdin] of [
    ["n", "n\n"],
    ["empty line", "\n"],
    ["EOF", ""],
    ["closed stdin", undefined],
  ] as const) {
    test(`interactive ${label} aborts with exit 6 and zero POSTs`, async () => {
      const r = await run(["approve", AGENT, TX], { stdin });
      expect(r.code).toBe(6);
      expect(r.api.decisionPosts()).toHaveLength(0);
    }, 20_000);
  }

  test("reject with reason succeeds", async () => {
    const r = await run(["reject", AGENT, TX, "--reason", "wrong recipient"], { stdin: "y\n" });
    expect(r.code).toBe(0);
    expect(r.stdout).toContain(`rejected txId=${TX}`);
    const posts = r.api.decisionPosts();
    expect(posts).toHaveLength(1);
    expect((posts[0]!.body as Record<string, unknown>).reason).toBe("wrong recipient");
  }, 20_000);

  test("missing token exits 2 without contacting the API", async () => {
    const r = await run(["show", AGENT, TX], { env: { STEWARD_TOKEN: undefined } });
    expect(r.code).toBe(2);
    expect(r.api.seen).toHaveLength(0);
  }, 20_000);

  test("invalid token exits 3 and never echoes the token", async () => {
    const wrong = "sess.WRONG-SECRET-from-env-42";
    const r = await run(["show", AGENT, TX], {
      env: { STEWARD_TOKEN: wrong },
      api: { echoTokenInError: true },
    });
    expect(r.code).toBe(3);
    expect(r.stdout + r.stderr).not.toContain(wrong);
    expect(r.stderr).toContain("HTTP 401");
  }, 20_000);

  test("non-https remote URL exits 2 without leaking the token", async () => {
    const r = await run(["show", AGENT, TX], {
      env: { STEWARD_API_URL: "http://steward.example.com" },
    });
    expect(r.code).toBe(2);
    expect(r.stderr).toContain("https");
    expect(r.stdout + r.stderr).not.toContain(TOKEN);
  }, 20_000);

  test("409 already resolved exits 5", async () => {
    const r = await run(["approve", AGENT, TX], {
      stdin: "y\n",
      api: { decisionStatus: 409, decisionError: "Transaction already processed or not found" },
    });
    expect(r.code).toBe(5);
    expect(r.stderr).toContain("HTTP 409");
  }, 20_000);

  test("self-approval 403 exits 3 with an actionable message", async () => {
    const r = await run(["approve", AGENT, TX], {
      stdin: "y\n",
      api: {
        decisionStatus: 403,
        decisionError: "Manual approval requires separation of duties from the requester",
      },
    });
    expect(r.code).toBe(3);
    expect(r.stderr).toContain("separation of duties");
  }, 20_000);
});
