import { afterEach, describe, expect, test } from "bun:test";
import {
  type ApproveCliIo,
  buildReviewItem,
  computeReviewDigest,
  EXIT,
  runApproveCli,
  sanitizeForTerminal,
  validateApiUrl,
} from "../approve-cli.ts";
import {
  AGENT,
  type MockApiOptions,
  startMockApi,
  TARGET,
  TENANT,
  TOKEN,
  TX,
} from "./approve-cli-mock-api.ts";

let api: ReturnType<typeof startMockApi> | null = null;
afterEach(() => {
  api?.stop();
  api = null;
});

function harness(
  opts: MockApiOptions & { answers?: Array<string | null>; files?: Record<string, string> } = {},
) {
  api = startMockApi(opts);
  const out: string[] = [];
  const err: string[] = [];
  const prompts: string[] = [];
  const answers = [...(opts.answers ?? [])];
  const io: ApproveCliIo = {
    out: (l) => out.push(l),
    err: (l) => err.push(l),
    readLine: async (p) => {
      prompts.push(p);
      return answers.length ? (answers.shift() ?? null) : null;
    },
    readFile: async (path) => {
      const content = opts.files?.[path];
      if (content === undefined) throw new Error("ENOENT");
      return content;
    },
    fetch: globalThis.fetch,
  };
  const env = { STEWARD_API_URL: api.url, STEWARD_TENANT_ID: TENANT, STEWARD_TOKEN: TOKEN };
  const all = () => [...out, ...err, ...prompts].join("\n");
  return { api, io, env, out, err, prompts, all };
}

async function digestOf(h: ReturnType<typeof harness>): Promise<string> {
  const code = await runApproveCli(["show", AGENT, TX], h.env, h.io);
  expect(code).toBe(EXIT.OK);
  const line = h.out.find((l) => l.startsWith("review digest:"));
  expect(line).toBeDefined();
  const digest = line!
    .replace("review digest:", "")
    .replace(/\((server|client)\)/, "")
    .trim();
  h.out.length = 0;
  h.api.seen.length = 0;
  return digest;
}

describe("approve-cli show", () => {
  test("displays chain, target, value, calldata, policy, requester and digest", async () => {
    const h = harness();
    const code = await runApproveCli(["show", AGENT, TX], h.env, h.io);
    expect(code).toBe(EXIT.OK);
    const text = h.out.join("\n");
    expect(text).toContain(`agent:          ${AGENT}`);
    expect(text).toContain("chain:          8453");
    expect(text).toContain(`target (to):    ${TARGET}`);
    expect(text).toContain("value (wei):    1000000000000000");
    expect(text).toContain("calldata:       selector 0xa9059cbb, 68 bytes");
    expect(text).toContain('decoded:        {"token":"native","amount":"0.001"}');
    expect(text).toContain("approved-addresses: FAIL (needs review)");
    expect(text).toContain(`requested by:   agent:${AGENT}`);
    expect(text).toMatch(/review digest: {2}sha256:[0-9a-f]{64} \(client\)/);
    expect(h.api.decisionPosts()).toHaveLength(0);
    for (const s of h.api.seen) expect(s.auth).toBe(`Bearer ${TOKEN}`);
    expect(h.all()).not.toContain(TOKEN);
  });

  test("prefers the server review digest when provided", async () => {
    const h = harness({ serverDigest: "0xabc123" });
    await runApproveCli(["show", AGENT, TX], h.env, h.io);
    expect(h.out.join("\n")).toContain("review digest:  0xabc123 (server)");
  });

  test("404 on the transaction exits NOT_FOUND", async () => {
    const h = harness({ detailStatus: 404 });
    const code = await runApproveCli(["show", AGENT, TX], h.env, h.io);
    expect(code).toBe(EXIT.NOT_FOUND);
    expect(h.err.join("\n")).toContain("HTTP 404");
  });

  test("5xx fails closed", async () => {
    const h = harness({ detailStatus: 503 });
    const code = await runApproveCli(["approve", AGENT, TX], h.env, h.io);
    expect(code).toBe(EXIT.FAIL);
    expect(h.api.decisionPosts()).toHaveLength(0);
  });
});

describe("approve-cli approve", () => {
  test("matching --confirm-digest approves and echoes the digest", async () => {
    const h = harness();
    const digest = await digestOf(h);
    const code = await runApproveCli(
      ["approve", AGENT, TX, "--confirm-digest", digest, "--comment", "looks right"],
      h.env,
      h.io,
    );
    expect(code).toBe(EXIT.OK);
    const posts = h.api.decisionPosts();
    expect(posts).toHaveLength(1);
    expect(posts[0]!.path).toBe(`/vault/${AGENT}/approve/${TX}`);
    expect(posts[0]!.body).toEqual({ reviewDigest: digest, comment: "looks right" });
    expect(h.out.join("\n")).toContain(`approved txId=${TX} txHash=0xfeedbeef`);
    expect(h.prompts).toHaveLength(0);
  });

  test("digest comparison is case-insensitive", async () => {
    const h = harness();
    const digest = await digestOf(h);
    const code = await runApproveCli(
      ["approve", AGENT, TX, `--confirm-digest=${digest.toUpperCase()}`],
      h.env,
      h.io,
    );
    expect(code).toBe(EXIT.OK);
  });

  test("mismatched --confirm-digest fails closed with zero POSTs", async () => {
    const h = harness();
    const code = await runApproveCli(
      ["approve", AGENT, TX, "--confirm-digest", `sha256:${"0".repeat(64)}`],
      h.env,
      h.io,
    );
    expect(code).toBe(EXIT.ABORTED);
    expect(h.api.decisionPosts()).toHaveLength(0);
    expect(h.err.join("\n")).toContain("does not match");
  });

  test("transaction changed between review and decision is refused, zero POSTs", async () => {
    const h = harness({ mutateAfterDetailFetch: 1, answers: ["y"] });
    const code = await runApproveCli(["approve", AGENT, TX], h.env, h.io);
    expect(code).toBe(EXIT.ABORTED);
    expect(h.api.decisionPosts()).toHaveLength(0);
    expect(h.err.join("\n")).toContain("changed after it was reviewed");
  });

  test("interactive 'y' approves", async () => {
    const h = harness({ answers: ["y"] });
    const code = await runApproveCli(["approve", AGENT, TX], h.env, h.io);
    expect(code).toBe(EXIT.OK);
    expect(h.prompts).toHaveLength(1);
    expect(h.api.decisionPosts()).toHaveLength(1);
  });

  for (const answer of ["n", "", "yy", "sure", " no ", null]) {
    test(`interactive ${JSON.stringify(answer)} aborts with zero POSTs`, async () => {
      const h = harness({ answers: [answer] });
      const code = await runApproveCli(["approve", AGENT, TX], h.env, h.io);
      expect(code).toBe(EXIT.ABORTED);
      expect(h.api.decisionPosts()).toHaveLength(0);
    });
  }

  test("409 already resolved surfaces a clean conflict", async () => {
    const h = harness({
      answers: ["y"],
      decisionStatus: 409,
      decisionError: "Transaction already processed or not found",
    });
    const code = await runApproveCli(["approve", AGENT, TX], h.env, h.io);
    expect(code).toBe(EXIT.CONFLICT);
    expect(h.err.join("\n")).toContain("HTTP 409: Transaction already processed or not found");
    expect(h.err.join("\n")).toContain("already resolved");
  });

  test("self-approval 403 surfaces separation-of-duties hint", async () => {
    const h = harness({
      answers: ["yes"],
      decisionStatus: 403,
      decisionError: "Manual approval requires separation of duties from the requester",
    });
    const code = await runApproveCli(["approve", AGENT, TX], h.env, h.io);
    expect(code).toBe(EXIT.AUTH);
    expect(h.err.join("\n")).toContain("separation of duties");
    expect(h.err.join("\n")).toContain("must differ from the requester");
  });

  test("transaction no longer queued exits CONFLICT before prompting", async () => {
    const h = harness({ notQueued: true, answers: ["y"] });
    const code = await runApproveCli(["approve", AGENT, TX], h.env, h.io);
    expect(code).toBe(EXIT.CONFLICT);
    expect(h.prompts).toHaveLength(0);
    expect(h.api.decisionPosts()).toHaveLength(0);
  });

  test("non-pending status exits CONFLICT", async () => {
    const h = harness({ txStatus: "rejected", answers: ["y"] });
    const code = await runApproveCli(["approve", AGENT, TX], h.env, h.io);
    expect(code).toBe(EXIT.CONFLICT);
    expect(h.api.decisionPosts()).toHaveLength(0);
  });
});

describe("approve-cli reject", () => {
  test("reject with reason succeeds", async () => {
    const h = harness();
    const digest = await digestOf(h);
    const code = await runApproveCli(
      ["reject", AGENT, TX, "--confirm-digest", digest, "--reason", "unknown counterparty"],
      h.env,
      h.io,
    );
    expect(code).toBe(EXIT.OK);
    const posts = h.api.decisionPosts();
    expect(posts).toHaveLength(1);
    expect(posts[0]!.path).toBe(`/vault/${AGENT}/reject/${TX}`);
    expect(posts[0]!.body).toEqual({ reviewDigest: digest, reason: "unknown counterparty" });
    expect(h.out.join("\n")).toContain(`rejected txId=${TX}`);
  });

  test("--reason with approve and --comment with reject are usage errors", async () => {
    const h = harness();
    expect(await runApproveCli(["approve", AGENT, TX, "--reason", "x"], h.env, h.io)).toBe(
      EXIT.USAGE,
    );
    expect(await runApproveCli(["reject", AGENT, TX, "--comment", "x"], h.env, h.io)).toBe(
      EXIT.USAGE,
    );
    expect(h.api.seen).toHaveLength(0);
  });
});

describe("approve-cli auth and config", () => {
  test("missing token fails before any request", async () => {
    const h = harness();
    const code = await runApproveCli(["show", AGENT, TX], { ...h.env, STEWARD_TOKEN: "" }, h.io);
    expect(code).toBe(EXIT.USAGE);
    expect(h.api.seen).toHaveLength(0);
  });

  test("--token on argv is refused", async () => {
    const h = harness();
    const code = await runApproveCli(["show", AGENT, TX, "--token", TOKEN], h.env, h.io);
    expect(code).toBe(EXIT.USAGE);
    expect(h.api.seen).toHaveLength(0);
    expect(h.all()).not.toContain(TOKEN);
  });

  test("--token-file is read and used", async () => {
    const h = harness({ files: { "/tok": `${TOKEN}\n` } });
    const code = await runApproveCli(
      ["show", AGENT, TX, "--token-file", "/tok"],
      { ...h.env, STEWARD_TOKEN: undefined },
      h.io,
    );
    expect(code).toBe(EXIT.OK);
    expect(h.api.seen[0]!.auth).toBe(`Bearer ${TOKEN}`);
  });

  test("invalid token gives 401 AUTH and the token is never echoed, even if the server reflects it", async () => {
    const h = harness({ echoTokenInError: true });
    const wrong = "sess.WRONG-SECRET-xyz";
    const code = await runApproveCli(
      ["approve", AGENT, TX, "--confirm-digest", "sha256:00"],
      { ...h.env, STEWARD_TOKEN: wrong },
      h.io,
    );
    expect(code).toBe(EXIT.AUTH);
    expect(h.all()).not.toContain(wrong);
    expect(h.all()).toContain("[redacted]");
    expect(h.api.decisionPosts()).toHaveLength(0);
  });

  test("non-loopback http URL is refused before any request", async () => {
    const h = harness();
    const code = await runApproveCli(
      ["show", AGENT, TX],
      { ...h.env, STEWARD_API_URL: "http://steward.example.com" },
      h.io,
    );
    expect(code).toBe(EXIT.USAGE);
    expect(h.api.seen).toHaveLength(0);
    expect(h.all()).not.toContain(TOKEN);
  });

  test("network error fails closed", async () => {
    const h = harness();
    const code = await runApproveCli(
      ["show", AGENT, TX],
      { ...h.env, STEWARD_API_URL: "http://127.0.0.1:1" },
      h.io,
    );
    expect(code).toBe(EXIT.FAIL);
  });
});

describe("approve-cli helpers", () => {
  test("validateApiUrl", () => {
    expect(validateApiUrl("https://api.example.com/")).toEqual({ url: "https://api.example.com" });
    expect(validateApiUrl("https://api.example.com/v1/")).toEqual({
      url: "https://api.example.com/v1",
    });
    expect(validateApiUrl("http://localhost:3000")).toEqual({ url: "http://localhost:3000" });
    expect(validateApiUrl("http://127.0.0.5:3000")).toEqual({ url: "http://127.0.0.5:3000" });
    expect(validateApiUrl("http://[::1]:3000")).toEqual({ url: "http://[::1]:3000" });
    expect("error" in validateApiUrl("http://example.com")).toBe(true);
    expect("error" in validateApiUrl("ftp://example.com")).toBe(true);
    expect("error" in validateApiUrl("https://user:pw@example.com")).toBe(true);
    expect("error" in validateApiUrl("https://example.com/?a=1")).toBe(true);
    expect("error" in validateApiUrl("not a url")).toBe(true);
    expect("error" in validateApiUrl(undefined)).toBe(true);
  });

  test("sanitizeForTerminal strips escape sequences", () => {
    expect(sanitizeForTerminal("ok\u001b[2Jhidden\r\n")).toBe("ok?[2Jhidden??");
    expect(sanitizeForTerminal("a\u202eb")).toBe("a?b");
  });

  test("client digest is stable under key order and changes with any reviewed field", () => {
    const a = buildReviewItem(
      AGENT,
      TX,
      {
        status: "pending",
        request: { to: TARGET, value: "1", chainId: 1 },
        actionPayload: { x: 1, y: 2 },
      },
      null,
    );
    const b = buildReviewItem(
      AGENT,
      TX,
      {
        status: "pending",
        request: { chainId: 1, value: "1", to: TARGET },
        actionPayload: { y: 2, x: 1 },
      },
      null,
    );
    expect(a.reviewDigest).toBe(b.reviewDigest);
    const { reviewDigest: _ignored, ...rest } = a;
    expect(computeReviewDigest({ ...rest, value: "2" })).not.toBe(a.reviewDigest);
    expect(computeReviewDigest({ ...rest, to: "0x2" })).not.toBe(a.reviewDigest);
    expect(computeReviewDigest({ ...rest, data: "0x01" })).not.toBe(a.reviewDigest);
  });
});
