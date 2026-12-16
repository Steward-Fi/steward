/** Sequential replay against the Safe Hono router. Authentication context and
 * RPC snapshots are fixtures; transactions, EIP-712 recovery, policy, audit,
 * packing and persistence all run in production code. No broadcast endpoint. */
import { randomUUID } from "node:crypto";
import { closeDb, getDb, safeAccounts, safeProposals, tenants } from "@stwd/db";
import { setPGLiteOverride } from "@stwd/db/pglite";
import { createReplayPGLiteDb } from "@stwd/db/pglite-replay";
import { SAFE_TX_EIP712_TYPES, type SafeReadClient } from "@stwd/vault";
import { Hono } from "hono";
import { concat, encodeFunctionData, hashTypedData, parseAbi, zeroAddress } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import {
  asInt,
  asRecord,
  asSet,
  asStr,
  type ItfTrace,
  type ItfValue,
  ReplayDivergence,
} from "./itf";
import { noteReplayStep } from "./replay-diagnostics";

export const SAFE_MUTANTS = [
  "safe_ignore_tenant",
  "safe_ignore_role",
  "safe_ignore_session",
  "safe_ignore_mfa",
  "safe_duplicate",
  "safe_non_owner",
  "safe_ignore_independence",
  "safe_skip_ready",
  "safe_recheck_skip_quorum",
  "safe_recheck_skip_live",
  "safe_recheck_ignore_terminal",
  "safe_stale_payload",
  "safe_future_payload",
  "safe_submit_promote_changed_set",
] as const;
export type SafeMutant = (typeof SAFE_MUTANTS)[number];
type Mode = SafeMutant | "none";
interface Router {
  safeRoutes: Hono;
  setSafeReadClientFactoryForTests(
    factory: ((chainId: number) => SafeReadClient | null) | null,
  ): void;
  setSafePromotionSetCheckForTests(check: (() => boolean) | null): void;
}
const API_ROOT = "../../../api/src";
const chainId = 8453;
const safeAddress = "0x1111111111111111111111111111111111111411";
const tx = {
  to: "0x2222222222222222222222222222222222222222",
  value: 42n,
  data: "0x",
  operation: 0,
  safeTxGas: 0n,
  baseGas: 0n,
  gasPrice: 0n,
  gasToken: zeroAddress,
  refundReceiver: zeroAddress,
} as const;
function typedTx(nonce: bigint) {
  return {
    domain: { chainId, verifyingContract: safeAddress },
    types: SAFE_TX_EIP712_TYPES,
    primaryType: "SafeTx",
    message: { ...tx, nonce },
  } as const;
}
const abi = parseAbi([
  "function execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes) payable returns (bool)",
]);
const names = ["A", "B", "C", "D"];
const keys = new Map(names.map((name) => [name, privateKeyToAccount(generatePrivateKey())]));
function key(name: string) {
  const account = keys.get(name);
  if (!account) throw new Error(`Unknown Safe signer ${name}`);
  return account;
}
const address = (name: string) => key(name).address;
const source = (name: string) => (name === "A" ? "steward" : "external");
const signerKind = (name: string) => (name === "A" ? "kms" : "hardware");
const policy = {
  requireDistinctPhysicalSigners: true,
  minExternalSigners: 1,
  disjointRoles: [["operator", "officer"]],
};
const home = `safe-${randomUUID()}`;
const foreign = `safe-${randomUUID()}`;
interface RequestStep {
  kind: string;
  actor: string;
  input: string;
  rpc: string;
  racer: string;
}
type Snapshot = Record<string, ItfValue>;
function owners(s: Snapshot) {
  return [...asSet(s.owners, "owners")].map((n) => asStr(n, "owner")).sort();
}
function list(v: ItfValue) {
  if (!Array.isArray(v)) throw new Error("Expected Safe list");
  return v.map((x) => asStr(x, "entry"));
}

function txNonce(q: RequestStep, prior: Snapshot) {
  return BigInt(asInt(prior.nonce, "nonce") || (q.input === "next" ? 8 : 7));
}
function client(q: RequestStep, prior: Snapshot, mode: Mode): SafeReadClient | null {
  if (q.rpc === "offline" && !(q.kind === "recheck" && mode === "safe_recheck_skip_live"))
    return null;
  const cached = owners(prior);
  const discover = q.kind === "register" || !cached.length;
  const live = discover
    ? ["A", "B", "C"]
    : q.rpc === "rotate"
      ? ["A", "B", cached.includes("C") ? "D" : "C"]
      : cached;
  const threshold = discover ? 2 : asInt(prior.threshold, "threshold");
  // Keep live governance consistent with the substituted cached threshold.
  const lowerThreshold = skipQuorum(q, mode, threshold, list(prior.signed).length);
  const maskNonce =
    q.kind === "payload" &&
    ((mode === "safe_stale_payload" && q.rpc === "consumed") ||
      (mode === "safe_future_payload" && q.rpc === "future"));
  const proposed = txNonce(q, prior);
  const nonce =
    proposed + (maskNonce ? 0n : q.rpc === "consumed" ? 1n : q.rpc === "future" ? -1n : 0n);
  return {
    async getChainId() {
      return chainId;
    },
    async readContract(args) {
      if (args.address !== safeAddress) throw new Error("unexpected Safe");
      switch (args.functionName) {
        case "getOwners":
          return live.map(address);
        case "getThreshold":
          return BigInt(lowerThreshold ? 2 : q.rpc === "resize" ? 5 - threshold : threshold);
        case "nonce":
          return nonce;
        case "VERSION":
          return "1.4.1";
        default:
          throw new Error("unexpected Safe read");
      }
    },
  };
}

function appFor(api: Router, actor: string, mode: Mode) {
  const app = new Hono();
  app.use("*", async (c, next) => {
    const set = c.set as (name: string, v: unknown) => void;
    set("tenantId", actor === "foreign" && mode !== "safe_ignore_tenant" ? foreign : home);
    set("authType", actor === "key" && mode !== "safe_ignore_session" ? "api-key" : "session-jwt");
    set(
      "tenantRole",
      actor === "member" && mode !== "safe_ignore_role"
        ? "member"
        : actor === "admin"
          ? "admin"
          : "owner",
    );
    set(
      "sessionMfaVerifiedAt",
      Date.now() - (actor === "stale" && mode !== "safe_ignore_mfa" ? 360_000 : 0),
    );
    await next();
  });
  app.route("/safe", api.safeRoutes);
  return app;
}

function ownerFor(input: string) {
  return input === "alias" ? "B" : input === "spoof" || input === "wrongHash" ? "A" : input;
}
async function bodyFor(q: RequestStep, nonce: bigint) {
  if (q.kind === "register")
    return {
      chainId,
      safeAddress,
      policyConfig: { signerIndependence: policy },
      signerRoles: ["A", "B"].map((n) => ({
        address: address(n),
        custody: source(n),
        signerKind: signerKind(n),
        physicalSignerId: n,
        roles:
          n === "B" ? ["officer"] : q.input === "conflict" ? ["operator", "officer"] : ["operator"],
      })),
    };
  if (q.kind === "propose")
    return {
      to: tx.to,
      value: String(tx.value),
      nonce: String(nonce),
      operation: q.input === "delegate" ? 1 : 0,
    };
  if (q.kind !== "sign") return undefined;
  const n = ownerFor(q.input);
  const signature = await key(n).signTypedData(
    typedTx(q.input === "wrongHash" ? nonce + 1n : nonce),
  );
  return {
    kind: "eip712",
    owner: address(n),
    signature,
    source: q.input === "spoof" ? "external" : source(n),
    signerKind: signerKind(n),
    physicalSignerId: q.input === "alias" ? "A" : undefined,
  };
}

function skipQuorum(q: RequestStep, mode: Mode, threshold: number, signatures: number) {
  return (
    q.kind === "recheck" &&
    mode === "safe_recheck_skip_quorum" &&
    threshold === 3 &&
    signatures === 2
  );
}

// Substitute one input to a real check for this request only. Restore the
// fixture before observing parity so a setup write cannot itself kill a mutant.
async function withRowMutation(q: RequestStep, mode: Mode, run: () => Promise<Response>) {
  const db = getDb();
  if (mode === "none" || !["sign", "payload", "recheck"].includes(q.kind)) return run();
  const [a] = await db.select().from(safeAccounts);
  const [p] = await db.select().from(safeProposals);
  if (!a || !p) return run();
  if (skipQuorum(q, mode, a.threshold, p.signatures.length)) {
    await db.update(safeAccounts).set({ threshold: 2 });
    try {
      return await run();
    } finally {
      await db.update(safeAccounts).set({ threshold: a.threshold });
    }
  }
  if (q.kind === "recheck" && mode === "safe_recheck_ignore_terminal" && p.status === "cancelled") {
    await db.update(safeProposals).set({ status: "pending" });
    try {
      return await run();
    } finally {
      await db.update(safeProposals).set({ status: p.status });
    }
  }
  if (
    q.kind === "payload" &&
    mode === "safe_skip_ready" &&
    p.status === "cancelled" &&
    p.signatures.length >= a.threshold
  ) {
    await db.update(safeProposals).set({ status: "ready" });
    try {
      return await run();
    } finally {
      await db.update(safeProposals).set({ status: p.status });
    }
  }
  if (q.kind !== "sign") return run();
  const owner = address(ownerFor(q.input));
  if (mode === "safe_duplicate" && p.signatures.some((s) => s.owner === owner)) {
    await db
      .update(safeProposals)
      .set({ signatures: p.signatures.filter((s) => s.owner !== owner) });
    try {
      return await run();
    } finally {
      await db.update(safeProposals).set({ signatures: p.signatures });
    }
  }
  if (mode === "safe_non_owner" && !a.owners.includes(owner)) {
    await db.update(safeAccounts).set({ owners: [...a.owners, owner] });
    try {
      return await run();
    } finally {
      await db.update(safeAccounts).set({ owners: a.owners });
    }
  }
  if (mode === "safe_ignore_independence") {
    await db.update(safeAccounts).set({
      policyConfig: {
        ...a.policyConfig,
        signerIndependence: { ...policy, requireDistinctPhysicalSigners: false },
      },
    });
    try {
      return await run();
    } finally {
      await db.update(safeAccounts).set({ policyConfig: a.policyConfig });
    }
  }
  return run();
}

function rejection(status: number, error: string) {
  const cases: [number, string, string][] = [
    [403, "requires owner or admin session", "forbidden"],
    [403, "requires recent MFA", "mfa"],
    [404, "Safe account not found", "noAccount"],
    [404, "Safe proposal not found", "noProposal"],
    [422, "configuration violates", "roleConflict"],
    [422, "signature source must match", "custody"],
    [422, "delegatecall proposals", "delegateDenied"],
    [400, "not a configured Safe owner", "nonOwner"],
    [400, "does not recover", "badSignature"],
    [409, "already registered", "registeredAlready"],
    [409, "identical proposal", "identical"],
    [409, "already signed", "duplicate"],
    [409, "not ready", "notReady"],
    [409, "proposal is cancelled", "closed"],
    [409, "proposal is rejected", "closed"],
    [409, "is not next", "notNext"],
    [409, "no longer satisfies", "quorumDenied"],
    [409, "owners_drift", "owners_drift"],
    [409, "threshold_drift", "threshold_drift"],
    [409, "nonce_consumed", "nonce_consumed"],
    [503, "rpc_unavailable", "rpc_unavailable"],
  ];
  return (
    cases.find(([code, text]) => code === status && error.includes(text))?.[2] ??
    `${status}:${error}`
  );
}

type Check = (actual: unknown, expected: unknown, label: string) => void;
class SafeSut {
  account: string = randomUUID();
  proposal: string = randomUUID();
  constructor(
    readonly api: Router,
    readonly mode: Mode,
  ) {}
  async apply(q: RequestStep, prior: Snapshot, s: Snapshot, check: Check) {
    if (q.kind === "init") {
      await getDb().delete(safeAccounts); // tenant/account FK cascades to proposals
      this.account = randomUUID();
      this.proposal = randomUUID();
      return "init";
    }
    const a = `/safe/accounts/${this.account}`,
      p = `/safe/proposals/${this.proposal}`;
    const paths: Record<string, string> = {
      register: "/safe/accounts",
      account: a,
      refresh: `${a}/refresh`,
      propose: `${a}/proposals`,
      proposal: p,
      sign: `${p}/signatures`,
      raceSign: `${p}/signatures`,
      recheck: `${p}/readiness`,
      payload: `${p}/execution-payload`,
      cancel: `${p}/cancel`,
    };
    const path = paths[q.kind];
    if (!path) throw new Error(`unknown Safe request ${q.kind}`);
    const app = appFor(this.api, q.actor, this.mode);
    const nonce = txNonce(q, prior);
    if (q.kind === "raceSign") {
      this.raceFactory(q, prior, app, path, nonce);
    } else {
      this.api.setSafeReadClientFactoryForTests((id) =>
        id === chainId ? client(q, prior, this.mode) : null,
      );
    }
    const body = await bodyFor(
      q.kind === "raceSign" ? { ...q, kind: "sign", rpc: "ok" } : q,
      nonce,
    );
    const res = await withRowMutation(q, this.mode, async () =>
      app.request(path, {
        method: q.kind === "account" || q.kind === "proposal" ? "GET" : "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      }),
    );
    const json = (await res.json()) as {
      ok: boolean;
      error?: string;
      data?: Record<string, unknown>;
    };
    if (res.status >= 500 && res.status !== 503)
      throw new Error(`Safe route ${q.kind} failed: ${res.status}`);
    check(json.ok, res.ok, "response ok");
    if (!res.ok) {
      const failure = rejection(res.status, json.error ?? "");
      if (
        (q.kind === "sign" || q.kind === "recheck") &&
        ["rpc_unavailable", "nonce_consumed", "owners_drift", "threshold_drift"].includes(failure)
      )
        return `rejected:${failure}`;
      return failure;
    }
    check(res.status, q.kind === "register" || q.kind === "propose" ? 201 : 200, "status code");
    const d = json.data;
    if (!d) throw new Error("missing Safe response data");
    if (q.kind === "register" || q.kind === "account" || q.kind === "refresh") {
      if (q.kind === "register") this.account = String(d.id);
      check(d.id, this.account, "account id");
      check(d.tenantId, home, "account tenant");
      check(d.threshold, s.threshold, "response threshold");
      check(d.owners, owners(s).map(address), "response owners");
      if (q.kind === "refresh")
        return d.changed === true
          ? "changed"
          : d.changed === false
            ? "unchanged"
            : "missing changed";
      return q.kind === "register" ? "registered" : "found";
    }
    const typed = typedTx(nonce);
    check(d.safeTxHash, hashTypedData(typed), "response hash");
    if (q.kind === "payload") {
      const sorted = list(s.signed).sort((l, r) =>
        address(l).toLowerCase().localeCompare(address(r).toLowerCase()),
      );
      const packed = concat(await Promise.all(sorted.map((n) => key(n).signTypedData(typed))));
      check(d.signers, sorted.map(address), "payload owners");
      check(d.signatures, packed, "packed signatures");
      check([d.chainId, d.to, d.value], [chainId, safeAddress, "0"], "payload target");
      check(
        d.data,
        encodeFunctionData({
          abi,
          functionName: "execTransaction",
          args: [
            tx.to,
            tx.value,
            tx.data,
            tx.operation,
            tx.safeTxGas,
            tx.baseGas,
            tx.gasPrice,
            tx.gasToken,
            tx.refundReceiver,
            packed,
          ],
        }),
        "execution calldata",
      );
      return "payload";
    }
    if (q.kind === "recheck") check(d.status, s.status, "proposal status");
    if (q.kind === "propose") this.proposal = String(d.id);
    check(
      [d.id, d.safeAccountId, d.status, d.requiredThreshold],
      [this.proposal, this.account, s.status, s.required],
      "proposal response",
    );
    const signatures = d.signatures as { owner: string }[];
    check(
      signatures.map((sig) => sig.owner),
      list(s.signed).map(address),
      "response owners",
    );
    if (q.kind === "sign" || q.kind === "recheck" || q.kind === "raceSign") {
      const ready = d.readiness as { ready: boolean; reason?: string };
      check(ready.ready, d.status === "ready", "readiness");
      if (q.kind === "recheck" && prior.status === "ready" && ready.ready && !ready.reason)
        return "alreadyReady";
      return ready.reason ?? (ready.ready ? "ready" : "pending");
    }
    return q.kind === "propose" ? "created" : q.kind === "cancel" ? "cancelled" : "found";
  }
  /** The submitter's live check is healthy. Its first chain read runs the
   * racer's complete signature request, on the racer's own RPC snapshot, after
   * the submitter's append committed and before its promotion lock. */
  raceFactory(q: RequestStep, prior: Snapshot, app: Hono, path: string, nonce: bigint) {
    const racer = { ...q, kind: "sign", input: q.racer };
    const own = client({ ...q, kind: "sign", rpc: "ok" }, prior, this.mode);
    if (!own) throw new Error("raceSign needs a healthy submitter snapshot");
    let racing = false;
    let raced = false;
    const submitter: SafeReadClient = {
      ...own,
      getChainId: async () => {
        if (!raced) {
          raced = true;
          racing = true;
          try {
            const res = await app.request(path, {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify(await bodyFor(racer, nonce)),
            });
            if (res.status >= 500 && res.status !== 503)
              throw new Error(`Safe racer failed: ${res.status}`);
          } finally {
            racing = false;
          }
        }
        return chainId;
      },
    };
    this.api.setSafeReadClientFactoryForTests((id) =>
      id !== chainId ? null : racing ? client(racer, prior, this.mode) : submitter,
    );
  }
  async parity(s: Snapshot, check: Check) {
    const accounts = await getDb().select().from(safeAccounts);
    const proposals = await getDb().select().from(safeProposals);
    check(accounts.length, s.threshold === 0 ? 0 : 1, "accounts");
    check(proposals.length, s.status === "absent" ? 0 : 1, "proposals");
    const [a] = accounts,
      [p] = proposals;
    if (a) {
      check(
        [a.id, a.tenantId, a.chainId, a.safeAddress, a.version, a.threshold],
        [this.account, home, chainId, safeAddress, "1.4.1", s.threshold],
        "account",
      );
      check(a.owners, owners(s).map(address), "owners");
      check(
        a.signerRoles.map((r) => [r.address, r.custody, r.physicalSignerId]),
        owners(s).map((n) => [address(n), source(n), n === "A" || n === "B" ? n : undefined]),
        "signer metadata",
      );
    }
    if (!p) return;
    const typed = typedTx(BigInt(asInt(s.nonce, "nonce")));
    check(
      [
        p.id,
        p.tenantId,
        p.safeAccountId,
        p.safeTxHash,
        p.nonce,
        p.requiredThreshold,
        p.status,
        p.executionTxHash,
      ],
      [
        this.proposal,
        home,
        this.account,
        hashTypedData(typed),
        String(s.nonce),
        s.required,
        s.status,
        null,
      ],
      "proposal binding/status",
    );
    check(
      [
        p.toAddress,
        p.value,
        p.data,
        p.operation,
        p.safeTxGas,
        p.baseGas,
        p.gasPrice,
        p.gasToken,
        p.refundReceiver,
      ],
      [tx.to, "42", tx.data, 0, "0", "0", "0", zeroAddress, zeroAddress],
      "transaction",
    );
    const devices = list(s.devices);
    check(
      p.signatures.map((x) => [
        x.owner,
        x.source,
        x.kind,
        x.signerKind,
        x.physicalSignerId,
        x.signature,
      ]),
      await Promise.all(
        list(s.signed).map(async (n, i) => [
          address(n),
          source(n),
          "eip712",
          signerKind(n),
          n === "A" || n === "B" ? devices[i] : undefined,
          await key(n).signTypedData(typed),
        ]),
      ),
      "confirmations",
    );
  }
}

export async function replaySafe(traces: readonly ItfTrace[], mode: Mode) {
  const env = [
    "NODE_ENV",
    "STEWARD_PGLITE_MEMORY",
    "STEWARD_MASTER_PASSWORD",
    "STEWARD_AUDIT_HMAC_KEY",
  ];
  const saved = env.map((k) => process.env[k]);
  process.env.NODE_ENV = "test";
  process.env.STEWARD_PGLITE_MEMORY = "true";
  process.env.STEWARD_MASTER_PASSWORD ??= randomUUID();
  process.env.STEWARD_AUDIT_HMAC_KEY = randomUUID();
  const outcomes: Record<string, number> = {};
  let steps = 0;
  let api: Router | undefined;
  try {
    const { db, client } = await createReplayPGLiteDb();
    setPGLiteOverride(db, async () => client.close());
    api = (await import(`${API_ROOT}/routes/safe`)) as Router;
    // Promote whatever set is locked, as if the submit path had no set check.
    if (mode === "safe_submit_promote_changed_set")
      api.setSafePromotionSetCheckForTests(() => true);
    const sut = new SafeSut(api, mode);
    await getDb()
      .insert(tenants)
      .values([home, foreign].map((id) => ({ id, name: id, apiKeyHash: `hash-${id}` })));
    const hit = (k: string) => {
      outcomes[k] = (outcomes[k] ?? 0) + 1;
    };
    for (const trace of traces) {
      let served = false;
      for (const state of trace.states) {
        noteReplayStep("safe_multisig_orchestrator", trace, state);
        const r = asRecord(state.vars.request, "request");
        const q = {
          kind: asStr(r.kind, "kind"),
          actor: asStr(r.actor, "actor"),
          input: asStr(r.input, "input"),
          rpc: asStr(r.rpc, "rpc"),
          racer: asStr(r.racer, "racer"),
        };
        const s = asRecord(state.vars.store, "store");
        const check: Check = (actual, expected, label) => {
          if (JSON.stringify(actual) !== JSON.stringify(expected))
            throw new ReplayDivergence(
              `[safe_multisig_orchestrator] divergence at ${trace.source}#${state.index} ${q.kind}: ${label} ${JSON.stringify(actual)}, model ${JSON.stringify(expected)}`,
            );
        };
        const prior = asRecord(state.vars.prior, "prior");
        const outcome = await sut.apply(q, prior, s, check);
        check(outcome, asStr(state.vars.outcome, "outcome"), "outcome");
        await sut.parity(s, check);
        hit(`${q.kind}:${outcome}`);
        if (q.kind === "sign" && prior.status === "ready" && s.status === "pending")
          hit("sign:demotion");
        if (q.kind === "payload" && outcome === "nonce_consumed" && served)
          hit("payload:afterAdvance");
        if (outcome === "payload") {
          if (served) hit("payload:repeat");
          served = true;
        }
        steps++;
      }
    }
  } finally {
    api?.setSafeReadClientFactoryForTests(null);
    api?.setSafePromotionSetCheckForTests(null);
    await closeDb();
    env.forEach((k, i) => {
      if (saved[i] === undefined) delete process.env[k];
      else process.env[k] = saved[i];
    });
  }
  return { steps, outcomes };
}
