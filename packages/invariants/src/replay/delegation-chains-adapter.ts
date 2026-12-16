/**
 * Replay adapter: `quint/delegation_chains_attenuation.qnt` against the real
 * `/v2/delegations` Hono routes and `DelegationChainService` on in-memory
 * PGLite (real migrations, real audited transactions, real attenuation and
 * chain validation from `@stwd/shared`).
 *
 * Every model request (`event`) is issued over HTTP with the model actor's
 * principal (`admin` = tenant API key, `a1`/`a2`/`api-key` = agent tokens) and the model
 * tenant. After every step the adapter asserts:
 *  - the response code equals `event.code`;
 *  - every modeled grant row (status, counters, depth, maxDepth, expiry,
 *    budget, operations, parent, grantee, grantor and its type) and reservation row
 *    (status, amount, grant, expiry) equals the model.
 *
 * Time is frozen with `setSystemTime` at `BASE + clock` hours.
 *
 * Row-locks-only revoke (`revokeBegin` / `revokeCommit`): PGLite has one
 * connection, so two transactions cannot interleave. The schedule is emulated
 * at the one unlocked read the revoke performs: `revokeBegin` runs the same
 * root-tree discovery query outside any transaction, and `revokeCommit` runs
 * the real `revokeDelegationGrant` with that query's result pinned to the
 * begin-time snapshot. Grant rows are never deleted and parent pointers are
 * immutable, so the snapshot is exactly what the unlocked read returns when
 * it executes before the window commits. Locking, the descendant walk, the
 * cascade and reservation release are the production code.
 *
 * Mutants wrap the singleton service the routes call, at its authorization
 * hooks and clock, never the shared attenuation helpers:
 *  - `delegation_child_broadens_scope`: parent operations widened before
 *    attenuation, so a broader child is accepted.
 *  - `delegation_revoke_not_cascaded`: the locked tree loses its parent links,
 *    so only the target is revoked.
 *  - `delegation_expired_parent_accepted`: chain validation for create and
 *    reserve runs on a stale clock (the origin), so expired ancestors pass.
 *  - `delegation_extra_grant_row`: a successful child creation persists a
 *    second, unreported child row (killed only by full row-set parity).
 *  - `delegation_reservation_chain_mismatch`: a new reservation persists the
 *    leaf again inside `ancestorGrantIds` (killed only by chain parity; the
 *    counters are untouched at that step).
 *  - `delegation_untyped_grantor`: a created grant persists grantor type
 *    "user" whatever the principal (the pre-0132 untyped grantor; killed only
 *    by grantorType parity).
 *  - `delegation_untyped_revoke`: direct issuer checks only the grantor id.
 */

import { setSystemTime } from "bun:test";
import { randomUUID } from "node:crypto";
import {
  agents,
  closeDb,
  delegationBudgetReservations,
  delegationGrants,
  getDb,
  tenants,
} from "@stwd/db";
import { setPGLiteOverride } from "@stwd/db/pglite";
import { createReplayPGLiteDb } from "@stwd/db/pglite-replay";
import { and, eq, inArray } from "drizzle-orm";
import { Hono } from "hono";
import {
  asBool,
  asInt,
  asRecord,
  asSet,
  asStr,
  type ItfState,
  type ItfTrace,
  type ItfValue,
  ReplayDivergence,
} from "./itf";
import { noteReplayStep } from "./replay-diagnostics";

export type DelegationMutant =
  | "none"
  | "delegation_child_broadens_scope"
  | "delegation_revoke_not_cascaded"
  | "delegation_expired_parent_accepted"
  | "delegation_extra_grant_row"
  | "delegation_reservation_chain_mismatch"
  | "delegation_untyped_grantor"
  | "delegation_untyped_revoke";

export const DELEGATION_MUTANTS: readonly DelegationMutant[] = [
  "delegation_child_broadens_scope",
  "delegation_revoke_not_cascaded",
  "delegation_expired_parent_accepted",
  "delegation_extra_grant_row",
  "delegation_reservation_chain_mismatch",
  "delegation_untyped_grantor",
  "delegation_untyped_revoke",
];

/** `run *Test` witnesses replayed verbatim (no forced effects, no PLANNED steps). */
export const DELEGATION_REPLAYED_WITNESSES: readonly string[] = [
  "chainUseReachableTest",
  "siblingBudgetReachableTest",
  "revokeCascadeReachableTest",
  "collidingAgentRevokeRejectTest",
  "expiryReachableTest",
  "serialRaceReachableTest",
  "d2StaleCascadeReachableTest",
  "d2RepairReachableTest",
  "wideningRejectTest",
  "crossTenantUseRejectTest",
];

const API_ROOT = "../../../api/src";
const BASE = Date.UTC(2031, 0, 1);
const HOUR = 3_600_000;
const NONE = -1;
const OMIT = -2;
const IDS = [1, 2, 3, 4] as const;
const REFS = [1, 2, 3] as const;
const ALL_OPS = ["sign", "transfer"];

type Row = Record<string, unknown> & { id: string; parentGrantId: string | null; status: string };
type Hook = (row: Row, tree?: Map<string, Row>) => void;
interface ServiceLike {
  createDelegationGrant(actor: unknown, input: unknown, hook?: Hook): Promise<unknown>;
  reserveDelegationBudget(
    actor: unknown,
    id: string,
    input: unknown,
    hook?: Hook,
  ): Promise<unknown>;
  revokeDelegationGrant(
    actor: unknown,
    id: string,
    reason?: string | null,
    hook?: Hook,
  ): Promise<unknown>;
}
interface Api {
  routes: { delegationRoutes: Hono };
  service: {
    delegationChainService: ServiceLike;
    DelegationChainService: new (run: unknown) => ServiceLike;
  };
  audit: {
    withTenantAuditedTransaction: (
      tenantId: string,
      fn: (tx: unknown, append: unknown) => Promise<unknown>,
    ) => Promise<unknown>;
  };
}

async function loadApi(): Promise<Api> {
  const load = (path: string): Promise<unknown> => import(`${API_ROOT}/${path}`);
  return {
    routes: (await load("routes/delegations")) as Api["routes"],
    service: (await load("services/delegation-chains")) as Api["service"],
    audit: (await import("@stwd/db")) as unknown as Api["audit"],
  };
}

const at = (hours: number) => new Date(BASE + hours * HOUR);
const hoursOf = (value: unknown): number =>
  value === null || value === undefined
    ? NONE
    : Math.round(
        ((value instanceof Date ? value.getTime() : Date.parse(String(value))) - BASE) / HOUR,
      );

function strSet(v: ItfValue | undefined, what: string): string[] {
  return [...asSet(v, what)].map((x) => asStr(x, what)).sort();
}

/**
 * Pins the revoke's unlocked root-tree read to a snapshot. Only a projection
 * of exactly `{ id: delegationGrants.id }` from `delegationGrants` is
 * intercepted, and `hits.count` lets the caller assert it happened once. This
 * emulates which ids the read can see under immutable tree membership; it is
 * not a database concurrency proof.
 */
function pinTreeDiscovery(
  tx: unknown,
  snapshot: ReadonlySet<string>,
  hits: { count: number },
): unknown {
  const target = tx as Record<string, unknown> & { select: (fields?: unknown) => unknown };
  return new Proxy(target, {
    get(obj, prop, receiver) {
      if (prop === "select") {
        return (fields?: Record<string, unknown>) => {
          const builder = obj.select(fields) as {
            from: (t: unknown) => { where: (c: unknown) => Promise<{ id: string }[]> };
          };
          const idOnly =
            fields !== undefined &&
            Object.keys(fields).length === 1 &&
            fields.id === delegationGrants.id;
          if (!idOnly) return builder;
          return {
            from: (table: unknown) => {
              if (table !== delegationGrants) return builder.from(table);
              return {
                where: async (cond: unknown) => {
                  hits.count += 1;
                  return (await builder.from(table).where(cond)).filter((r) => snapshot.has(r.id));
                },
              };
            },
          };
        };
      }
      const value = Reflect.get(obj, prop, receiver);
      return typeof value === "function"
        ? (value as (...a: unknown[]) => unknown).bind(obj)
        : value;
    },
  });
}

class DelegationSut {
  private ids = new Map<number, string>();
  private resvIds = new Map<number, string>();
  private tenantOf = new Map<string, string>();
  private snapshot: Set<string> | null = null;
  private traceNo = 0;
  clock = 0;

  constructor(
    private readonly api: Api,
    private readonly mutant: DelegationMutant,
  ) {}

  async reset(): Promise<void> {
    this.traceNo += 1;
    this.ids.clear();
    this.resvIds.clear();
    this.snapshot = null;
    this.clock = 0;
    setSystemTime(at(0));
    const suffix = randomUUID().slice(0, 8);
    for (const t of ["t1", "t2"]) {
      const id = `dlg-${t}-${String(this.traceNo)}-${suffix}`;
      this.tenantOf.set(t, id);
      await getDb()
        .insert(tenants)
        .values({ id, name: id, apiKeyHash: `hash-${id}` });
    }
    // Simulate a legacy agent: provisioning routes now reject this reserved
    // id. Agent ids are globally unique, so bind it to this trace's fresh t1.
    const tenantId = this.tenant("t1");
    await getDb()
      .insert(agents)
      .values({
        id: "api-key",
        tenantId,
        name: "Legacy agent",
        walletAddress: `0x${"1".repeat(40)}`,
      })
      .onConflictDoUpdate({ target: agents.id, set: { tenantId } });
  }

  tenant(t: string): string {
    const id = this.tenantOf.get(t);
    if (!id) throw new Error(`unknown model tenant ${t}`);
    return id;
  }
  grantId(g: number): string {
    return this.ids.get(g) ?? randomUUID();
  }
  ref(t: string, k: number): string {
    return `${this.tenant(t)}-ref-${String(k)}`;
  }

  tick(): void {
    this.clock += 1;
    setSystemTime(at(this.clock));
  }

  private app(actor: string, t: string): Hono {
    const app = new Hono();
    app.use("*", async (c, next) => {
      const set = c.set as (k: string, v: unknown) => void;
      set("tenantId", this.tenant(t));
      set("requestId", "replay");
      if (actor === "admin") set("authType", "api-key");
      else {
        set("authType", "agent-token");
        set("agentScope", actor);
      }
      await next();
    });
    app.route("/v2/delegations", this.api.routes.delegationRoutes);
    return app;
  }

  private async call(actor: string, t: string, path: string, body: unknown) {
    const res = await this.app(actor, t).request(`/v2/delegations${path}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
    const json = (await res.json()) as {
      ok: boolean;
      code?: string;
      error?: string;
      data?: Record<string, unknown>;
      replayed?: boolean;
    };
    if (res.status === 500) throw new Error(`delegation replay: route 500 on ${path}`);
    return { status: res.status, json };
  }

  private static code(r: { status: number; json: { ok: boolean; code?: string } }): string {
    if (r.json.ok) return "ok";
    if (r.status === 403 && !r.json.code) return "forbidden";
    return r.json.code ?? `http_${String(r.status)}`;
  }

  async create(e: Record<string, ItfValue>, isRoot: boolean): Promise<string> {
    const actor = asStr(e.actor, "actor");
    const t = asStr(e.tenant, "tenant");
    const budget = asInt(e.budget, "budget");
    const expiry = asInt(e.expiry, "expiry");
    const maxDepth = asInt(e.maxDepth, "maxDepth");
    const body: Record<string, unknown> = {
      granteeId: asStr(e.grantee, "grantee"),
      resourceScope: { operations: strSet(e.ops, "ops"), resources: ["wallet:a"] },
      budgetLimitAtomic: budget === NONE ? null : String(budget),
      canDelegate: asBool(e.canDelegate, "canDelegate"),
    };
    if (!isRoot) body.parentGrantId = this.grantId(asInt(e.ref, "ref"));
    if (expiry !== OMIT) body.expiresAt = expiry === NONE ? null : at(expiry).toISOString();
    if (maxDepth !== OMIT) body.maxDepth = maxDepth;
    const r = await this.call(actor, t, "", body);
    const code = DelegationSut.code(r);
    if (code === "ok") this.ids.set(asInt(e.grant, "grant"), String(r.json.data?.id));
    return code;
  }

  async reserve(e: Record<string, ItfValue>): Promise<string> {
    const t = asStr(e.tenant, "tenant");
    const k = asInt(e.ref, "ref");
    const r = await this.call(
      asStr(e.actor, "actor"),
      t,
      `/${this.grantId(asInt(e.grant, "grant"))}/reserve`,
      {
        amountAtomic: String(asInt(e.amount, "amount")),
        executionRef: this.ref(t, k),
      },
    );
    const code = DelegationSut.code(r);
    if (code !== "ok") return code;
    if (r.json.replayed) return "replayed";
    this.resvIds.set(k, String(r.json.data?.id));
    return "ok";
  }

  async finish(e: Record<string, ItfValue>, outcome: "settled" | "released"): Promise<string> {
    const k = asInt(e.ref, "ref");
    const id = this.resvIds.get(k) ?? randomUUID();
    const t = asStr(e.tenant, "tenant");
    const [before] = await getDb()
      .select()
      .from(delegationBudgetReservations)
      .where(
        and(
          eq(delegationBudgetReservations.tenantId, this.tenant(t)),
          eq(delegationBudgetReservations.id, id),
        ),
      );
    const path = `/reservations/${id}/${outcome === "settled" ? "settle" : "release"}`;
    const code = DelegationSut.code(await this.call(asStr(e.actor, "actor"), t, path, {}));
    return code === "ok" && before?.status === outcome ? "idempotent" : code;
  }

  async revoke(e: Record<string, ItfValue>): Promise<string> {
    const r = await this.call(
      asStr(e.actor, "actor"),
      asStr(e.tenant, "tenant"),
      `/${this.grantId(asInt(e.grant, "grant"))}/revoke`,
      { reason: "replay" },
    );
    return DelegationSut.code(r);
  }

  async revokeBegin(e: Record<string, ItfValue>): Promise<string> {
    const tenantId = this.tenant(asStr(e.tenant, "tenant"));
    const id = this.grantId(asInt(e.grant, "grant"));
    const [target] = await getDb()
      .select()
      .from(delegationGrants)
      .where(and(eq(delegationGrants.tenantId, tenantId), eq(delegationGrants.id, id)));
    if (!target) throw new Error("delegation replay: revokeBegin on a missing grant");
    const rows = await getDb()
      .select({ id: delegationGrants.id })
      .from(delegationGrants)
      .where(
        and(
          eq(delegationGrants.tenantId, tenantId),
          eq(delegationGrants.rootGrantId, target.rootGrantId),
        ),
      );
    this.snapshot = new Set(rows.map((r) => r.id));
    return "ok";
  }

  async revokeCommit(e: Record<string, ItfValue>): Promise<string> {
    const snapshot = this.snapshot;
    if (!snapshot) throw new Error("delegation replay: revokeCommit without revokeBegin");
    this.snapshot = null;
    const tenantId = this.tenant(asStr(e.tenant, "tenant"));
    const hits = { count: 0 };
    const run = (tid: string, fn: (tx: unknown, append: unknown) => Promise<unknown>) =>
      this.api.audit.withTenantAuditedTransaction(tid, (tx, append) =>
        fn(pinTreeDiscovery(tx, snapshot, hits), append),
      );
    const service = new this.api.service.DelegationChainService(run);
    const hook = this.mutant === "delegation_revoke_not_cascaded" ? unlinkTree : undefined;
    await service.revokeDelegationGrant(
      { tenantId, actorType: "api-key", actorId: "api-key", requestId: "replay" },
      this.grantId(asInt(e.grant, "grant")),
      "replay",
      hook,
    );
    if (hits.count !== 1) {
      throw new Error(`delegation replay: tree discovery intercepted ${String(hits.count)} times`);
    }
    return "ok";
  }

  async assertParity(trace: ItfTrace, state: ItfState, code: string): Promise<void> {
    const where = `${trace.source} state ${String(state.index)}`;
    const fail = (field: string, model: unknown, impl: unknown) => {
      throw new ReplayDivergence(
        `[delegation_chains_attenuation] divergence in ${where}: ${field}: model=${JSON.stringify(model)} impl=${JSON.stringify(impl)}`,
      );
    };
    const event = asRecord(state.vars.event, "event");
    if (asStr(event.code, "event.code") !== code) fail("event.code", event.code, code);
    // Full persisted row sets of both trace tenants: an extra or missing row
    // fails parity even when no response reported it.
    const tenantIds = ["t1", "t2"].map((t) => this.tenant(t));
    const grantRows = new Map(
      (
        await getDb()
          .select()
          .from(delegationGrants)
          .where(inArray(delegationGrants.tenantId, tenantIds))
      ).map((r) => [r.id, r]),
    );
    const resvRows = new Map(
      (
        await getDb()
          .select()
          .from(delegationBudgetReservations)
          .where(inArray(delegationBudgetReservations.tenantId, tenantIds))
      ).map((r) => [r.id, r]),
    );
    const grants = state.vars.grants as Map<ItfValue, ItfValue>;
    const resvs = state.vars.resvs as Map<ItfValue, ItfValue>;
    const liveGrants = IDS.filter((g) => asBool(asRecord(grants.get(g), "grant").live, "live"));
    const liveResvs = REFS.filter((k) => asBool(asRecord(resvs.get(k), "resv").live, "live"));
    const modelGrantIds = liveGrants.map((g) => this.ids.get(g) ?? `missing-${String(g)}`).sort();
    const modelResvIds = liveResvs.map((k) => this.resvIds.get(k) ?? `missing-${String(k)}`).sort();
    if (modelGrantIds.join() !== [...grantRows.keys()].sort().join()) {
      fail("grant row set", modelGrantIds, [...grantRows.keys()].sort());
    }
    if (modelResvIds.join() !== [...resvRows.keys()].sort().join()) {
      fail("reservation row set", modelResvIds, [...resvRows.keys()].sort());
    }
    for (const g of IDS) {
      const m = asRecord(grants.get(g), `grant ${String(g)}`);
      if (!asBool(m.live, "live")) {
        if (this.ids.has(g)) fail(`grant ${String(g)} live`, false, true);
        continue;
      }
      const id = this.ids.get(g);
      if (!id) return fail(`grant ${String(g)} live`, true, false);
      const row = grantRows.get(id);
      if (!row) return fail(`grant ${String(g)} row`, "present", "missing");
      const parent = asInt(m.parent, "parent");
      const budget = asInt(m.budget, "budget");
      const minter = asRecord(m.minter, "minter");
      const checks: [string, unknown, unknown][] = [
        ["status", asBool(m.revoked, "revoked") ? "revoked" : "active", row.status],
        ["reserved", String(asInt(m.reserved, "reserved")), row.budgetReservedAtomic],
        ["spent", String(asInt(m.spent, "spent")), row.budgetSpentAtomic],
        ["depth", asInt(m.depth, "depth"), row.depth],
        ["maxDepth", asInt(m.maxDepth, "maxDepth"), row.maxDepth],
        ["canDelegate", asBool(m.canDelegate, "canDelegate"), row.canDelegate],
        ["expiry", asInt(m.expiry, "expiry"), hoursOf(row.expiresAt)],
        ["budget", budget === NONE ? null : String(budget), row.budgetLimitAtomic],
        ["ops", strSet(m.ops, "ops").join(","), [...row.resourceScope.operations].sort().join(",")],
        ["parent", parent === 0 ? null : this.ids.get(parent), row.parentGrantId],
        ["root", this.ids.get(asInt(m.root, "root")), row.rootGrantId],
        ["grantee", asStr(m.grantee, "grantee"), row.granteeId],
        ["grantor", asStr(minter.id, "minter.id"), row.grantorId],
        ["grantorType", asStr(minter.kind, "minter.kind"), row.grantorType],
        ["tenant", this.tenant(asStr(m.tenant, "tenant")), row.tenantId],
      ];
      for (const [field, model, impl] of checks) {
        if (model !== impl) fail(`grant ${String(g)} ${field}`, model, impl);
      }
    }
    for (const k of REFS) {
      const m = asRecord(resvs.get(k), `resv ${String(k)}`);
      const id = this.resvIds.get(k);
      if (!asBool(m.live, "live")) {
        if (id) fail(`resv ${String(k)} live`, false, true);
        continue;
      }
      if (!id) return fail(`resv ${String(k)} live`, true, false);
      const row = resvRows.get(id);
      if (!row) return fail(`resv ${String(k)} row`, "present", "missing");
      // Persisted chain: leaf exactly once, then ancestors, equal to the model.
      const leafId = this.ids.get(asInt(m.grant, "grant"));
      const persisted = [row.grantId, ...(row.ancestorGrantIds as string[])];
      const modelChain = [...asSet(m.chain, "chain")]
        .map((x) => this.ids.get(asInt(x, "chain")) ?? `missing-${String(x)}`)
        .sort();
      if (persisted.filter((x) => x === leafId).length !== 1) {
        fail(`resv ${String(k)} leaf occurrences`, 1, persisted.filter((x) => x === leafId).length);
      }
      if (
        new Set(persisted).size !== persisted.length ||
        [...persisted].sort().join() !== modelChain.join()
      ) {
        fail(`resv ${String(k)} chain`, modelChain, [...persisted].sort());
      }
      const checks: [string, unknown, unknown][] = [
        ["status", asStr(m.status, "status"), row.status],
        ["amount", String(asInt(m.amount, "amount")), row.amountAtomic],
        ["grant", this.ids.get(asInt(m.grant, "grant")), row.grantId],
        ["expiry", asInt(m.expiry, "expiry"), hoursOf(row.expiresAt)],
        ["tenant", this.tenant(asStr(m.tenant, "tenant")), row.tenantId],
      ];
      for (const [field, model, impl] of checks) {
        if (model !== impl) fail(`resv ${String(k)} ${field}`, model, impl);
      }
    }
  }
}

/** Leaf-to-root walk over model grants (bounded, cycle-safe). */
function modelChain(grants: Map<ItfValue, ItfValue>, g: number): number[] {
  const out: number[] = [];
  let cur = g;
  while (cur > 0 && !out.includes(cur) && out.length <= IDS.length) {
    const row = asRecord(grants.get(cur), "grant");
    if (!asBool(row.live, "live")) break;
    out.push(cur);
    cur = asInt(row.parent, "parent");
  }
  return out;
}

/**
 * D2 orphan settle: the settled grant was, in the pre-state, an outstanding
 * missed grant that is itself active under a revoked ancestor. A healthy
 * sibling settled after an unrelated miss does not count.
 */
export function isOrphanSettle(
  preGrants: Map<ItfValue, ItfValue>,
  preMissed: ReadonlySet<number>,
  grant: number,
): boolean {
  if (!preMissed.has(grant)) return false;
  const chain = modelChain(preGrants, grant);
  const revoked = (x: number) => asBool(asRecord(preGrants.get(x), "grant").revoked, "revoked");
  return chain.length > 0 && !revoked(grant) && chain.slice(1).some(revoked);
}

function unlinkTree(_target: Row, tree?: Map<string, Row>): void {
  for (const row of tree?.values() ?? []) row.parentGrantId = null;
}

/** Wraps the singleton service the routes call. Returns an undo function. */
function installMutant(api: Api, mutant: DelegationMutant): () => void {
  const svc = api.service.delegationChainService;
  const orig = {
    create: svc.createDelegationGrant,
    reserve: svc.reserveDelegationBudget,
    revoke: svc.revokeDelegationGrant,
  };
  const stale = async <T>(fn: () => Promise<T>): Promise<T> => {
    const now = Date.now();
    setSystemTime(new Date(BASE));
    try {
      return await fn();
    } finally {
      setSystemTime(new Date(now));
    }
  };
  if (mutant === "delegation_child_broadens_scope") {
    svc.createDelegationGrant = function (actor, input, hook) {
      return orig.create.call(this, actor, input, (parent) => {
        hook?.(parent);
        (parent.resourceScope as { operations: string[] }).operations = [...ALL_OPS];
      });
    };
  }
  if (mutant === "delegation_revoke_not_cascaded") {
    svc.revokeDelegationGrant = function (actor, id, reason, hook) {
      return orig.revoke.call(this, actor, id, reason, (target, tree) => {
        hook?.(target, tree);
        unlinkTree(target, tree);
      });
    };
  }
  if (mutant === "delegation_untyped_revoke") {
    svc.revokeDelegationGrant = function (actor, id, reason, hook) {
      return orig.revoke.call(this, actor, id, reason, (target, tree) => {
        // Make the type conjunct true only for the route's authorization
        // hook. Its id comparison and ancestor walk still run unchanged.
        hook?.({ ...target, grantorType: "agent" }, tree);
      });
    };
  }
  if (mutant === "delegation_extra_grant_row") {
    svc.createDelegationGrant = async function (actor, input, hook) {
      const created = await orig.create.call(this, actor, input, hook);
      if ((input as { parentGrantId?: unknown }).parentGrantId) {
        await orig.create.call(this, actor, input, hook);
      }
      return created;
    };
  }
  if (mutant === "delegation_reservation_chain_mismatch") {
    svc.reserveDelegationBudget = async function (actor, id, input, hook) {
      const res = (await orig.reserve.call(this, actor, id, input, hook)) as {
        reservation: { id: string; ancestorGrantIds: string[] };
        replayed: boolean;
      };
      if (!res.replayed) {
        await getDb()
          .update(delegationBudgetReservations)
          .set({ ancestorGrantIds: [id, ...res.reservation.ancestorGrantIds] })
          .where(eq(delegationBudgetReservations.id, res.reservation.id));
      }
      return res;
    };
  }
  if (mutant === "delegation_untyped_grantor") {
    svc.createDelegationGrant = async function (actor, input, hook) {
      const created = (await orig.create.call(this, actor, input, hook)) as { id: string };
      await getDb()
        .update(delegationGrants)
        .set({ grantorType: "user" })
        .where(eq(delegationGrants.id, created.id));
      return created as Awaited<ReturnType<typeof orig.create>>;
    };
  }
  if (mutant === "delegation_expired_parent_accepted") {
    svc.createDelegationGrant = function (actor, input, hook) {
      return stale(() => orig.create.call(this, actor, input, hook));
    };
    svc.reserveDelegationBudget = function (actor, id, input, hook) {
      return stale(() => orig.reserve.call(this, actor, id, input, hook));
    };
  }
  return () => {
    svc.createDelegationGrant = orig.create;
    svc.reserveDelegationBudget = orig.reserve;
    svc.revokeDelegationGrant = orig.revoke;
  };
}

/** Replays every step of every trace through the real delegation routes on in-memory PGLite. */
export async function replayDelegationChains(
  traces: readonly ItfTrace[],
  mutant: DelegationMutant,
): Promise<{ steps: number; outcomes: Record<string, number> }> {
  const savedEnv = {
    pglite: process.env.STEWARD_PGLITE_MEMORY,
    hmac: process.env.STEWARD_AUDIT_HMAC_KEY,
  };
  process.env.STEWARD_PGLITE_MEMORY = "true";
  process.env.STEWARD_AUDIT_HMAC_KEY = "delegation-replay-audit-hmac-key-0123456789abcdef0123";
  const outcomes: Record<string, number> = {};
  let steps = 0;
  const api = await loadApi();
  const { db, client } = await createReplayPGLiteDb();
  setPGLiteOverride(db, async () => client.close());
  const undo = installMutant(api, mutant);
  const bump = (key: string) => {
    outcomes[key] = (outcomes[key] ?? 0) + 1;
  };
  try {
    const sut = new DelegationSut(api, mutant);
    for (const trace of traces) {
      let missedBefore = new Set<number>();
      for (const state of trace.states) {
        noteReplayStep("delegation_chains_attenuation", trace, state);
        // The model records every request in `event` (its kind names the
        // action), so dispatch is independent of how a step composes actions.
        const e = asRecord(state.vars.event, "event");
        const kind = asStr(e.kind, "event.kind");
        const action = kind === "settled" || kind === "released" ? "finish" : kind;
        let code: string;
        switch (action) {
          case "init":
            await sut.reset();
            code = "ok";
            break;
          case "tick":
            sut.tick();
            code = "ok";
            break;
          case "createRoot":
            code = await sut.create(e, true);
            break;
          case "createChild":
            code = await sut.create(e, false);
            break;
          case "reserve":
            code = await sut.reserve(e);
            break;
          case "finish":
            code = await sut.finish(e, asStr(e.kind, "kind") as "settled" | "released");
            break;
          case "revoke":
            code = await sut.revoke(e);
            break;
          case "revokeBegin":
            code = await sut.revokeBegin(e);
            break;
          case "revokeCommit":
            code = await sut.revokeCommit(e);
            break;
          default:
            throw new Error(`delegation replay: unmapped action ${action}`);
        }
        if (asInt(state.vars.clock, "clock") !== sut.clock) {
          throw new ReplayDivergence(
            `[delegation_chains_attenuation] clock drift in ${trace.source}`,
          );
        }
        bump(`${asStr(e.kind, "kind")}:${asStr(e.code, "code")}`);
        // Derived coverage: the stale cascade missed a grant (D2), a missed
        // hold settled under a revoked ancestor, an out-of-scope reserve (D1).
        const missed = new Set(
          [...asSet(state.vars.missed, "missed")].map((x) => asInt(x, "missed")),
        );
        if ([...missed].some((x) => !missedBefore.has(x))) bump("stale_cascade_missed");
        const pre = asRecord(state.vars.pre, "pre");
        const preGrants = pre.grants as Map<ItfValue, ItfValue>;
        if (
          action === "finish" &&
          code === "ok" &&
          kind === "settled" &&
          isOrphanSettle(preGrants, missedBefore, asInt(e.grant, "grant"))
        ) {
          bump("orphan_settled");
        }
        missedBefore = missed;
        if (action === "reserve" && code === "ok") {
          const g = asRecord(preGrants.get(asInt(e.grant, "grant")), "grant");
          if (!strSet(g.ops, "ops").includes(asStr(e.op, "op"))) bump("reserve_out_of_scope");
        }
        await sut.assertParity(trace, state, code);
        steps += 1;
      }
    }
  } finally {
    undo();
    setSystemTime();
    await closeDb();
    if (savedEnv.pglite === undefined) delete process.env.STEWARD_PGLITE_MEMORY;
    else process.env.STEWARD_PGLITE_MEMORY = savedEnv.pglite;
    if (savedEnv.hmac === undefined) delete process.env.STEWARD_AUDIT_HMAC_KEY;
    else process.env.STEWARD_AUDIT_HMAC_KEY = savedEnv.hmac;
  }
  return { steps, outcomes };
}
