/**
 * Replay adapter: `quint/oidc_pkce_auth_code.qnt` against the real
 * `/auth/oidc/authorize` and `/auth/oidc/token` Hono handlers
 * (`packages/api/src/routes/oidc-provider.ts`) on in-memory PGLite.
 *
 * Live code: session JWT verification (including the membership-aware
 * `verifySessionToken`), the client registry parser, exact redirect matching,
 * S256 enforcement, challenge and verifier shape checks, consume-first code
 * redemption through the real `ChallengeStore` (memory backend), the constant
 * time PKCE comparison, `isActiveTenantMember`, tenant-verified audit writes
 * and asymmetric `id_token` / `access_token` minting.
 *
 * Fixtures: two tenants, two users (u1 in t1, u2 in t2) re-created per trace,
 * membership revoke/restore as `user_tenants` row deletion/insertion, and a
 * client registry in `STEWARD_OIDC_CLIENTS`, rewritten on every model
 * `rebind` (an operator edit of a client's `tenant_id`). Time is frozen with
 * `setSystemTime` at `BASE + clock * 61s`, so a code is expired after two ticks
 * as the 120s TTL makes it in the model. Model traces therefore sample code
 * age (time since the code was issued at `/authorize`) at 0s, 61s and 122s or
 * later: discrete before-and-after expiry at tick resolution, not the exact
 * cutoff. The exact boundary is pinned separately by `boundaryProbe`, once per
 * replay, outside the model traces: a code redeemed through the real `/token`
 * at age 119.999s must yield a token, and a freshly issued code redeemed at age
 * exactly 120.000s must be rejected (TTL check is `>=`, not `>`).
 *
 * After every step the adapter asserts the response verdict equals the model
 * outcome, that every issued model code is redeemable in the store iff it is
 * live in the model, that the registry binds each client to the model's
 * current tenant, that a stored code binds the model's user, tenant,
 * client, redirect, challenge and nonce, and that minted tokens carry the
 * model's subject, tenant, audience and nonce.
 *
 * Mutants are adapter-side substitutions at one seam each (the challenge
 * store instance the handlers call, the client registry, or the membership
 * row the token handler reads). They test that replay observes the behavior:
 * - `oidc_skip_verifier_check`: consume returns the stored code rebound to the
 *   S256 challenge of whatever verifier is presented.
 * - `oidc_code_reuse`: consume reads without deleting (a code is no longer
 *   single use).
 * - `oidc_ignore_token_redirect`: consume rebinds the stored redirect to the
 *   presented one.
 * - `oidc_ignore_token_client`: consume rebinds the stored client to the
 *   presented one.
 * - `oidc_skip_token_membership`: a revoked membership row is restored for the
 *   duration of the token request only.
 * - `oidc_ignore_expiry`: codes are stored with a tenfold TTL.
 * - `oidc_expiry_off_by_one`: codes are stored with TTL + 1ms, so a code is
 *   still redeemable at exactly 120s (`>` instead of `>=`). Only the exact
 *   boundary probe can kill it; the 61s tick resolution cannot.
 * - `oidc_authorize_any_redirect`: the registry also accepts the attacker
 *   redirect for every client.
 * - `oidc_client_tenant_unbound`: every client tenant binding is dropped from
 *   the registry, at `/authorize` and `/token` alike.
 * - `oidc_skip_token_tenant_recheck`: for the duration of a `/token` request
 *   only, the presented client is unbound in the registry, so the redemption
 *   re-check of the client's current tenant binding never fires. `/authorize`
 *   still sees the real binding.
 */
import { setSystemTime } from "bun:test";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { hashSha256Hex } from "@stwd/auth";
import { closeDb, getDb, tenants, users, userTenants } from "@stwd/db";
import { setPGLiteOverride } from "@stwd/db/pglite";
import { createReplayPGLiteDb } from "@stwd/db/pglite-replay";
import { and, eq } from "drizzle-orm";
import { decodeJwt, exportPKCS8, generateKeyPair } from "jose";
import {
  asInt,
  asMap,
  asRecord,
  asStr,
  type ItfState,
  type ItfTrace,
  type ItfValue,
  ReplayDivergence,
} from "./itf";
import { noteReplayStep } from "./replay-diagnostics";

export const OIDC_MUTANTS = [
  "oidc_skip_verifier_check",
  "oidc_code_reuse",
  "oidc_ignore_token_redirect",
  "oidc_ignore_token_client",
  "oidc_skip_token_membership",
  "oidc_ignore_expiry",
  "oidc_expiry_off_by_one",
  "oidc_authorize_any_redirect",
  "oidc_client_tenant_unbound",
  "oidc_skip_token_tenant_recheck",
] as const;
export type OidcMutant = (typeof OIDC_MUTANTS)[number];

const API_ROOT = "../../../api/src";
const ISSUER = "https://oidc-replay.invalid";
const BASE = Date.UTC(2031, 0, 1);
const TICK_MS = 61_000;
const CODE_KEY_PREFIX = "oidc-provider-code:";
const REDIRECT_URI: Record<string, string> = {
  cb: "https://rp.example.test/callback",
  cb2: "https://rp2.example.test/cb",
  evil: "https://evil.example.test/steal",
};
const CLIENT_ID: Record<string, string> = { rp: "rp-app", rp2: "rp-bound", ghost: "rp-ghost" };
// Model verifier 0 is malformed (fails CODE_VERIFIER_PATTERN); 1 and 2 are distinct.
const VERIFIER: Record<number, string> = {
  0: "too-short",
  1: randomBytes(32).toString("base64url"),
  2: randomBytes(32).toString("base64url"),
};
const s256 = (v: string): string => createHash("sha256").update(v).digest("base64url");
// Model challenge 0 is malformed (fails CODE_CHALLENGE_PATTERN); v is S256(verifier v).
const CHALLENGE: Record<number, string> = {
  0: "not+a+challenge",
  1: s256(VERIFIER[1] ?? ""),
  2: s256(VERIFIER[2] ?? ""),
};

interface StoreLike {
  get(key: string): Promise<string | null>;
  consume(key: string): Promise<string | null>;
  setIfNotExists(key: string, value: string, ttlMs?: number): Promise<boolean>;
}
interface Routes {
  request(url: string, init?: RequestInit): Response | Promise<Response>;
}
interface Api {
  routes: Routes;
  createSessionToken: (
    address: string,
    tenantId: string,
    extra?: Record<string, unknown>,
  ) => Promise<string>;
  store: () => StoreLike;
}

async function loadApi(): Promise<Api> {
  const oidc = (await import(`${API_ROOT}/routes/oidc-provider`)) as {
    oidcProviderRoutes: Routes;
  };
  const auth = (await import(`${API_ROOT}/routes/auth`)) as {
    createSessionToken: Api["createSessionToken"];
    getAuthChallengeStore: () => StoreLike;
  };
  return {
    routes: oidc.oidcProviderRoutes,
    createSessionToken: auth.createSessionToken,
    store: auth.getAuthChallengeStore,
  };
}

interface ModelCode {
  user: string;
  tenant: string;
  client: string;
  redirect: string;
  challenge: number;
  nonce: string;
  issuedAt: number;
  consumed: boolean;
}

function readBindings(v: ItfValue | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, raw] of asMap(v, "binding")) out[asStr(k, "client")] = asStr(raw, "tenant");
  return out;
}

function readCodes(v: ItfValue | undefined): Map<number, ModelCode> {
  if (!(v instanceof Map)) throw new Error("Expected map for codes");
  const out = new Map<number, ModelCode>();
  for (const [k, raw] of v) {
    const r = asRecord(raw, "code");
    out.set(asInt(k, "code id"), {
      user: asStr(r.user, "user"),
      tenant: asStr(r.tenant, "tenant"),
      client: asStr(r.client, "client"),
      redirect: asStr(r.redirect, "redirect"),
      challenge: asInt(r.challenge, "challenge"),
      nonce: asStr(r.nonce, "nonce"),
      issuedAt: asInt(r.issuedAt, "issuedAt"),
      consumed: r.consumed === true,
    });
  }
  return out;
}

/** Initial model registry binding per client ("" = unbound). */
const INITIAL_BINDINGS: Readonly<Record<string, string>> = { rp: "", rp2: "t2" };

function registry(
  mutant: OidcMutant | "none",
  tenantIds: Record<string, string>,
  bindings: Readonly<Record<string, string>>,
): string {
  const extra = mutant === "oidc_authorize_any_redirect" ? [REDIRECT_URI.evil] : [];
  const tenantOf = (client: string): { tenant_id?: string } => {
    const tenant = bindings[client] ?? "";
    if (mutant === "oidc_client_tenant_unbound" || tenant === "") return {};
    return { tenant_id: tenantIds[tenant] };
  };
  return JSON.stringify([
    { client_id: CLIENT_ID.rp, redirect_uris: [REDIRECT_URI.cb, ...extra], ...tenantOf("rp") },
    {
      client_id: CLIENT_ID.rp2,
      redirect_uris: [REDIRECT_URI.cb2, ...extra],
      ...tenantOf("rp2"),
    },
  ]);
}

/** Maps a handler response to the model verdict vocabulary. */
function authorizeOutcome(status: number, error: string, description: string): string {
  if (status === 200) return "issued";
  if (status === 401 && error === "login_required") return "login_required";
  if (error === "invalid_client") return "invalid_client";
  if (description.startsWith("redirect_uri")) return "redirect_mismatch";
  if (status === 403 && description.startsWith("Client is not available")) {
    return "client_tenant_denied";
  }
  if (description.startsWith("code_challenge_method")) return "method_rejected";
  if (description.startsWith("code_challenge must")) return "challenge_invalid";
  return `unmapped:${String(status)}:${error}:${description}`;
}

function tokenOutcome(status: number, error: string, description: string): string {
  if (status === 200) return "token";
  if (status === 403 && error === "access_denied") return "access_denied";
  if (error !== "invalid_grant") return `unmapped:${String(status)}:${error}:${description}`;
  if (description.startsWith("Authorization code is invalid")) return "invalid_grant";
  if (description.startsWith("Authorization code is not valid for this client's current tenant")) {
    return "client_tenant_mismatch";
  }
  if (description.startsWith("client_id")) return "client_mismatch";
  if (description.startsWith("redirect_uri")) return "redirect_mismatch";
  if (description.startsWith("code_verifier")) return "verifier_invalid";
  if (description.startsWith("PKCE")) return "pkce_failed";
  return `unmapped:${String(status)}:${error}:${description}`;
}

class OidcSut {
  private userIds = new Map<string, string>();
  private sessions = new Map<string, string>();
  private rawCodes = new Map<number, string>();
  clock = 0;
  /** Current model registry binding per client ("" = unbound). */
  private bindings: Record<string, string> = { ...INITIAL_BINDINGS };
  /** The token request in flight, for store-seam mutants. */
  presented: { verifier: string; redirect: string; client: string } | null = null;

  constructor(
    private readonly api: Api,
    private readonly mutant: OidcMutant | "none",
    readonly tenantIds: Record<string, string>,
  ) {}

  at(clock: number): Date {
    return new Date(BASE + clock * TICK_MS);
  }

  /** Rewrites `STEWARD_OIDC_CLIENTS`; overrides apply to one request only. */
  private writeRegistry(overrides: Readonly<Record<string, string>> = {}): void {
    process.env.STEWARD_OIDC_CLIENTS = registry(this.mutant, this.tenantIds, {
      ...this.bindings,
      ...overrides,
    });
  }

  rebind(client: string, tenant: string): void {
    this.bindings[client] = tenant;
    this.writeRegistry();
  }

  async reset(): Promise<void> {
    this.clock = 0;
    this.bindings = { ...INITIAL_BINDINGS };
    this.writeRegistry();
    setSystemTime(this.at(0));
    this.rawCodes.clear();
    this.userIds.clear();
    this.sessions.clear();
    for (const [name, tenant] of [
      ["u1", "t1"],
      ["u2", "t2"],
    ] as const) {
      const id = randomUUID();
      const tenantId = this.tenantIds[tenant] ?? "";
      await getDb()
        .insert(users)
        .values({ id, email: `${name}-${id.slice(0, 8)}@example.test` });
      await getDb().insert(userTenants).values({ userId: id, tenantId });
      this.userIds.set(name, id);
      this.sessions.set(
        name,
        await this.api.createSessionToken(`0x${name}`, tenantId, {
          userId: id,
          authMethod: "passkey",
        }),
      );
    }
  }

  /**
   * Exact TTL boundary through the real handlers (not model-derived). Each
   * sample issues a fresh code at `issueAt` and redeems it once at code age
   * `ageMs` (time since that code's issuance).
   */
  async boundaryProbe(): Promise<string[]> {
    await this.reset();
    // Issuance instant shared by every sample; each sample mints its own code.
    const issueAt = this.at(0).getTime();
    const request = {
      actor: "u1",
      client: "rp",
      redirect: "cb",
      method: "S256",
      challenge: 1,
      nonce: "",
    };
    const redeem = { client: "rp", redirect: "cb", verifier: 1 };
    // [code age at redemption in ms, expected verdict]
    const probes: Array<[number, string]> = [
      [119_999, "token"],
      [120_000, "invalid_grant"],
    ];
    const seen: string[] = [];
    try {
      for (const [ageMs, expected] of probes) {
        setSystemTime(new Date(issueAt));
        const issued = await this.authorize(request);
        if (issued.code === null) {
          throw new ReplayDivergence(
            `[oidc_pkce_auth_code] divergence at TTL boundary probe: authorize ${issued.outcome}`,
          );
        }
        this.remember(99, issued.code);
        // Redeem at the given code age, measured from this code's issuance.
        setSystemTime(new Date(issueAt + ageMs));
        const { outcome } = await this.token({ ...redeem, code: 99 }, new Map());
        if (outcome !== expected) {
          throw new ReplayDivergence(
            `[oidc_pkce_auth_code] divergence at TTL boundary probe: code aged ${String(ageMs)}ms gave ${outcome}, expected ${expected}`,
          );
        }
        seen.push(`boundary:${expected}_at_${String(ageMs)}ms`);
      }
    } finally {
      this.rawCodes.clear();
      setSystemTime(this.at(this.clock));
    }
    return seen;
  }

  tick(): void {
    this.clock += 1;
    setSystemTime(this.at(this.clock));
  }

  private tenantOf(user: string): string {
    return this.tenantIds[user === "u1" ? "t1" : "t2"] ?? "";
  }

  private userId(user: string): string {
    const id = this.userIds.get(user);
    if (!id) throw new Error(`unknown model user ${user}`);
    return id;
  }

  async setMember(user: string, on: boolean): Promise<void> {
    const userId = this.userId(user);
    const tenantId = this.tenantOf(user);
    if (on) {
      await getDb().insert(userTenants).values({ userId, tenantId }).onConflictDoNothing();
    } else {
      await getDb()
        .delete(userTenants)
        .where(and(eq(userTenants.userId, userId), eq(userTenants.tenantId, tenantId)));
    }
  }

  private async isMember(user: string): Promise<boolean> {
    const [row] = await getDb()
      .select({ userId: userTenants.userId })
      .from(userTenants)
      .where(
        and(
          eq(userTenants.userId, this.userId(user)),
          eq(userTenants.tenantId, this.tenantOf(user)),
        ),
      );
    return Boolean(row);
  }

  async authorize(e: Record<string, ItfValue>): Promise<{ outcome: string; code: string | null }> {
    const actor = asStr(e.actor, "actor");
    const method = asStr(e.method, "method");
    const nonce = asStr(e.nonce, "nonce");
    const body: Record<string, string> = {
      client_id: CLIENT_ID[asStr(e.client, "client")] ?? "",
      redirect_uri: REDIRECT_URI[asStr(e.redirect, "redirect")] ?? "",
      response_type: "code",
      code_challenge: CHALLENGE[asInt(e.challenge, "challenge")] ?? "",
      scope: "openid",
      state: "replay-state",
      ...(method === "absent" ? {} : { code_challenge_method: method }),
      ...(nonce ? { nonce } : {}),
    };
    const session = actor === "anon" ? null : this.sessions.get(actor);
    const res = await this.api.routes.request(`${ISSUER}/authorize`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(session ? { Authorization: `Bearer ${session}` } : {}),
      },
      body: JSON.stringify(body),
    });
    const json = (await res.json()) as Record<string, unknown>;
    const outcome = authorizeOutcome(
      res.status,
      String(json.error ?? ""),
      String(json.error_description ?? ""),
    );
    return { outcome, code: typeof json.code === "string" ? json.code : null };
  }

  async token(
    e: Record<string, ItfValue>,
    codes: Map<number, ModelCode>,
  ): Promise<{ outcome: string; body: Record<string, unknown> }> {
    const id = asInt(e.code, "code");
    const raw = this.rawCodes.get(id) ?? randomBytes(32).toString("base64url");
    const params = {
      grant_type: "authorization_code",
      code: raw,
      redirect_uri: REDIRECT_URI[asStr(e.redirect, "redirect")] ?? "",
      client_id: CLIENT_ID[asStr(e.client, "client")] ?? "",
      code_verifier: VERIFIER[asInt(e.verifier, "verifier")] ?? "",
    };
    this.presented = {
      verifier: params.code_verifier,
      redirect: params.redirect_uri,
      client: params.client_id,
    };
    // Mutant: the token handler does not see a revoked membership.
    const owner = codes.get(id)?.user;
    const restore =
      this.mutant === "oidc_skip_token_membership" &&
      owner !== undefined &&
      !(await this.isMember(owner));
    if (restore && owner) await this.setMember(owner, true);
    // Mutant: the token handler does not see the client's current binding.
    const skipRecheck = this.mutant === "oidc_skip_token_tenant_recheck";
    if (skipRecheck) this.writeRegistry({ [asStr(e.client, "client")]: "" });
    try {
      const res = await this.api.routes.request(`${ISSUER}/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams(params).toString(),
      });
      const body = (await res.json()) as Record<string, unknown>;
      return {
        outcome: tokenOutcome(
          res.status,
          String(body.error ?? ""),
          String(body.error_description ?? ""),
        ),
        body,
      };
    } finally {
      if (restore && owner) await this.setMember(owner, false);
      if (skipRecheck) this.writeRegistry();
      this.presented = null;
    }
  }

  remember(id: number, raw: string): void {
    this.rawCodes.set(id, raw);
  }

  async assertParity(
    trace: ItfTrace,
    state: ItfState,
    outcome: string,
    tokenBody: Record<string, unknown> | null,
  ): Promise<void> {
    const where = `${trace.source}#${String(state.index)}`;
    const fail = (msg: string): never => {
      throw new ReplayDivergence(`[oidc_pkce_auth_code] divergence at ${where}: ${msg}`);
    };
    const e = asRecord(state.vars.event, "event");
    const expected = asStr(e.outcome, "outcome");
    if (outcome !== expected) fail(`outcome ${outcome}, model ${expected}`);
    const clock = asInt(state.vars.clock, "clock");
    if (clock !== this.clock) fail(`clock ${String(this.clock)}, model ${String(clock)}`);
    const modelBindings = readBindings(state.vars.binding);
    for (const client of Object.keys(INITIAL_BINDINGS)) {
      if ((modelBindings[client] ?? "") !== (this.bindings[client] ?? "")) {
        fail(
          `client ${client} bound to '${this.bindings[client] ?? ""}', model '${modelBindings[client] ?? ""}'`,
        );
      }
    }

    const codes = readCodes(state.vars.codes);
    if (codes.size !== this.rawCodes.size) {
      fail(`${String(this.rawCodes.size)} codes issued, model ${String(codes.size)}`);
    }
    const store = this.api.store();
    for (const [id, c] of codes) {
      const raw = this.rawCodes.get(id);
      if (!raw) return fail(`model code ${String(id)} was never issued`);
      const stored = await store.get(`${CODE_KEY_PREFIX}${hashSha256Hex(raw)}`);
      const live = !c.consumed && clock - c.issuedAt < 2;
      if (live !== (stored !== null)) {
        fail(
          `code ${String(id)} redeemable=${String(stored !== null)}, model live=${String(live)}`,
        );
      }
      if (stored === null) continue;
      const s = JSON.parse(stored) as Record<string, unknown>;
      const binding = {
        userId: this.userId(c.user),
        tenantId: this.tenantIds[c.tenant],
        clientId: CLIENT_ID[c.client],
        redirectUri: REDIRECT_URI[c.redirect],
        codeChallenge: CHALLENGE[c.challenge],
        nonce: c.nonce || undefined,
      };
      for (const [k, v] of Object.entries(binding)) {
        if (s[k] !== v) fail(`code ${String(id)} stores ${k}=${String(s[k])}, model ${String(v)}`);
      }
    }

    const tokens = state.vars.tokens;
    if (!Array.isArray(tokens)) return fail("tokens is not a list");
    if (expected === "token") {
      const t = asRecord(tokens[tokens.length - 1], "token");
      if (!tokenBody) return fail("no token response body");
      const idToken = decodeJwt(String(tokenBody.id_token ?? ""));
      const access = decodeJwt(String(tokenBody.access_token ?? ""));
      const client = CLIENT_ID[asStr(t.client, "client")];
      const want = {
        sub: this.userId(asStr(t.user, "user")),
        tenant_id: this.tenantIds[asStr(t.tenant, "tenant")],
        aud: client,
      };
      for (const jwt of [idToken, access]) {
        for (const [k, v] of Object.entries(want)) {
          if (jwt[k] !== v) fail(`token claim ${k}=${String(jwt[k])}, model ${String(v)}`);
        }
      }
      if (idToken.azp !== client || access.client_id !== client) fail("token client binding");
      const nonce = asStr(t.nonce, "nonce");
      if (idToken.nonce !== (nonce || undefined)) {
        fail(`id_token nonce ${String(idToken.nonce)}, model ${nonce}`);
      }
    }
  }
}

function installStoreMutant(sut: OidcSut, store: StoreLike, mutant: OidcMutant | "none") {
  const orig = {
    consume: store.consume,
    setIfNotExists: store.setIfNotExists,
  };
  const rebind = (raw: string | null): string | null => {
    const p = sut.presented;
    if (raw === null || p === null) return raw;
    const s = JSON.parse(raw) as Record<string, unknown>;
    if (mutant === "oidc_skip_verifier_check") s.codeChallenge = s256(p.verifier);
    if (mutant === "oidc_ignore_token_redirect") s.redirectUri = p.redirect;
    if (mutant === "oidc_ignore_token_client") s.clientId = p.client;
    return JSON.stringify(s);
  };
  if (
    mutant === "oidc_skip_verifier_check" ||
    mutant === "oidc_ignore_token_redirect" ||
    mutant === "oidc_ignore_token_client"
  ) {
    store.consume = async (key) => rebind(await orig.consume.call(store, key));
  } else if (mutant === "oidc_code_reuse") {
    store.consume = async (key) => store.get(key);
  } else if (mutant === "oidc_ignore_expiry") {
    store.setIfNotExists = async (key, value, ttlMs) =>
      orig.setIfNotExists.call(store, key, value, (ttlMs ?? 120_000) * 10);
  } else if (mutant === "oidc_expiry_off_by_one") {
    store.setIfNotExists = async (key, value, ttlMs) =>
      orig.setIfNotExists.call(store, key, value, (ttlMs ?? 120_000) + 1);
  }
  return () => {
    store.consume = orig.consume;
    store.setIfNotExists = orig.setIfNotExists;
  };
}

const MANAGED_ENV = [
  "STEWARD_PGLITE_MEMORY",
  "STEWARD_AUDIT_HMAC_KEY",
  "STEWARD_MASTER_PASSWORD",
  "STEWARD_ALLOW_MEMORY_AUTH_STORES",
  "STEWARD_ALLOW_AUTH_RATE_LIMIT_SOFT_FAIL",
  "STEWARD_IDENTITY_JWT_PRIVATE_KEY",
  "STEWARD_IDENTITY_JWT_ALG",
  "STEWARD_IDENTITY_JWT_KID",
  "STEWARD_IDENTITY_JWT_ISSUER",
  "STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS",
  "STEWARD_OIDC_CLIENTS",
  "STEWARD_JWT_SECRET",
] as const;

/** Replays every step of every trace through the real OIDC provider routes. */
export async function replayOidcPkce(
  traces: readonly ItfTrace[],
  mutant: OidcMutant | "none",
): Promise<{ steps: number; outcomes: Record<string, number> }> {
  const saved = new Map(MANAGED_ENV.map((k) => [k, process.env[k]]));
  const keys = await generateKeyPair("ES256", { extractable: true });
  process.env.STEWARD_PGLITE_MEMORY = "true";
  process.env.STEWARD_AUDIT_HMAC_KEY = "oidc-replay-audit-hmac-key-0123456789abcdef0123456789";
  process.env.STEWARD_MASTER_PASSWORD ??= "oidc-replay-master-password";
  process.env.STEWARD_JWT_SECRET = "oidc-replay-session-jwt-secret-0123456789abcdef";
  process.env.STEWARD_ALLOW_MEMORY_AUTH_STORES = "true";
  process.env.STEWARD_ALLOW_AUTH_RATE_LIMIT_SOFT_FAIL = "true";
  process.env.STEWARD_IDENTITY_JWT_PRIVATE_KEY = await exportPKCS8(keys.privateKey);
  process.env.STEWARD_IDENTITY_JWT_ALG = "ES256";
  process.env.STEWARD_IDENTITY_JWT_KID = "oidc-replay";
  process.env.STEWARD_IDENTITY_JWT_ISSUER = ISSUER;
  delete process.env.STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS;

  const outcomes: Record<string, number> = {};
  let steps = 0;
  const api = await loadApi();
  const { db, client } = await createReplayPGLiteDb();
  setPGLiteOverride(db, async () => client.close());
  const suffix = randomUUID().slice(0, 8);
  const tenantIds = { t1: `oidc-t1-${suffix}`, t2: `oidc-t2-${suffix}` };
  process.env.STEWARD_OIDC_CLIENTS = registry(mutant, tenantIds, INITIAL_BINDINGS);
  const sut = new OidcSut(api, mutant, tenantIds);
  const undo = installStoreMutant(sut, api.store(), mutant);
  try {
    for (const id of Object.values(tenantIds)) {
      await getDb()
        .insert(tenants)
        .values({ id, name: id, apiKeyHash: `hash-${id}` });
    }
    for (const key of await sut.boundaryProbe()) outcomes[key] = (outcomes[key] ?? 0) + 1;
    for (const trace of traces) {
      for (const state of trace.states) {
        noteReplayStep("oidc_pkce_auth_code", trace, state);
        const e = asRecord(state.vars.event, "event");
        const kind = asStr(e.kind, "event.kind");
        let outcome = "ok";
        let tokenBody: Record<string, unknown> | null = null;
        switch (kind) {
          case "init":
            await sut.reset();
            outcome = "init";
            break;
          case "tick":
            sut.tick();
            break;
          case "rebind":
            sut.rebind(asStr(e.client, "client"), asStr(e.tenant, "tenant"));
            break;
          case "revoke":
          case "restore":
            await sut.setMember(asStr(e.actor, "actor"), kind === "restore");
            break;
          case "authorize": {
            const res = await sut.authorize(e);
            outcome = res.outcome;
            if (res.code !== null) sut.remember(asInt(e.code, "code"), res.code);
            break;
          }
          case "token": {
            // Pre-state codes: the token step itself marks the code consumed.
            const pre = state.index > 0 ? trace.states[state.index - 1] : undefined;
            const codes = readCodes((pre ?? state).vars.codes);
            const res = await sut.token(e, codes);
            outcome = res.outcome;
            tokenBody = res.body;
            break;
          }
          default:
            throw new Error(`oidc replay: unmapped action ${kind}`);
        }
        await sut.assertParity(trace, state, outcome, tokenBody);
        outcomes[`${kind}:${asStr(e.outcome, "outcome")}`] =
          (outcomes[`${kind}:${asStr(e.outcome, "outcome")}`] ?? 0) + 1;
        if (kind === "token" && outcome === "token") {
          // A nonce-bound token proves nonce propagation is exercised.
          const tokens = state.vars.tokens;
          const last = Array.isArray(tokens) ? tokens[tokens.length - 1] : undefined;
          if (last && asRecord(last, "token").nonce !== "") {
            outcomes["token:token_with_nonce"] = (outcomes["token:token_with_nonce"] ?? 0) + 1;
          }
        }
        steps += 1;
      }
    }
  } finally {
    undo();
    setSystemTime();
    await closeDb();
    for (const [k, v] of saved) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
  return { steps, outcomes };
}
