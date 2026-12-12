/** Replay one refresh lineage. Database membership, credential rows and the
 * rotation transaction are fixtures; JWT issuer verification, claim stripping,
 * freshness, direct-method policy and one-time store operations are live code.
 */
import { randomBytes } from "node:crypto";
import {
  directLoginMethodDisabled,
  isRecentMfaTimestamp,
  MemoryBackend,
  REFRESH_TENANT_SWITCH_STEP_UP_MAX_AGE_MS,
  signJwtPayload,
  stripTenantScopedSessionClaims,
  verifyJwtPayload,
} from "@stwd/auth";
import {
  asBool,
  asInt,
  asRecord,
  asSet,
  asStr,
  type ItfState,
  type ItfTrace,
  nondetPick,
  ReplayDivergence,
} from "./itf";

export const AUTH_MUTANT = "auth_leak_source_claims";
const key = randomBytes(32);
const interval = 300_001;
const origin = 1_000_000;
const members = new Set([0, 1, 2, 4]);
const ttl = 60 * 60_000;
type Claims = Record<string, unknown>;

class Lineage {
  readonly rows = new MemoryBackend();
  readonly spent = new Set<number>();
  readonly grantCredentials = new Set<string>();
  tenant = 0;
  gen = 0;
  clock = 0;
  admittedAt = -1;
  keys = 0;
  revoked = false;
  outcome = "init";
  claims: Claims = {
    authMethod: "email",
    appClientId: "source-client",
    tenantId: 0,
    activeTenantId: 0,
  };
  get now() {
    return origin + this.clock * interval;
  }
  recent() {
    return isRecentMfaTimestamp(
      this.claims.mfaVerifiedAt,
      REFRESH_TENANT_SWITCH_STEP_UP_MAX_AGE_MS,
      this.now,
    );
  }
  async save() {
    await this.rows.set(String(this.gen), JSON.stringify(this.claims), ttl);
  }
  async factor(enrolled: boolean, local: boolean) {
    // A correctly signed assertion with the wrong issuer must still fail.
    const token = await signJwtPayload(
      { method: enrolled ? "totp" : "sms", tenant: this.tenant },
      "5m",
      key,
      local ? "deployment" : "other",
    );
    let assertion;
    try {
      assertion = await verifyJwtPayload(token, key, "deployment");
    } catch (err) {
      if (
        !(err instanceof Error && "code" in err && err.code === "ERR_JWT_CLAIM_VALIDATION_FAILED")
      )
        throw err;
    }
    if (this.revoked || assertion?.method !== "totp" || assertion.tenant !== this.tenant)
      return "factor_denied";
    this.claims = {
      ...this.claims,
      mfaVerifiedAt: this.now,
      mfaMethod: "totp",
      factorEnrollmentVerifiedAt: this.now,
    };
    await this.save();
    return "verified";
  }
  async rotate(target: number, delta: number, leak: boolean) {
    const n = this.gen + delta;
    const raw = await this.rows.get(String(n));
    if (raw === null) {
      if (!this.spent.has(n)) return "invalid";
      await this.rows.delete(String(this.gen));
      this.revoked = true;
      return "reuse";
    }
    const stored: Claims = JSON.parse(raw);
    if (!members.has(target)) return "not_member";
    const switching = target !== this.tenant;
    if (switching) {
      if (
        !isRecentMfaTimestamp(
          stored.mfaVerifiedAt,
          REFRESH_TENANT_SWITCH_STEP_UP_MAX_AGE_MS,
          this.now,
        )
      )
        return "step_up_required";
      if (
        stored.authMethod !== "email" ||
        directLoginMethodDisabled({ email: target !== 2 }, stored.authMethod)
      )
        return "login_method_not_allowed";
    }
    if ((await this.rows.consume(String(n))) !== raw)
      throw new Error("Refresh fixture lost its current row");
    this.spent.add(n);
    if (switching) this.admittedAt = (Number(stored.mfaVerifiedAt) - origin) / interval;
    this.claims = switching && !leak ? stripTenantScopedSessionClaims(stored) : stored;
    this.tenant = target;
    this.gen++;
    await this.save();
    return switching ? "switched" : "rotated";
  }
  async apply(state: ItfState, leak: boolean) {
    const action = asStr(state.vars["mbt::actionTaken"], "action");
    const bool = (k: string) => asBool(nondetPick(state, k), k);
    const int = (k: string) => asInt(nondetPick(state, k), k);
    switch (action) {
      case "init":
        await this.save();
        break;
      case "factor":
        this.outcome = await this.factor(bool("enrolled"), bool("local"));
        break;
      case "tick":
        this.clock++;
        this.outcome = "tick";
        break;
      case "rotate":
        this.outcome = await this.rotate(int("target"), int("delta"), leak);
        break;
      case "enroll":
        if (bool("grant")) {
          this.outcome = this.grantCredentials.has("signup-rp") ? "already_registered" : "enrolled";
          this.grantCredentials.add("signup-rp");
        } else if (!this.revoked && this.recent()) {
          this.keys++;
          this.outcome = "enrolled";
        } else this.outcome = "enrollment_denied";
        break;
      default:
        throw new Error("Unknown auth replay action");
    }
  }
}

export async function replayAuth(traces: readonly ItfTrace[], leak: boolean) {
  let steps = 0;
  const outcomes: Record<string, number> = {};
  for (const trace of traces) {
    const sut = new Lineage();
    try {
      for (const state of trace.states) {
        await sut.apply(state, leak);
        const model = asRecord(state.vars.s, "session");
        const eq = (field: string, expected: unknown, observed: unknown) => {
          if (expected !== observed)
            throw new ReplayDivergence(
              `[auth_session_tenant_switch] divergence in ${trace.source} at state ${state.index}: ${field} expected ${String(expected)}, observed ${String(observed)}`,
            );
        };
        eq("outcome", asStr(state.vars.outcome, "outcome"), sut.outcome);
        for (const field of ["gen", "clock", "tenant", "admittedAt", "keys"] as const)
          eq(field, asInt(model[field], field), sut[field]);
        eq("grantKeys", asInt(model.grantKeys, "grantKeys"), sut.grantCredentials.size);
        eq("revoked", asBool(model.revoked, "revoked"), sut.revoked);
        eq("live row", !sut.revoked, (await sut.rows.get(String(sut.gen))) !== null);
        const spent = asSet(model.spent, "spent");
        eq("spent count", spent.size, sut.spent.size);
        for (const n of sut.spent) eq("spent", true, spent.has(n));
        const at = asInt(model.proofAt, "proofAt");
        eq(
          "mfaVerifiedAt",
          at === -1 ? undefined : origin + at * interval,
          sut.claims.mfaVerifiedAt,
        );
        eq(
          "factorEnrollmentVerifiedAt",
          sut.claims.mfaVerifiedAt,
          sut.claims.factorEnrollmentVerifiedAt,
        );
        eq("mfaMethod", at === -1 ? undefined : "totp", sut.claims.mfaMethod);
        eq(
          "proofTenant",
          asInt(model.proofTenant, "proofTenant"),
          sut.claims.mfaMethod ? sut.tenant : -1,
        );
        const bound = asBool(model.sourceClient, "sourceClient");
        eq("appClientId", bound ? "source-client" : undefined, sut.claims.appClientId);
        for (const k of ["tenantId", "activeTenantId"]) eq(k, bound ? 0 : undefined, sut.claims[k]);
        eq("authMethod", "email", sut.claims.authMethod);
        outcomes[sut.outcome] = (outcomes[sut.outcome] ?? 0) + 1;
        steps++;
      }
    } finally {
      sut.rows.destroy();
    }
  }
  return { steps, outcomes };
}
