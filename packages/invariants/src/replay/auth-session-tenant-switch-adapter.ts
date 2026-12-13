/** Replay one refresh lineage. Database membership, credential rows and the
 * rotation transaction are fixtures; JWT issuer verification, claim stripping,
 * freshness, the production tenant-switch login policy (provenance resolution
 * plus direct-method check) and one-time store operations are live code.
 *
 * Reuse is simulated here: presenting a spent generation revokes the lineage.
 * In production the spent marker records the SOURCE tenant and the route then
 * revokes every refresh row for the user, which is what kills a destination
 * successor after a cross-tenant switch. That wiring is proven by the route
 * regression "revokes the destination successor when the spent source token is
 * replayed" in packages/api/src/__tests__/auth-refresh-tenant-switch.test.ts,
 * not by this harness.
 */
import { randomBytes } from "node:crypto";
import {
  evaluateTenantSwitchLoginPolicy,
  hasRecentOwnMfaStepUp,
  isRecentMfaTimestamp,
  MemoryBackend,
  REFRESH_TENANT_SWITCH_STEP_UP_MAX_AGE_MS,
  readOwnStringClaim,
  sessionHasRecentFactorEnrollmentStepUp,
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
import { noteReplayStep } from "./replay-diagnostics";

export const AUTH_MUTANTS = [
  // Carry source-tenant MFA and app-client claims into the destination token.
  "auth_leak_source_claims",
  // The pre-fix provenance lookup: a plain object indexed by the claim, so an
  // Object.prototype member name such as "constructor" resolves as a method.
  "auth_prototype_provenance_lookup",
  "auth_keep_revoked_successor",
  "auth_personal_skip_policy",
  "auth_personal_leak_client",
  "auth_inherited_mfa",
  "auth_first_factor_requires_passkey",
  "auth_inherited_passkey",
  "auth_inherited_enrollment_time",
] as const;
export type AuthMutant = (typeof AUTH_MUTANTS)[number];

/** Model provenance value -> stored authMethod claim (undefined = claim absent). */
const PROVENANCE_CLAIM: Record<string, string | undefined> = {
  email: "email",
  passkey: "passkey",
  missing: undefined,
  constructor: "constructor",
};

const LEGACY_METHOD_TABLE: Record<string, string> = { email: "email", passkey: "passkey" };

function switchPolicyOutcome(
  stored: Claims,
  target: number,
  mutant: AuthMutant | "none",
): "provenance_unverified" | "login_method_not_allowed" | null {
  // Tenant 2 disables both methods, every other member tenant admits it.
  const loginMethods = { email: target !== 2, passkey: target !== 2 };
  if (mutant === "auth_prototype_provenance_lookup") {
    const raw = stored.authMethod;
    if (typeof raw !== "string" || raw.length === 0 || !LEGACY_METHOD_TABLE[raw])
      return "provenance_unverified";
    return (raw === "email" || raw === "passkey") && target === 2
      ? "login_method_not_allowed"
      : null;
  }
  const decision = evaluateTenantSwitchLoginPolicy(stored, loginMethods);
  if (decision.ok) return null;
  return decision.reason === "provenance_unverified"
    ? "provenance_unverified"
    : "login_method_not_allowed";
}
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
  issuedTo = -1;
  tenant = 0;
  gen = 0;
  clock = 0;
  admittedAt = -1;
  keys = 0;
  revoked = false;
  outcome = "init";
  claims: Claims = {};
  constructor(readonly authMethod: string | undefined) {
    this.claims = {
      ...(authMethod === undefined ? {} : { authMethod }),
      factorEnrollmentVerifiedAt: this.now,
      appClientId: "source-client",
      clientId: "source-client",
      client_id: "source-client",
      tenantId: 0,
      activeTenantId: 0,
    };
  }
  get now() {
    return origin + this.clock * interval;
  }
  canEnroll(mutant: AuthMutant | "none") {
    // Supply inherited values without modifying any global prototype. The two
    // mutants restore ordinary property reads for just one guard at a time.
    const payload: Claims = Object.assign(
      Object.create({ authMethod: "passkey", factorEnrollmentVerifiedAt: this.now }),
      this.claims,
    );
    if (mutant === "auth_inherited_passkey" || mutant === "auth_inherited_enrollment_time") {
      const method =
        mutant === "auth_inherited_passkey"
          ? payload.authMethod
          : readOwnStringClaim(payload, "authMethod");
      const timestampAllowed =
        mutant === "auth_inherited_enrollment_time" ||
        Object.hasOwn(payload, "factorEnrollmentVerifiedAt");
      return (
        hasRecentOwnMfaStepUp(payload, 300_000, this.now) ||
        (method === "passkey" &&
          timestampAllowed &&
          isRecentMfaTimestamp(payload.factorEnrollmentVerifiedAt, 300_000, this.now))
      );
    }
    return sessionHasRecentFactorEnrollmentStepUp(payload, true, this.now);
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
  async rotate(target: number, delta: number, mutant: AuthMutant | "none") {
    const n = this.gen + delta;
    const raw = await this.rows.get(String(n));
    if (raw === null) {
      if (!this.spent.has(n)) return "invalid";
      if (mutant !== "auth_keep_revoked_successor") await this.rows.delete(String(this.gen));
      this.revoked = true;
      return "reuse";
    }
    const stored: Claims = JSON.parse(raw);
    if (!members.has(target)) return "not_member";
    const switching = target !== this.tenant;
    if (switching) {
      const payload = Object.assign(Object.create({ mfaVerifiedAt: this.now }), stored);
      const recent =
        mutant === "auth_inherited_mfa"
          ? isRecentMfaTimestamp(
              payload.mfaVerifiedAt,
              REFRESH_TENANT_SWITCH_STEP_UP_MAX_AGE_MS,
              this.now,
            )
          : hasRecentOwnMfaStepUp(payload, REFRESH_TENANT_SWITCH_STEP_UP_MAX_AGE_MS, this.now);
      if (!recent) return "step_up_required";
      const denied = switchPolicyOutcome(stored, target, mutant);
      if (denied) return denied;
    }
    if ((await this.rows.consume(String(n))) !== raw)
      throw new Error("Refresh fixture lost its current row");
    this.spent.add(n);
    if (switching) this.admittedAt = (Number(stored.mfaVerifiedAt) - origin) / interval;
    const leak = mutant === "auth_leak_source_claims";
    this.claims = switching && !leak ? stripTenantScopedSessionClaims(stored) : stored;
    this.tenant = target;
    this.gen++;
    await this.save();
    return switching ? "switched" : "rotated";
  }
  personalSwitch(target: number, mutant: AuthMutant | "none") {
    if (this.revoked || this.tenant !== 0) return "personal_denied";
    if (!hasRecentOwnMfaStepUp(this.claims, REFRESH_TENANT_SWITCH_STEP_UP_MAX_AGE_MS, this.now))
      return "step_up_required";
    if (!members.has(target)) return "not_member";
    if (mutant !== "auth_personal_skip_policy") {
      const denied = switchPolicyOutcome(this.claims, target, "none");
      if (denied)
        return denied === "provenance_unverified" ? "personal_unverified" : "personal_disabled";
    }
    const issued = stripTenantScopedSessionClaims(this.claims);
    if (mutant === "auth_personal_leak_client") issued.appClientId = this.claims.appClientId;
    for (const field of [
      "mfaVerifiedAt",
      "mfaMethod",
      "factorEnrollmentVerifiedAt",
      "tenantId",
      "activeTenantId",
      "appClientId",
      "clientId",
      "client_id",
    ]) {
      if (Object.hasOwn(issued, field))
        throw new ReplayDivergence(
          `[auth_session_tenant_switch] divergence: personal exchange retained ${field}`,
        );
    }
    this.issuedTo = target;
    return "personal_issued";
  }
  async apply(state: ItfState, mutant: AuthMutant | "none") {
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
      case "personalSwitch":
        this.outcome = this.personalSwitch(int("target"), mutant);
        break;
      case "rotate":
        this.outcome = await this.rotate(int("target"), int("delta"), mutant);
        break;
      case "enroll":
        if (bool("grant")) {
          this.outcome = this.grantCredentials.has("signup-rp") ? "already_registered" : "enrolled";
          this.grantCredentials.add("signup-rp");
        } else if (!this.revoked && this.canEnroll(mutant)) {
          this.keys++;
          this.outcome = "session_enrolled";
        } else this.outcome = "enrollment_denied";
        break;
      default:
        throw new Error("Unknown auth replay action");
    }
  }
}

function initialAuthMethod(trace: ItfTrace): string | undefined {
  const first = trace.states[0];
  if (!first) throw new Error("auth trace has no initial state");
  const provenance = asStr(asRecord(first.vars.s, "session").provenance, "provenance");
  if (!Object.hasOwn(PROVENANCE_CLAIM, provenance))
    throw new Error(`Unknown auth provenance '${provenance}'`);
  return PROVENANCE_CLAIM[provenance];
}

export async function replayAuth(traces: readonly ItfTrace[], mutant: AuthMutant | "none") {
  let steps = 0;
  const outcomes: Record<string, number> = {};
  for (const trace of traces) {
    const sut = new Lineage(initialAuthMethod(trace));
    try {
      for (const state of trace.states) {
        noteReplayStep("auth_session_tenant_switch", trace, state);
        await sut.apply(state, mutant);
        const model = asRecord(state.vars.s, "session");
        const eq = (field: string, expected: unknown, observed: unknown) => {
          if (expected !== observed)
            throw new ReplayDivergence(
              `[auth_session_tenant_switch] divergence in ${trace.source} at state ${state.index}: ${field} expected ${String(expected)}, observed ${String(observed)}`,
            );
        };
        eq("outcome", asStr(state.vars.outcome, "outcome"), sut.outcome);
        for (const field of ["gen", "clock", "tenant", "issuedTo", "admittedAt", "keys"] as const)
          eq(field, asInt(model[field], field), sut[field]);
        eq("grantKeys", asInt(model.grantKeys, "grantKeys"), sut.grantCredentials.size);
        eq("revoked", asBool(model.revoked, "revoked"), sut.revoked);
        const live = (await sut.rows.get(String(sut.gen))) !== null;
        eq("liveTenant", asInt(model.liveTenant, "liveTenant"), live ? sut.tenant : -1);
        eq("live row", !sut.revoked, live);
        const spent = asSet(model.spent, "spent");
        eq("spent count", spent.size, sut.spent.size);
        for (const n of sut.spent) eq("spent", true, spent.has(n));
        const at = asInt(model.proofAt, "proofAt");
        eq(
          "mfaVerifiedAt",
          at === -1 ? undefined : origin + at * interval,
          sut.claims.mfaVerifiedAt,
        );
        const enrollmentAt = asInt(model.enrollmentAt, "enrollmentAt");
        // Probe first-factor eligibility on the same live claim snapshot. This
        // does not enroll a key or turn the grant fixture into a session.
        if (live) {
          const existingFactor = mutant === "auth_first_factor_requires_passkey";
          eq(
            "first-factor eligibility",
            enrollmentAt === asInt(model.clock, "clock"),
            sessionHasRecentFactorEnrollmentStepUp(sut.claims, existingFactor, sut.now),
          );
        }
        eq(
          "factorEnrollmentVerifiedAt",
          enrollmentAt === -1 ? undefined : origin + enrollmentAt * interval,
          sut.claims.factorEnrollmentVerifiedAt,
        );
        eq("mfaMethod", at === -1 ? undefined : "totp", sut.claims.mfaMethod);
        eq(
          "proofTenant",
          asInt(model.proofTenant, "proofTenant"),
          sut.claims.mfaMethod ? sut.tenant : -1,
        );
        const bound = asBool(model.sourceClient, "sourceClient");
        for (const k of ["appClientId", "clientId", "client_id"])
          eq(k, bound ? "source-client" : undefined, sut.claims[k]);
        for (const k of ["tenantId", "activeTenantId"]) eq(k, bound ? 0 : undefined, sut.claims[k]);
        eq(
          "authMethod",
          PROVENANCE_CLAIM[asStr(model.provenance, "provenance")],
          sut.claims.authMethod,
        );
        outcomes[sut.outcome] = (outcomes[sut.outcome] ?? 0) + 1;
        steps++;
      }
    } finally {
      sut.rows.destroy();
    }
  }
  return { steps, outcomes };
}
