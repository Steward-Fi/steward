/**
 * `identity_key_rotation.qnt` -> real identity JWT code, in two modes.
 * Keyring traces (gated `step` and its witnesses) rewrite
 * STEWARD_IDENTITY_JWT_KEYRING from the model ring: the code applies the
 * activation gate (I3) and removes a retiring key itself once its
 * retireNotBefore passes (I2). Legacy traces (`envSwapStep`, `brokenConfigStep`
 * and the ungated counterexamples) rewrite STEWARD_IDENTITY_JWT_PRIVATE_KEY,
 * _KID and _PREVIOUS_PUBLIC_KEYS. After every step `getIdentityJwks` and
 * `getIdentityJwtConfig` must match the model: the published set is exactly
 * {kty, n, e, alg, use, kid} per model key (I1, I4, I5); while the keyset is
 * unpublishable both throw and signing is refused (I6). Probes per step: a
 * scheduled handoff signs iff the model's activation gate is open, a token
 * above the lifetime cap is refused, and an unpublishable keyset refuses to
 * sign. Verification uses the SDK `createStewardJwtVerifier` with a JWKS
 * cache on the model clock (one tick is 450 s, so both TTLs are 900 s).
 */

import { setSystemTime } from "bun:test";
import { generateKeyPairSync } from "node:crypto";
import {
  getIdentityJwks,
  getIdentityJwtConfig,
  IdentityJwtConfigurationError,
  setIdentityRetirementAdmissionForTests,
  signIdentityJwtPayload,
  validateIdentityJwtEnv,
} from "@stwd/auth";
import {
  createStewardJwtVerifier,
  type StewardJwtVerifier,
  StewardTokenVerificationError,
} from "../../../sdk/src/token-verify";
import { asInt, asMap, asRecord, asSet, asStr, type ItfTrace, ReplayDivergence } from "./itf";

export const ROTATION_MUTANTS = [
  "rotation_publish_private",
  "rotation_sign_previous",
  "rotation_drop_active",
  "rotation_drop_previous",
  "rotation_no_kid_dedup",
  "rotation_activate_before_gate",
  "rotation_retire_before_window",
  "rotation_no_ttl_cap",
  "rotation_sign_unpublished",
  "rotation_skip_retire_admission",
  "rotation_skip_predecessor_check",
] as const;
export type RotationMutant = (typeof ROTATION_MUTANTS)[number];

// Two model ticks must cover the real identity and OIDC issuance floor.
const TICK_MS = 450_000;
const GATE_TICKS = 2;
const MAX_TTL_SECONDS = 2 * (TICK_MS / 1000);
const BASE_MS = Date.UTC(2026, 0, 1);
const ISSUER = "https://issuer.rotation.test";
const AUDIENCE = "rotation-replay";
const JWKS_URL = "https://issuer.rotation.test/.well-known/jwks.json";
const PRIVATE_MEMBERS = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];
const ENV_KEYS = [
  "STEWARD_IDENTITY_JWT_PRIVATE_KEY",
  "STEWARD_IDENTITY_JWT_KID",
  "STEWARD_IDENTITY_JWT_ALG",
  "STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS",
  "STEWARD_IDENTITY_JWT_ISSUER",
  "STEWARD_IDENTITY_JWT_AUDIENCE",
  "STEWARD_IDENTITY_JWT_KEYRING",
  "STEWARD_IDENTITY_JWT_GATE_TTL",
  "STEWARD_IDENTITY_JWT_MAX_TOKEN_TTL",
] as const;
/** Witnesses of the gated relation; every other witness is the legacy env path. */
const KEYRING_WITNESSES = [
  "rotationReachableTest",
  "secondRotationReachableTest",
  "activateGateRejectTest",
  "retireGateRejectTest",
  "retireAfterWindowReachableTest",
  "privateInputRejectTest",
];
/** Keyring traces: tagged gated MBT traces and the gated witnesses. */
export const isKeyringTrace = (source: string) =>
  source.startsWith("keyring:") || KEYRING_WITNESSES.some((w) => source.startsWith(`${w}_`));
const iso = (tick: number) => new Date(BASE_MS + tick * TICK_MS).toISOString();
type ModelKey = { phase: string; publishedAt: number; activatedAt: number; retiredAt: number };

interface TestKey {
  readonly pkcs8: string;
  readonly spki: string;
  readonly jwk: Record<string, unknown>;
}

// Generated per run; never persisted.
function generateKey(): TestKey {
  const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  return {
    pkcs8: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    spki: publicKey.export({ type: "spki", format: "pem" }).toString(),
    jwk: privateKey.export({ format: "jwk" }) as Record<string, unknown>,
  };
}

const kidOf = (k: number) => `rot-${String(k)}`;
const BROKEN_PREVIOUS = "[not json";
const asKeys = async () => (await getIdentityJwks()) as { keys: Record<string, unknown>[] };

/** The exact public projection jwt.ts publishes for an RSA key. */
function projection(key: TestKey, kid: string) {
  return { alg: "RS256", e: String(key.jwk.e), kid, kty: "RSA", n: String(key.jwk.n), use: "sig" };
}

function sameJwk(actual: Record<string, unknown>, expected: Record<string, string>) {
  const sorted = (o: Record<string, unknown>) =>
    JSON.stringify(Object.fromEntries(Object.entries(o).sort(([a], [b]) => a.localeCompare(b))));
  return sorted(actual) === sorted(expected);
}

/**
 * Mutant seam: publish without the kid dedup by asking the real code for the
 * active key and for each previous entry alone (under a probe kid).
 */
async function jwksWithoutDedup() {
  if (process.env.STEWARD_IDENTITY_JWT_KEYRING) return asKeys();
  const previous = process.env.STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS;
  const kid = process.env.STEWARD_IDENTITY_JWT_KID;
  const keys: Record<string, unknown>[] = [];
  try {
    delete process.env.STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS;
    keys.push(...(await asKeys()).keys);
    process.env.STEWARD_IDENTITY_JWT_KID = "__probe";
    for (const entry of previous ? (JSON.parse(previous) as unknown[]) : []) {
      process.env.STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS = JSON.stringify([entry]);
      keys.push(...(await asKeys()).keys.slice(1));
    }
  } finally {
    process.env.STEWARD_IDENTITY_JWT_KID = kid;
    if (previous === undefined) delete process.env.STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS;
    else process.env.STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS = previous;
  }
  return { keys };
}

/**
 * Deterministic duplicate-kid probes outside the model traces: an active kid
 * reused by a previous entry, and two previous entries sharing a kid. The
 * first key with a kid wins, so the active key is never shadowed.
 */
async function probeKidDedup(
  keyOf: (k: number) => TestKey,
  publish: () => Promise<{ keys: Record<string, unknown>[] }>,
  outcomes: Record<string, number>,
) {
  delete process.env.STEWARD_IDENTITY_JWT_KEYRING;
  process.env.STEWARD_IDENTITY_JWT_PRIVATE_KEY = keyOf(1).pkcs8;
  process.env.STEWARD_IDENTITY_JWT_KID = kidOf(1);
  const cases = [
    { name: "dedup:active_first", prev: [2], kids: [1], want: [projection(keyOf(1), kidOf(1))] },
    {
      name: "dedup:previous_first",
      prev: [2, 3],
      kids: [2, 2],
      want: [projection(keyOf(1), kidOf(1)), projection(keyOf(2), kidOf(2))],
    },
  ];
  for (const c of cases) {
    process.env.STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS = JSON.stringify(
      c.prev.map((k, i) => ({ kid: kidOf(c.kids[i] ?? 0), pem: keyOf(k).spki })),
    );
    const got = (await publish()).keys;
    if (got.length !== c.want.length || c.want.some((w, i) => !sameJwk(got[i] ?? {}, w)))
      diverge(
        c.name,
        `published ${JSON.stringify(got.map((k) => [k.kid, String(k.n).slice(0, 8)]))}`,
      );
    outcomes[c.name] = (outcomes[c.name] ?? 0) + 1;
  }
}

/** The keyring an operator writes for the model ring; the code applies the gates itself. */
function keyringFor(
  ring: Map<number, ModelKey>,
  signing: number,
  privateInput: Set<number>,
  keyOf: (k: number) => TestKey,
  opts: {
    handoff?: { k: number; at: number };
    backdate?: number;
    retireMs?: Map<number, number>;
    omit?: ReadonlySet<number>;
  } = {},
) {
  const entries = [];
  for (const [k, key] of ring) {
    if (key.phase === "unused" || opts.omit?.has(k)) continue;
    const published = iso(key.publishedAt - (opts.backdate ?? 0));
    const base = { kid: kidOf(k), alg: "RS256", publishedAt: published };
    const privateKey = privateInput.has(k) ? { ...keyOf(k).jwk, kid: kidOf(k) } : keyOf(k).pkcs8;
    if (k === signing)
      entries.push({
        ...base,
        state: "active",
        privateKey,
        activateNotBefore: iso(key.activatedAt),
      });
    else if (key.phase === "next")
      entries.push({
        ...base,
        state: "next",
        privateKey,
        ...(k === opts.handoff?.k ? { activateNotBefore: iso(opts.handoff.at) } : {}),
      });
    // Removed keys stay in the env: the code must drop them after retireNotBefore.
    else
      entries.push({
        ...base,
        state: "retiring",
        publicJwk: { ...publicOf(keyOf(k)), kid: kidOf(k) },
        // Demoted at its successor's activation: the last instant it could sign.
        supersededAt: iso(key.retiredAt),
        retireNotBefore: new Date(opts.retireMs?.get(k) ?? retireFloorMs(key)).toISOString(),
      });
  }
  return JSON.stringify(entries);
}

/** supersededAt + max token TTL + gate TTL, in ms (2 ticks each). */
const retireFloorMs = (key: ModelKey) => BASE_MS + (key.retiredAt + 2 * GATE_TICKS) * TICK_MS;

const isConfigError = (error: unknown, pattern = /./) =>
  error instanceof IdentityJwtConfigurationError && pattern.test(error.message);

function diverge(where: string, detail: string): never {
  throw new ReplayDivergence(`[identity_key_rotation] divergence ${where}: ${detail}`);
}

export async function replayIdentityKeyRotation(
  traces: readonly ItfTrace[],
  mutant: RotationMutant | "none",
) {
  const keys = new Map([1, 2, 3].map((k) => [k, generateKey()]));
  const keyOf = (k: number) => keys.get(k) ?? diverge("keys", `unknown model key ${String(k)}`);
  const saved = new Map(ENV_KEYS.map((k) => [k, process.env[k]]));
  const outcomes: Record<string, number> = {};
  const count = (key: string) => {
    outcomes[key] = (outcomes[key] ?? 0) + 1;
  };
  let steps = 0;
  try {
    // Mutant: the production retirement-window admission check is disabled.
    // Mutants: a production retirement admission check is disabled (NODE_ENV=test only).
    setIdentityRetirementAdmissionForTests(
      mutant === "rotation_skip_retire_admission"
        ? "skip"
        : mutant === "rotation_skip_predecessor_check"
          ? "skip_predecessor"
          : "enforce",
    );
    process.env.STEWARD_IDENTITY_JWT_ALG = "RS256";
    process.env.STEWARD_IDENTITY_JWT_ISSUER = ISSUER;
    process.env.STEWARD_IDENTITY_JWT_AUDIENCE = AUDIENCE;
    process.env.STEWARD_IDENTITY_JWT_GATE_TTL = `${String((GATE_TICKS * TICK_MS) / 1000)}s`;
    process.env.STEWARD_IDENTITY_JWT_MAX_TOKEN_TTL = `${String(MAX_TTL_SECONDS)}s`;
    for (const trace of traces) {
      const keyring = isKeyringTrace(trace.source);
      // Model-visible env: the signer and the published previous keys.
      let signer = 1;
      let lastDemoted = 1;
      let available = true;
      const tokens = new Map<string, string>();
      let fetches = 0;
      let nowMs = BASE_MS;
      setSystemTime(new Date(nowMs));

      const setLegacy = (jwks: Set<number>, privateInput: Set<number>) => {
        delete process.env.STEWARD_IDENTITY_JWT_KEYRING;
        process.env.STEWARD_IDENTITY_JWT_PRIVATE_KEY = keyOf(signer).pkcs8;
        process.env.STEWARD_IDENTITY_JWT_KID = kidOf(signer);
        // A staged key an operator pasted as a private JWK must be stripped.
        const previous = [...jwks]
          .filter((k) => k !== signer)
          .map((k) =>
            privateInput.has(k)
              ? { ...keyOf(k).jwk, kid: kidOf(k) }
              : { kid: kidOf(k), pem: keyOf(k).spki },
          );
        if (!available) process.env.STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS = BROKEN_PREVIOUS;
        else if (previous.length > 0 && mutant !== "rotation_drop_previous")
          process.env.STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS = JSON.stringify(previous);
        else delete process.env.STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS;
      };
      const setKeyring = (
        ring: Map<number, ModelKey>,
        privateInput: Set<number>,
        handoff?: { k: number; at: number },
        retireMs?: Map<number, number>,
        omit?: ReadonlySet<number>,
      ) => {
        for (const k of ["PRIVATE_KEY", "KID", "PREVIOUS_PUBLIC_KEYS"])
          delete process.env[`STEWARD_IDENTITY_JWT_${k}`];
        // Mutant: the activation gate is skipped (keys count as published a gate earlier).
        const backdate = mutant === "rotation_activate_before_gate" ? GATE_TICKS : 0;
        process.env.STEWARD_IDENTITY_JWT_KEYRING = keyringFor(ring, signer, privateInput, keyOf, {
          handoff,
          backdate,
          retireMs,
          omit,
        });
      };

      // The published document, with each mutant's regression at the seam.
      const publish = async (): Promise<{ keys: Record<string, unknown>[] }> => {
        const doc = mutant === "rotation_no_kid_dedup" ? await jwksWithoutDedup() : await asKeys();
        if (mutant === "rotation_drop_active") return { keys: doc.keys.slice(1) };
        if (mutant === "rotation_publish_private")
          return { keys: doc.keys.map((k, i) => (i === 0 ? { ...keyOf(signer).jwk, ...k } : k)) };
        if (mutant === "rotation_retire_before_window" && keyring) {
          // Mutant: retiring keys leave one token TTL early (window without maxTokenTtl).
          const early = new Set(
            [...ringNow]
              .filter(
                ([, key]) => key.retiredAt !== NEVER && clockNow >= key.retiredAt + GATE_TICKS,
              )
              .map(([k]) => kidOf(k)),
          );
          return { keys: doc.keys.filter((k) => !early.has(String(k.kid))) };
        }
        return doc;
      };
      let ringNow = new Map<number, ModelKey>();
      let clockNow = 0;

      const verifierFor = (): StewardJwtVerifier =>
        createStewardJwtVerifier({
          algorithm: "RS256",
          issuer: ISSUER,
          audience: AUDIENCE,
          jwksUrl: JWKS_URL,
          jwksCacheTtlMs: GATE_TICKS * TICK_MS,
          jwksRefetchCooldownMs: TICK_MS,
          clockSkewSeconds: 0,
          now: () => nowMs,
          fetch: (async () => {
            fetches++;
            try {
              return new Response(JSON.stringify(await publish()), { status: 200 });
            } catch {
              // Discovery answers 503 when the configured keyset cannot be published.
              return new Response("{}", { status: 503 });
            }
          }) as unknown as typeof fetch,
        });
      // One fetch-time record per verifier, observed at the fetch boundary.
      const verifiers = [0, 1].map(() => ({
        v: verifierFor(),
        lastFetch: Number.NEGATIVE_INFINITY,
      }));
      setLegacy(new Set([1]), new Set());
      if (trace === traces[0]) {
        await probeKidDedup(keyOf, publish, outcomes);
        setLegacy(new Set([1]), new Set());
      }
      if (keyring) {
        ringNow = readRing(trace.states[0]?.vars.ring);
        setKeyring(ringNow, new Set());
      }

      const sign = (lifetimeSeconds: number, probe = false) => {
        // Mutant: the signer reads only the private key, as before the keyring.
        const previous = process.env.STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS;
        if (mutant === "rotation_sign_unpublished" && !available)
          delete process.env.STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS;
        // Mutant: no lifetime cap on the over-cap probe.
        if (mutant === "rotation_no_ttl_cap" && probe)
          process.env.STEWARD_IDENTITY_JWT_MAX_TOKEN_TTL = "1d";
        return signIdentityJwtPayload(
          { sub: "u1", tenant_id: "t1" },
          `${String(lifetimeSeconds)}s`,
          ISSUER,
          AUDIENCE,
        ).finally(() => {
          if (previous !== undefined)
            process.env.STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS = previous;
          process.env.STEWARD_IDENTITY_JWT_MAX_TOKEN_TTL = `${String(MAX_TTL_SECONDS)}s`;
        });
      };

      /**
       * Admission against the real keyring parser: each superseded key one ms
       * short of its own floor is refused, including when an older key retires
       * later (the predecessor is not the latest retirement); at the floor it
       * is accepted.
       */
      const probeRetireAdmission = async (
        where: string,
        ring: Map<number, ModelKey>,
        privateInput: Set<number>,
      ) => {
        const demoted = [...ring].filter(
          ([, key]) => key.phase === "retiring" || key.phase === "removed",
        );
        for (const [k, key] of demoted) {
          const late = Math.max(...demoted.map(([, other]) => retireFloorMs(other))) + TICK_MS;
          const short = new Map(demoted.map(([o]) => [o, o === k ? retireFloorMs(key) - 1 : late]));
          setKeyring(ring, privateInput, undefined, short);
          const refused = await validateIdentityJwtEnv().then(
            () => false,
            (e: unknown) => isConfigError(e, /retireNotBefore/),
          );
          if (!refused) diverge(where, `${kidOf(k)} admitted one ms before its retirement floor`);
          count(demoted.length > 1 ? "probe:retire_short_older_later" : "probe:retire_short");
          setKeyring(
            ring,
            privateInput,
            undefined,
            new Map(demoted.map(([o]) => [o, o === k ? retireFloorMs(key) : late])),
          );
          await validateIdentityJwtEnv().catch((e: unknown) =>
            diverge(where, `${kidOf(k)} refused at its floor: ${String(e)}`),
          );
        }
        // Cleanup of the handoff predecessor: omitting every key superseded at the
        // handoff is refused one ms before their floor and accepted from it, while
        // an older key with a later deadline stays listed (judged per clock sample).
        // Two activations in one tick give several claimants; all are omitted, and
        // omitting only some is admitted because one claimant suffices.
        const handoffAt = ring.get(signer)?.activatedAt;
        const claimants = demoted.filter(([, key]) => key.retiredAt === handoffAt);
        const older = demoted.filter(([, key]) => key.retiredAt !== handoffAt);
        const first = claimants[0];
        if (first && older.length > 0) {
          const floor = retireFloorMs(first[1]);
          const late = new Map(older.map(([o]) => [o, floor + TICK_MS]));
          const omitted = new Set(claimants.map(([k]) => k));
          setKeyring(ring, privateInput, undefined, late, omitted);
          for (const [at, ok] of [
            [floor - 1, false],
            [floor, true],
          ] as const) {
            const admitted = await validateIdentityJwtEnv(at).then(
              () => true,
              (e: unknown) => (isConfigError(e, /predecessor/) ? false : diverge(where, String(e))),
            );
            if (admitted !== ok)
              diverge(
                where,
                `omitting ${[...omitted].map(kidOf).join(",")} at floor${ok ? "" : " - 1 ms"}: admitted=${String(admitted)}`,
              );
          }
          if (claimants.length > 1) {
            // Keeping any one claimant satisfies the handoff before the floor.
            setKeyring(ring, privateInput, undefined, late, new Set([first[0]]));
            await validateIdentityJwtEnv(floor - 1).catch((e: unknown) =>
              diverge(where, `one remaining handoff claimant refused: ${String(e)}`),
            );
            count("probe:predecessor_multi_claimant");
          }
          count("probe:predecessor_cleanup");
        }
        setKeyring(ring, privateInput);
      };

      for (const { index, vars } of trace.states.slice(1)) {
        // `.fail()` witnesses end in an empty state: the step was disabled.
        if (vars.event === undefined) continue;
        const where = `${trace.source}:${String(index)}`;
        const e = asRecord(vars.event, "event");
        const op = asStr(e.op, "op");
        const kid = asInt(e.kid, "kid");
        const ring = readRing(vars.ring);
        const jwks = new Set([...asSet(vars.jwks, "jwks")].map((k) => asInt(k, "jwks kid")));
        const privateInput = new Set<number>();
        for (const [k, v] of asMap(vars.ring, "ring"))
          if (asRecord(v, "key").privateInput === true) privateInput.add(asInt(k, "ring kid"));
        const clock = asInt(vars.clock, "clock");
        nowMs = BASE_MS + clock * TICK_MS;
        setSystemTime(new Date(nowMs));
        clockNow = clock;

        let actual = "ok";
        if (op === "activate" || op === "swap") {
          lastDemoted = signer;
          signer = kid;
        }
        const modelAvailable = vars.available === true;
        for (const k of jwks) {
          const members = [...asSet(asMap(vars.doc, "doc").get(k), "doc members")];
          if (members.join() !== "n")
            diverge(where, `trace publishes ${members.join()} for ${kidOf(k)}`);
        }
        const rewrite = ["stage", "activate", "swap", "retire", "breakConfig", "repairConfig"];
        if (op === "breakConfig" || op === "repairConfig") available = op === "repairConfig";
        if (rewrite.includes(op)) {
          if (!keyring) setLegacy(jwks, privateInput);
          else if (op === "stage" || op === "activate") setKeyring(ring, privateInput);
          else diverge(where, `${op} is not a keyring operation`);
        } else if (op === "tick") {
          // The keyring env is unchanged: the code drops retiring keys on the clock.
          for (const [k, key] of ring)
            if (key.phase === "removed" && ringNow.get(k)?.phase === "retiring")
              count("tick:auto_removed");
        } else if (op === "issue") {
          const exp = asInt(e.exp, "exp");
          // Mutant: the previous key's material signs; restored before parity checks.
          if (mutant === "rotation_sign_previous" && !keyring)
            process.env.STEWARD_IDENTITY_JWT_PRIVATE_KEY = keyOf(lastDemoted).pkcs8;
          const token = await sign(((exp - clock) * TICK_MS) / 1000)
            .catch((error: unknown) => diverge(where, `issue refused: ${String(error)}`))
            .finally(() => {
              if (!keyring) process.env.STEWARD_IDENTITY_JWT_PRIVATE_KEY = keyOf(signer).pkcs8;
            });
          const header = JSON.parse(Buffer.from(token.split(".")[0] ?? "", "base64url").toString());
          if (header.kid !== kidOf(kid))
            diverge(where, `issued kid ${String(header.kid)}, model ${kidOf(kid)}`);
          // I4: only the active key's private material signs.
          const only = createStewardJwtVerifier({
            algorithm: "RS256",
            issuer: ISSUER,
            audience: AUDIENCE,
            jwks: { keys: [{ ...publicOf(keyOf(kid)), kid: kidOf(kid) }] },
            now: () => nowMs,
          });
          const own = await only.verifyResult(token);
          if (!own.ok) diverge(where, `token not signed by the active key: ${own.code}`);
          tokens.set(`${String(kid)}:${String(exp)}`, token);
          // Lifetime cap: one second over maxTokenTtl is refused before signing.
          const over = await sign(MAX_TTL_SECONDS + 1, true).then(
            () => false,
            (error: unknown) => isConfigError(error, /lifetime/),
          );
          if (!over) diverge(where, "a token above the lifetime cap was signed");
          count("probe:ttl_capped");
        } else if (op === "verify") {
          const token = tokens.get(`${String(kid)}:${String(asInt(e.exp, "exp"))}`);
          if (!token) diverge(where, "verify of a token the replay never issued");
          const slot = verifiers[asInt(e.verifier, "verifier")];
          if (!slot) diverge(where, "unknown verifier");
          const before = fetches;
          const fresh = nowMs - slot.lastFetch < GATE_TICKS * TICK_MS;
          try {
            await slot.v.verify(token);
            actual = "ok";
          } catch (error) {
            if (!(error instanceof StewardTokenVerificationError)) throw error;
            actual = error.code === "token_expired" ? "expired" : error.code;
          }
          const fetched = fetches > before;
          if (fetched) slot.lastFetch = actual === "jwks_unavailable" ? -Infinity : nowMs;
          // A fetch while the cache was still fresh is the refresh-on-miss.
          if (actual === "ok" && fetched && fresh) actual = "ok_refreshed";
          if (fetched !== e.fetched)
            diverge(where, `verifier fetched=${String(fetched)}, model ${String(e.fetched)}`);
        } else diverge(where, `unexpected op ${op}`);
        if (actual !== e.result)
          diverge(where, `${op}/${String(kid)}: ${actual}, model ${String(e.result)}`);
        if (modelAvailable !== available) diverge(where, "availability out of step with the model");
        const signing = asInt(vars.signing, "signing");
        await assertPublished(where, jwks, signing, keyOf, publish, available);
        if (!available) {
          // I6: an unpublishable keyset never signs.
          const refused = await sign(TICK_MS / 1000, true).then(() => false, isConfigError);
          if (!refused) diverge(where, "signed while the keyset cannot be published");
          count("probe:refused_unpublished");
        }
        if (keyring) {
          // I3: scheduling each staged key's handoff for now signs with it iff the gate is open.
          for (const [k, key] of ring) {
            if (key.phase !== "next") continue;
            setKeyring(ring, privateInput, { k, at: clock });
            const open = clock >= key.publishedAt + GATE_TICKS;
            const got = (await getIdentityJwtConfig(ISSUER))?.kid;
            if (got !== kidOf(open ? k : signing))
              diverge(
                where,
                `handoff to ${kidOf(k)} signs with ${String(got)}, gate open=${String(open)}`,
              );
            count(open ? "probe:gate_open" : "probe:gate_closed");
          }
          setKeyring(ring, privateInput);
          await probeRetireAdmission(where, ring, privateInput);
        }
        ringNow = ring;
        count(`${op}:${actual}`);
        if (op === "stage" && privateInput.has(kid)) count("stage:private_stripped");
        if (keyring) count(`keyring:${op}`);
        steps++;
      }
    }
  } finally {
    for (const [k, v] of saved) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    setIdentityRetirementAdmissionForTests("enforce");
    setSystemTime();
  }
  return { steps, outcomes };
}

const NEVER = -100;

function readRing(value: Parameters<typeof asMap>[0]): Map<number, ModelKey> {
  const ring = new Map<number, ModelKey>();
  for (const [k, v] of asMap(value, "ring")) {
    const key = asRecord(v, "key");
    ring.set(asInt(k, "ring kid"), {
      phase: asStr(key.phase, "phase"),
      publishedAt: asInt(key.publishedAt, "publishedAt"),
      activatedAt: asInt(key.activatedAt, "activatedAt"),
      retiredAt: asInt(key.retiredAt, "retiredAt"),
    });
  }
  return ring;
}

function publicOf(key: TestKey) {
  return { kty: "RSA", n: String(key.jwk.n), e: String(key.jwk.e), alg: "RS256", use: "sig" };
}

/** I1, I4, I5 and I6 against the live JWKS and config: exact public projection per model key. */
async function assertPublished(
  where: string,
  jwks: Set<number>,
  signing: number,
  keyOf: (k: number) => TestKey,
  publish: () => Promise<{ keys: Record<string, unknown>[] }>,
  available: boolean,
) {
  if (!available) {
    // An unpublishable keyset fails JWKS and the signer config alike (503).
    const failed = await Promise.all([
      publish().then(() => false, isConfigError),
      getIdentityJwtConfig(ISSUER).then(() => false, isConfigError),
    ]);
    if (failed.includes(false)) diverge(where, "broken previous-keys list still published");
    return;
  }
  const config = await getIdentityJwtConfig(ISSUER);
  if (config?.kid !== kidOf(signing))
    diverge(where, `signing kid ${String(config?.kid)}, model ${kidOf(signing)}`);
  const doc = await publish();
  const kids = doc.keys.map((k) => String(k.kid));
  if (!kids.includes(config.kid)) diverge(where, `I1: signing kid ${config.kid} not published`);
  const expected = [...jwks].map(kidOf).sort();
  if (JSON.stringify([...kids].sort()) !== JSON.stringify(expected))
    diverge(where, `published ${kids.join(",")}, model ${expected.join(",")}`);
  for (const k of doc.keys) {
    const leaked = PRIVATE_MEMBERS.filter((m) => m in k);
    if (leaked.length > 0) diverge(where, `I5: ${String(k.kid)} publishes ${leaked.join(",")}`);
    const model = Number(String(k.kid).slice(4));
    if (!sameJwk(k, projection(keyOf(model), kidOf(model))))
      diverge(where, `I4: ${String(k.kid)} is not the exact public projection of its key`);
  }
}
