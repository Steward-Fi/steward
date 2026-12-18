/**
 * `identity_key_rotation.qnt` -> real identity JWT code. Each model key change
 * is applied the only way today's code allows: by rewriting
 * STEWARD_IDENTITY_JWT_PRIVATE_KEY, _KID, _ALG and _PREVIOUS_PUBLIC_KEYS.
 * After every step `getIdentityJwks` and `getIdentityJwtConfig` must match the
 * model (I1 signing kid published, I4 one signer, I5 no private members), issued
 * tokens come from `signIdentityJwtPayload` and verification uses the SDK
 * `createStewardJwtVerifier` with a JWKS cache on the model clock (one tick is
 * 60 s). I2 and I3 are not enforced by code yet (planned keyring, see DRIFT.md):
 * the traces include today's untimed env swaps, where the real verifier must
 * reproduce the model's `unknown_kid` verdicts.
 */

import { setSystemTime } from "bun:test";
import { generateKeyPairSync } from "node:crypto";
import { getIdentityJwks, getIdentityJwtConfig, signIdentityJwtPayload } from "@stwd/auth";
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
] as const;
export type RotationMutant = (typeof ROTATION_MUTANTS)[number];

const TICK_MS = 60_000;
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
] as const;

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
  let steps = 0;
  try {
    for (const trace of traces) {
      // Model-visible env: the signer and the published previous keys.
      let signer = 1;
      let lastDemoted = 1;
      const tokens = new Map<string, string>();
      let fetches = 0;
      let nowMs = BASE_MS;
      setSystemTime(new Date(nowMs));

      const configure = (jwks: Set<number>, privateInput: Set<number>) => {
        const env = mutant === "rotation_sign_previous" ? lastDemoted : signer;
        process.env.STEWARD_IDENTITY_JWT_ALG = "RS256";
        process.env.STEWARD_IDENTITY_JWT_ISSUER = ISSUER;
        process.env.STEWARD_IDENTITY_JWT_AUDIENCE = AUDIENCE;
        process.env.STEWARD_IDENTITY_JWT_PRIVATE_KEY = keyOf(env).pkcs8;
        process.env.STEWARD_IDENTITY_JWT_KID = kidOf(signer);
        // A staged key an operator pasted as a private JWK must be stripped.
        const previous = [...jwks]
          .filter((k) => k !== signer)
          .map((k) =>
            privateInput.has(k)
              ? { ...keyOf(k).jwk, kid: kidOf(k) }
              : { kid: kidOf(k), pem: keyOf(k).spki },
          );
        if (previous.length > 0 && mutant !== "rotation_drop_previous")
          process.env.STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS = JSON.stringify(previous);
        else delete process.env.STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS;
      };

      // The published document, with each mutant's regression at the seam.
      const publish = async (): Promise<{ keys: Record<string, unknown>[] }> => {
        const doc = (await getIdentityJwks()) as { keys: Record<string, unknown>[] };
        if (mutant === "rotation_drop_active") return { keys: doc.keys.slice(1) };
        if (mutant === "rotation_publish_private")
          return { keys: doc.keys.map((k, i) => (i === 0 ? { ...keyOf(signer).jwk, ...k } : k)) };
        return doc;
      };

      const verifierFor = (): StewardJwtVerifier =>
        createStewardJwtVerifier({
          algorithm: "RS256",
          issuer: ISSUER,
          audience: AUDIENCE,
          jwksUrl: JWKS_URL,
          jwksCacheTtlMs: 2 * TICK_MS,
          jwksRefetchCooldownMs: TICK_MS,
          clockSkewSeconds: 0,
          now: () => nowMs,
          fetch: (async () => {
            fetches++;
            return new Response(JSON.stringify(await publish()), { status: 200 });
          }) as unknown as typeof fetch,
        });
      // One fetch-time record per verifier, observed at the fetch boundary.
      const verifiers = [0, 1].map(() => ({
        v: verifierFor(),
        lastFetch: Number.NEGATIVE_INFINITY,
      }));
      configure(new Set([1]), new Set());

      for (const { index, vars } of trace.states.slice(1)) {
        // `.fail()` witnesses end in an empty state: the step was disabled.
        if (vars.event === undefined) continue;
        const where = `${trace.source}:${String(index)}`;
        const e = asRecord(vars.event, "event");
        const op = asStr(e.op, "op");
        const kid = asInt(e.kid, "kid");
        const ring = asMap(vars.ring, "ring");
        const jwks = new Set([...asSet(vars.jwks, "jwks")].map((k) => asInt(k, "jwks kid")));
        const privateInput = new Set<number>();
        for (const [k, v] of ring)
          if (asRecord(v, "key").privateInput === true) privateInput.add(asInt(k, "ring kid"));
        const clock = asInt(vars.clock, "clock");
        nowMs = BASE_MS + clock * TICK_MS;
        setSystemTime(new Date(nowMs));

        let actual = "ok";
        if (op === "activate" || op === "swap") {
          lastDemoted = signer;
          signer = kid;
        }
        if (op === "stage" || op === "activate" || op === "swap" || op === "retire")
          configure(jwks, privateInput);
        else if (op === "tick") actual = "ok";
        else if (op === "issue") {
          const exp = asInt(e.exp, "exp");
          const token = await signIdentityJwtPayload(
            { sub: "u1", tenant_id: "t1" },
            `${String((exp - clock) * 60)}s`,
            ISSUER,
            AUDIENCE,
          );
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
        } else if (op === "verify") {
          const token = tokens.get(`${String(kid)}:${String(asInt(e.exp, "exp"))}`);
          if (!token) diverge(where, "verify of a token the replay never issued");
          const slot = verifiers[asInt(e.verifier, "verifier")];
          if (!slot) diverge(where, "unknown verifier");
          const before = fetches;
          const fresh = nowMs - slot.lastFetch < 2 * TICK_MS;
          try {
            await slot.v.verify(token);
            actual = "ok";
          } catch (error) {
            if (!(error instanceof StewardTokenVerificationError)) throw error;
            actual = error.code === "token_expired" ? "expired" : error.code;
          }
          const fetched = fetches > before;
          if (fetched) slot.lastFetch = nowMs;
          // A fetch while the cache was still fresh is the refresh-on-miss.
          if (actual === "ok" && fetched && fresh) actual = "ok_refreshed";
          if (fetched !== e.fetched)
            diverge(where, `verifier fetched=${String(fetched)}, model ${String(e.fetched)}`);
        } else diverge(where, `unexpected op ${op}`);
        if (actual !== e.result)
          diverge(where, `${op}/${String(kid)}: ${actual}, model ${String(e.result)}`);
        await assertPublished(where, jwks, asInt(vars.signing, "signing"), keyOf, publish);
        const key = `${op}:${actual}`;
        outcomes[key] = (outcomes[key] ?? 0) + 1;
        if (op === "stage" && privateInput.has(kid))
          outcomes["stage:private_stripped"] = (outcomes["stage:private_stripped"] ?? 0) + 1;
        steps++;
      }
    }
  } finally {
    for (const [k, v] of saved) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    setSystemTime();
  }
  return { steps, outcomes };
}

function publicOf(key: TestKey) {
  return { kty: "RSA", n: String(key.jwk.n), e: String(key.jwk.e), alg: "RS256", use: "sig" };
}

/** I1, I4 and I5 against the live JWKS and config, plus exact kid/material parity. */
async function assertPublished(
  where: string,
  jwks: Set<number>,
  signing: number,
  keyOf: (k: number) => TestKey,
  publish: () => Promise<{ keys: Record<string, unknown>[] }>,
) {
  const doc = await publish();
  const config = await getIdentityJwtConfig(ISSUER);
  if (config?.kid !== kidOf(signing))
    diverge(where, `signing kid ${String(config?.kid)}, model ${kidOf(signing)}`);
  const kids = doc.keys.map((k) => String(k.kid));
  if (!kids.includes(config.kid)) diverge(where, `I1: signing kid ${config.kid} not published`);
  const expected = [...jwks].map(kidOf).sort();
  if (JSON.stringify([...kids].sort()) !== JSON.stringify(expected))
    diverge(where, `published ${kids.join(",")}, model ${expected.join(",")}`);
  for (const k of doc.keys) {
    const leaked = PRIVATE_MEMBERS.filter((m) => m in k);
    if (leaked.length > 0) diverge(where, `I5: ${String(k.kid)} publishes ${leaked.join(",")}`);
    const model = Number(String(k.kid).slice(4));
    if (k.n !== keyOf(model).jwk.n)
      diverge(where, `I4: ${String(k.kid)} publishes other key material`);
  }
}
