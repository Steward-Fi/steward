import { afterEach, beforeAll, describe, expect, it, setSystemTime } from "bun:test";
import { generateKeyPairSync } from "node:crypto";
import {
  decodeJwt,
  decodeProtectedHeader,
  exportJWK,
  exportPKCS8,
  exportSPKI,
  generateKeyPair,
  type JWK,
} from "jose";

import {
  createJwtRuntimeAuthority,
  DEFAULT_IDENTITY_JWT_GATE_TTL_SECONDS,
  getIdentityJwks,
  getIdentityJwtConfig,
  getIdentityJwtGateTtlSeconds,
  IDENTITY_JWKS_MAX_AGE_SECONDS,
  IdentityJwtConfigurationError,
  type JwtRuntimeEnvironment,
  setIdentityRetirementAdmissionForTests,
  signIdentityJwtPayload,
  validateIdentityJwtEnv,
  withJwtRuntimeAuthority,
} from "../jwt";

const T0 = Date.UTC(2027, 0, 1);
const GATE_MS = 300_000;
const TTL_MS = 900_000;
const iso = (ms: number) => new Date(ms).toISOString();

type Pair = { pkcs8: string; spki: string; publicJwk: JWK; privateJwk: JWK };
const keys: Record<"a" | "b" | "c" | "e", Pair> = {} as never;

async function pair(alg: "RS256" | "ES256"): Promise<Pair> {
  const { privateKey, publicKey } = await generateKeyPair(alg, { extractable: true });
  return {
    pkcs8: await exportPKCS8(privateKey),
    spki: await exportSPKI(publicKey),
    publicJwk: await exportJWK(publicKey),
    privateJwk: await exportJWK(privateKey),
  };
}

let weak: Pair;

beforeAll(async () => {
  // 2047-bit modulus: the base64url length alone (342 chars) does not reveal it.
  const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2047 });
  weak = {
    pkcs8: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    spki: publicKey.export({ type: "spki", format: "pem" }).toString(),
    publicJwk: publicKey.export({ format: "jwk" }) as JWK,
    privateJwk: privateKey.export({ format: "jwk" }) as JWK,
  };
  keys.a = await pair("RS256");
  keys.b = await pair("RS256");
  keys.c = await pair("RS256");
  keys.e = await pair("ES256");
});

afterEach(() => setSystemTime());

function env(ring: unknown[], extra: Partial<JwtRuntimeEnvironment> = {}): JwtRuntimeEnvironment {
  return {
    NODE_ENV: "test",
    STEWARD_JWT_SECRET: "keyring-test-secret-at-least-thirty-two-chars",
    STEWARD_IDENTITY_JWT_ISSUER: "https://issuer.example.test",
    STEWARD_IDENTITY_JWT_GATE_TTL: "300s",
    STEWARD_IDENTITY_JWT_KEYRING: JSON.stringify(ring),
    ...extra,
  };
}

/** Run `fn` at wall-clock `ms` under an immutable authority built from `e`. */
async function at<T>(ms: number, e: JwtRuntimeEnvironment, fn: () => Promise<T>): Promise<T> {
  setSystemTime(new Date(ms));
  return withJwtRuntimeAuthority(createJwtRuntimeAuthority(e), fn);
}

const kids = async () => (await getIdentityJwks()).keys.map((k) => k.kid);
const signedKid = async () => decodeProtectedHeader(await signIdentityJwtPayload({ sub: "u" })).kid;
const active = (kid: string, k: Pair, publishedAt: number, extra: object = {}) => ({
  kid,
  alg: "RS256",
  state: "active",
  privateKey: k.pkcs8,
  publishedAt: iso(publishedAt),
  ...extra,
});

describe("identity keyring gates", () => {
  it("defaults the gate to the slowest cache: published max-age vs the SDK maximum", () => {
    expect(IDENTITY_JWKS_MAX_AGE_SECONDS).toBe(300);
    expect(DEFAULT_IDENTITY_JWT_GATE_TTL_SECONDS).toBe(24 * 60 * 60);
    const { STEWARD_IDENTITY_JWT_GATE_TTL: _, ...rest } = env([]);
    withJwtRuntimeAuthority(createJwtRuntimeAuthority(rest), () =>
      expect(getIdentityJwtGateTtlSeconds()).toBe(86_400),
    );
    for (const bad of ["299s", "8d", "soon"]) {
      expect(() =>
        withJwtRuntimeAuthority(
          createJwtRuntimeAuthority(env([], { STEWARD_IDENTITY_JWT_GATE_TTL: bad })),
          getIdentityJwtGateTtlSeconds,
        ),
      ).toThrow(IdentityJwtConfigurationError);
    }
  });

  it("publishes a fresh active key but signs only once publishedAt + gate has passed (I3)", async () => {
    const e = env([active("a", keys.a, T0)]);
    await at(T0 + GATE_MS - 1, e, async () => {
      expect(await kids()).toEqual(["a"]);
      await expect(signedKid()).rejects.toBeInstanceOf(IdentityJwtConfigurationError);
      await expect(getIdentityJwtConfig()).rejects.toBeInstanceOf(IdentityJwtConfigurationError);
      // A valid keyring still starts: it publishes and refuses to sign until the gate.
      await validateIdentityJwtEnv();
    });
    await at(T0 + GATE_MS, e, async () => {
      expect(await signedKid()).toBe("a");
      await validateIdentityJwtEnv();
    });
  });

  it("hands off to the next key at activateNotBefore, never before its gate (I3, I4)", async () => {
    const handoff = T0 + 2 * GATE_MS;
    const ring = (activateNotBefore: number) =>
      env([
        active("a", keys.a, T0 - GATE_MS),
        {
          kid: "b",
          alg: "RS256",
          state: "next",
          privateKey: keys.b.privateJwk,
          publishedAt: iso(T0),
          activateNotBefore: iso(activateNotBefore),
        },
      ]);
    for (const [ms, kid] of [
      [T0, "a"],
      [handoff - 1, "a"],
      [handoff, "b"],
    ] as const) {
      await at(ms, ring(handoff), async () => {
        expect(await signedKid()).toBe(kid);
        expect((await kids()).sort()).toEqual(["a", "b"]);
      });
    }
    // An activateNotBefore inside the gate is held back to publishedAt + gate.
    await at(T0 + GATE_MS - 1, ring(T0), async () => expect(await signedKid()).toBe("a"));
    await at(T0 + GATE_MS, ring(T0), async () => expect(await signedKid()).toBe("b"));
    // A staged next key without a handoff never signs.
    const staged = env([
      active("a", keys.a, T0 - GATE_MS),
      { kid: "b", alg: "RS256", state: "next", privateKey: keys.b.pkcs8, publishedAt: iso(T0) },
    ]);
    await at(T0 + 100 * GATE_MS, staged, async () => expect(await signedKid()).toBe("a"));
  });

  it("keeps a retiring key published until retireNotBefore, then drops it (I2)", async () => {
    const handoff = T0;
    const retire = handoff + TTL_MS + GATE_MS;
    const e = env([
      active("b", keys.b, T0 - GATE_MS, { activateNotBefore: iso(handoff) }),
      {
        kid: "a",
        alg: "RS256",
        state: "retiring",
        publicJwk: keys.a.publicJwk,
        supersededAt: iso(handoff),
        retireNotBefore: iso(retire),
        publishedAt: iso(T0 - 10 * GATE_MS),
      },
    ]);
    await at(retire - 1, e, async () => {
      expect(await kids()).toEqual(["b", "a"]);
      const published = (await getIdentityJwks()).keys[1] as Record<string, unknown>;
      expect(published).toEqual({ ...keys.a.publicJwk, kid: "a", alg: "RS256", use: "sig" });
    });
    await at(retire, e, async () => {
      expect(await kids()).toEqual(["b"]);
      expect(await signedKid()).toBe("b");
    });
  });

  it("rejects a retire window shorter than supersededAt + max token TTL + gate", async () => {
    const ring = (retire: number, ttl = "15m") =>
      env(
        [
          active("b", keys.b, T0 - GATE_MS, { activateNotBefore: iso(T0) }),
          {
            kid: "a",
            alg: "RS256",
            state: "retiring",
            publicJwk: keys.a.publicJwk,
            supersededAt: iso(T0),
            retireNotBefore: iso(retire),
            publishedAt: iso(T0 - 10 * GATE_MS),
          },
        ],
        { STEWARD_IDENTITY_JWT_MAX_TOKEN_TTL: ttl },
      );
    const floor = T0 + TTL_MS + GATE_MS;
    await at(T0, ring(floor - 1), async () => {
      await expect(validateIdentityJwtEnv()).rejects.toThrow(/retireNotBefore/);
      await expect(signedKid()).rejects.toThrow(/retireNotBefore/);
      await expect(getIdentityJwks()).rejects.toBeInstanceOf(IdentityJwtConfigurationError);
    });
    await at(T0, ring(floor), () => validateIdentityJwtEnv());
    // A longer token cap lengthens the required window by the same amount.
    await at(T0, ring(floor + 59_999, "16m"), async () => {
      await expect(validateIdentityJwtEnv()).rejects.toThrow(/retireNotBefore/);
    });
    await at(T0, ring(floor + 60_000, "16m"), () => validateIdentityJwtEnv());
  });

  it("checks every superseded key against its own demotion, not the latest retirement", async () => {
    // A signed until H; B signed until the handoff H2 to C. B's window is the one at risk.
    const h2 = T0 + 4 * GATE_MS;
    const older = { supersededAt: iso(T0), retireNotBefore: iso(h2 + TTL_MS + GATE_MS + 1) };
    const ring = (b: { supersededAt: string; retireNotBefore: string }) =>
      env([
        active("c", keys.c, T0 - GATE_MS, { activateNotBefore: iso(h2) }),
        {
          kid: "b",
          alg: "RS256",
          state: "retiring",
          publicJwk: keys.b.publicJwk,
          publishedAt: iso(T0 - 2 * GATE_MS),
          ...b,
        },
        {
          kid: "a",
          alg: "RS256",
          state: "retiring",
          publicJwk: keys.a.publicJwk,
          publishedAt: iso(T0 - 9 * GATE_MS),
          ...older,
        },
      ]);
    const floor = h2 + TTL_MS + GATE_MS;
    // The repro: the predecessor retires at the handoff while an older key retires later.
    await at(h2, ring({ supersededAt: iso(h2), retireNotBefore: iso(h2) }), async () => {
      await expect(validateIdentityJwtEnv()).rejects.toThrow(/b retireNotBefore/);
      await expect(getIdentityJwks()).rejects.toBeInstanceOf(IdentityJwtConfigurationError);
      await expect(signedKid()).rejects.toBeInstanceOf(IdentityJwtConfigurationError);
    });
    await at(h2, ring({ supersededAt: iso(h2), retireNotBefore: iso(floor - 1) }), async () => {
      await expect(validateIdentityJwtEnv()).rejects.toThrow(/b retireNotBefore/);
    });
    const good = ring({ supersededAt: iso(h2), retireNotBefore: iso(floor) });
    await at(h2, good, async () => {
      await validateIdentityJwtEnv();
      expect(await kids()).toEqual(["c", "b", "a"]);
      expect(await signedKid()).toBe("c");
    });
    await at(floor - 1, good, async () => expect(await kids()).toEqual(["c", "b", "a"]));
    // B's window closes at its own floor; A, listed with a later deadline, goes 1 ms after.
    await at(floor, good, async () => expect(await kids()).toEqual(["c", "a"]));
    await at(floor + 1, good, async () => expect(await kids()).toEqual(["c"]));
    // Mislabelled predecessor: nobody is superseded at the handoff.
    await at(h2, ring({ supersededAt: iso(h2 - 1), retireNotBefore: iso(floor) }), async () => {
      await expect(validateIdentityJwtEnv()).rejects.toThrow(/predecessor/);
    });
    // A supersededAt after the handoff is impossible.
    await at(h2, ring({ supersededAt: iso(h2 + 1), retireNotBefore: iso(floor + 1) }), async () => {
      await expect(validateIdentityJwtEnv()).rejects.toThrow(/after the active key/);
    });
  });

  it("allows cleaning up the handoff predecessor only from its own retirement floor", async () => {
    // A superseded before B with a later deadline; B superseded by C at H.
    const h = T0 + 4 * GATE_MS;
    const floor = h + TTL_MS + GATE_MS; // H + 1200 s: B's deadline
    const c = active("c", keys.c, T0 - GATE_MS, { activateNotBefore: iso(h) });
    const a = {
      kid: "a",
      alg: "RS256",
      state: "retiring",
      publicJwk: keys.a.publicJwk,
      publishedAt: iso(T0 - 9 * GATE_MS),
      supersededAt: iso(T0),
      retireNotBefore: iso(h + 1_800_000),
    };
    const withoutB = env([c, a]);
    for (const [ms, ok] of [
      [h, false],
      [floor - 1, false],
      [floor, true],
      [floor + 1, true],
    ] as const) {
      await at(ms, withoutB, async () => {
        if (ok) {
          await validateIdentityJwtEnv();
          expect(await kids()).toEqual(["c", "a"]);
          expect(await signedKid()).toBe("c");
        } else {
          await expect(validateIdentityJwtEnv()).rejects.toThrow(/predecessor/);
          await expect(getIdentityJwks()).rejects.toBeInstanceOf(IdentityJwtConfigurationError);
          await expect(signedKid()).rejects.toBeInstanceOf(IdentityJwtConfigurationError);
        }
      });
    }
    // The verdict follows the clock, not the import cache: one process sees both.
    const authority = createJwtRuntimeAuthority(withoutB);
    for (const [ms, ok] of [
      [floor - 1, false],
      [floor, true],
      [floor - 1, false],
    ] as const) {
      setSystemTime(new Date(ms));
      const result = withJwtRuntimeAuthority(authority, () => validateIdentityJwtEnv());
      if (ok) await result;
      else await expect(result).rejects.toThrow(/predecessor/);
    }
    // Explicit samples agree with the wall clock.
    await withJwtRuntimeAuthority(authority, async () => {
      await expect(validateIdentityJwtEnv(floor - 1)).rejects.toThrow(/predecessor/);
      await validateIdentityJwtEnv(floor);
    });
  });

  it("supports cleaning up each superseded key in turn after its own floor", async () => {
    // A -> B at h1, B -> C at h2: each removal is valid only after that key's floor.
    const h1 = T0;
    const h2 = T0 + 2 * GATE_MS;
    const floorA = h1 + TTL_MS + GATE_MS;
    const floorB = h2 + TTL_MS + GATE_MS;
    const retired = (kid: "a" | "b", superseded: number, deadline: number) => ({
      kid,
      alg: "RS256",
      state: "retiring",
      publicJwk: keys[kid].publicJwk,
      publishedAt: iso(T0 - 9 * GATE_MS),
      supersededAt: iso(superseded),
      retireNotBefore: iso(deadline),
    });
    const c = active("c", keys.c, T0 - GATE_MS, { activateNotBefore: iso(h2) });
    const a = retired("a", h1, floorA);
    const b = retired("b", h2, floorB);
    await at(h2, env([c, b, a]), async () => expect(await kids()).toEqual(["c", "b", "a"]));
    // A first: allowed any time (it is not the predecessor), and its window has closed.
    await at(floorA, env([c, b]), async () => expect(await kids()).toEqual(["c", "b"]));
    // Then B: removing it before its floor while A remains is refused; from the floor it is allowed.
    await at(floorB - 1, env([c, a]), async () => {
      await expect(validateIdentityJwtEnv()).rejects.toThrow(/predecessor/);
    });
    await at(floorB, env([c, a]), async () => {
      await validateIdentityJwtEnv();
      // A's own deadline (floorA) passed earlier, so it is no longer published.
      expect(await kids()).toEqual(["c"]);
    });
    await at(floorB, env([c]), async () => {
      await validateIdentityJwtEnv();
      expect(await kids()).toEqual(["c"]);
    });
    // Limitation: a ring with no retiring entries reads as a first issuer and is
    // accepted even before B's floor. The validator cannot tell it from omitted
    // history, so the guarantee rests on the operator listing complete history.
    await at(floorB - 1, env([c]), () => validateIdentityJwtEnv());
  });

  it("selects the signer and stamps iat/exp from one clock sample taken after key resolution", async () => {
    const handoff = T0 + 2 * GATE_MS;
    const e = env([
      active("a", keys.a, T0 - GATE_MS),
      {
        kid: "b",
        alg: "RS256",
        state: "next",
        privateKey: keys.b.pkcs8,
        publishedAt: iso(T0),
        activateNotBefore: iso(handoff),
      },
    ]);
    // The call starts 1 ms before the handoff (keys already cached) and the
    // clock moves past it while the key load is awaited: the clock is read on
    // the first microtask after the call begins.
    const authority = createJwtRuntimeAuthority(e);
    await at(handoff - 1, e, () => signIdentityJwtPayload({ sub: "warm" }));
    const original = Date.now;
    let reads = 0;
    let now = handoff - 1;
    Date.now = () => {
      reads++;
      return now;
    };
    try {
      const pending = withJwtRuntimeAuthority(authority, () =>
        signIdentityJwtPayload({ sub: "u" }, "900s"),
      );
      now = handoff + 1000;
      const token = await pending;
      const { iat, exp } = decodeJwt(token);
      expect(decodeProtectedHeader(token).kid).toBe("b");
      expect(iat).toBe((handoff + 1000) / 1000);
      expect((exp ?? 0) - (iat ?? 0)).toBe(900);
      expect(reads).toBe(1);
    } finally {
      Date.now = original;
    }
  });

  it("caps identity token lifetimes at maxIdentityTokenTtl and fails closed above it", async () => {
    const e = env([active("a", keys.a, T0 - GATE_MS)]);
    await at(T0, e, async () => {
      await expect(signIdentityJwtPayload({ sub: "u" }, "15m")).resolves.toBeString();
      await expect(signIdentityJwtPayload({ sub: "u" }, "901s")).rejects.toThrow(/lifetime/);
      await expect(signIdentityJwtPayload({ sub: "u" }, "-1s")).rejects.toThrow(/lifetime/);
      // Whole seconds only: "0.1s" would stamp exp == iat, "1.5s" is ambiguous.
      for (const fractional of ["0.1s", "1.5s", "899.5s"]) {
        await expect(signIdentityJwtPayload({ sub: "u" }, fractional)).rejects.toThrow(/lifetime/);
      }
      const { iat, exp } = decodeJwt(await signIdentityJwtPayload({ sub: "u" }, "1s"));
      expect((exp ?? 0) - (iat ?? 0)).toBe(1);
    });
    for (const [name, bad] of [
      ["STEWARD_IDENTITY_JWT_MAX_TOKEN_TTL", "900.5s"],
      ["STEWARD_IDENTITY_JWT_GATE_TTL", "300.5s"],
    ] as const) {
      await at(T0, { ...e, [name]: bad }, async () => {
        await expect(signIdentityJwtPayload({ sub: "u" }, "60s")).rejects.toThrow(/whole-second/);
      });
    }
    await at(T0, { ...e, STEWARD_IDENTITY_JWT_MAX_TOKEN_TTL: "16m" }, async () => {
      await expect(signIdentityJwtPayload({ sub: "u" }, "960s")).resolves.toBeString();
      await expect(signIdentityJwtPayload({ sub: "u" }, "961s")).rejects.toThrow(/lifetime/);
    });
  });

  it("rejects a cap below issued identity and OIDC lifetimes at startup", async () => {
    const e = env([active("a", keys.a, T0 - GATE_MS)]);
    await at(T0, { ...e, STEWARD_IDENTITY_JWT_MAX_TOKEN_TTL: "10m" }, async () => {
      await expect(validateIdentityJwtEnv()).rejects.toThrow(/900s/);
    });
    await at(T0, { ...e, STEWARD_IDENTITY_JWT_MAX_TOKEN_TTL: "15m" }, async () => {
      await validateIdentityJwtEnv();
      expect(await signedKid()).toBe("a");
    });
  });

  it("signs ES256 keyring entries given as private JWKs", async () => {
    const e = env([
      {
        kid: "e",
        alg: "ES256",
        state: "active",
        privateKey: keys.e.privateJwk,
        publishedAt: iso(T0),
      },
    ]);
    await at(T0 + GATE_MS, e, async () => {
      const token = await signIdentityJwtPayload({ sub: "u" });
      expect(decodeProtectedHeader(token)).toMatchObject({ alg: "ES256", kid: "e" });
      expect((await getIdentityJwks()).keys).toEqual([
        { ...keys.e.publicJwk, kid: "e", alg: "ES256", use: "sig" },
      ]);
    });
  });
});

describe("identity keyring validation stops signing", () => {
  const ok = () => active("a", keys.a, T0 - GATE_MS);
  const retiring = (kid: string, jwk: JWK) => ({
    kid,
    alg: "RS256",
    state: "retiring",
    publicJwk: jwk,
    publishedAt: iso(T0 - GATE_MS),
    supersededAt: iso(T0 - GATE_MS),
    retireNotBefore: iso(T0 + 10 * TTL_MS),
  });
  const cases: Record<string, () => JwtRuntimeEnvironment> = {
    "malformed JSON": () => ({ ...env([]), STEWARD_IDENTITY_JWT_KEYRING: "[not json" }),
    "empty list": () => env([]),
    "more than 10 keys": () =>
      env([ok(), ...Array.from({ length: 10 }, (_, i) => retiring(`r${i}`, keys.b.publicJwk))]),
    "duplicate kids": () => env([ok(), { ...ok(), state: "next", privateKey: keys.b.pkcs8 }]),
    "one key under two kids": () =>
      env([ok(), { ...ok(), kid: "a2", state: "next", activateNotBefore: undefined }]),
    "private members in publicJwk": () =>
      env([
        active("b", keys.b, T0 - GATE_MS, { activateNotBefore: iso(T0 - GATE_MS) }),
        retiring("a", keys.a.privateJwk),
      ]),
    "private key on a retiring entry": () =>
      env([
        active("b", keys.b, T0 - GATE_MS, { activateNotBefore: iso(T0 - GATE_MS) }),
        { ...retiring("a", keys.a.publicJwk), publicJwk: undefined, privateKey: keys.a.pkcs8 },
      ]),
    "missing active key": () => env([{ ...ok(), state: "next" }]),
    "two active keys": () => env([ok(), active("b", keys.b, T0 - GATE_MS)]),
    "two scheduled next keys": () =>
      env([
        ok(),
        { ...active("b", keys.b, T0), state: "next", activateNotBefore: iso(T0 + GATE_MS) },
        { ...active("c", keys.c, T0), state: "next", activateNotBefore: iso(T0 + GATE_MS) },
      ]),
    "retiring key without the handoff on the active key": () =>
      env([ok(), retiring("b", keys.b.publicJwk)]),
    "unknown field": () => env([{ ...ok(), note: "x" }]),
    "local-time timestamp": () => env([{ ...ok(), publishedAt: "2027-01-01T00:00:00+01:00" }]),
    "public key as privateKey": () => env([{ ...ok(), privateKey: keys.a.spki }]),
    "alg mismatch": () => env([{ ...ok(), alg: "ES256" }]),
    "keyring and legacy key together": () => env([ok()], { STEWARD_IDENTITY_JWT_KID: "a" }),
    "impossible calendar date": () => env([{ ...ok(), publishedAt: "2025-02-31T00:00:00Z" }]),
    "out-of-range hour": () => env([{ ...ok(), publishedAt: "2027-01-01T24:00:00Z" }]),
    "ES256 private JWK labelled RS256": () =>
      env([
        {
          ...ok(),
          alg: "ES256",
          privateKey: { ...keys.e.privateJwk, alg: "RS256" },
        },
      ]),
    "private JWK with use enc": () =>
      env([{ ...ok(), alg: "ES256", privateKey: { ...keys.e.privateJwk, use: "enc" } }]),
    "2047-bit RSA modulus on a retiring key": () =>
      env([
        active("b", keys.b, T0 - GATE_MS, { activateNotBefore: iso(T0 - GATE_MS) }),
        retiring("a", weak.publicJwk),
      ]),
    "retiring key without supersededAt": () =>
      env([
        active("b", keys.b, T0 - GATE_MS, { activateNotBefore: iso(T0 - GATE_MS) }),
        { ...retiring("a", keys.a.publicJwk), supersededAt: undefined },
      ]),
  };
  for (const [name, build] of Object.entries(cases)) {
    it(`fails JWKS, startup validation and signing: ${name}`, async () => {
      await at(T0, build(), async () => {
        for (const attempt of [getIdentityJwks, () => validateIdentityJwtEnv(), signedKid]) {
          await expect(attempt()).rejects.toBeInstanceOf(IdentityJwtConfigurationError);
        }
      });
    });
  }
});

describe("legacy identity key variables", () => {
  const legacy = (previous?: string): JwtRuntimeEnvironment => ({
    NODE_ENV: "test",
    STEWARD_JWT_SECRET: "keyring-test-secret-at-least-thirty-two-chars",
    STEWARD_IDENTITY_JWT_ISSUER: "https://issuer.example.test",
    STEWARD_IDENTITY_JWT_PRIVATE_KEY: keys.a.pkcs8,
    STEWARD_IDENTITY_JWT_KID: "a",
    ...(previous === undefined ? {} : { STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS: previous }),
  });

  it("sign at once with no gate and publish previous keys until they are removed", async () => {
    const e = legacy(JSON.stringify([{ kid: "b", pem: keys.b.spki }]));
    await at(T0, e, async () => {
      expect(await signedKid()).toBe("a");
      expect(await kids()).toEqual(["a", "b"]);
    });
    await at(T0 + 1000 * TTL_MS, e, async () => expect(await kids()).toEqual(["a", "b"]));
  });

  it("refuse to sign when the previous-keys list cannot be published", async () => {
    for (const previous of ["[not json", JSON.stringify(Array(11).fill(keys.b.spki))]) {
      await at(T0, legacy(previous), async () => {
        await expect(getIdentityJwks()).rejects.toBeInstanceOf(IdentityJwtConfigurationError);
        await expect(validateIdentityJwtEnv()).rejects.toBeInstanceOf(
          IdentityJwtConfigurationError,
        );
        await expect(signedKid()).rejects.toBeInstanceOf(IdentityJwtConfigurationError);
      });
    }
  });
});

describe("retirement admission test seam", () => {
  const original = process.env.NODE_ENV;
  afterEach(() => {
    process.env.NODE_ENV = "test";
    setIdentityRetirementAdmissionForTests("enforce");
    if (original === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = original;
  });

  it("refuses to change admission unless NODE_ENV is exactly test", async () => {
    // Floor - 1 ms premature retirement: must stay refused whenever the seam throws.
    const h = T0 + 4 * GATE_MS;
    const premature = env([
      active("c", keys.c, T0 - GATE_MS, { activateNotBefore: iso(h) }),
      {
        kid: "b",
        alg: "RS256",
        state: "retiring",
        publicJwk: keys.b.publicJwk,
        publishedAt: iso(T0 - 2 * GATE_MS),
        supersededAt: iso(h),
        retireNotBefore: iso(h),
      },
    ]);
    for (const value of [undefined, "staging", "production", "development", "Test", ""]) {
      if (value === undefined) delete process.env.NODE_ENV;
      else process.env.NODE_ENV = value;
      expect(() => setIdentityRetirementAdmissionForTests("skip")).toThrow(/NODE_ENV is test/);
      expect(() => setIdentityRetirementAdmissionForTests("skip_predecessor")).toThrow(
        /NODE_ENV is test/,
      );
      await at(h, premature, async () => {
        await expect(validateIdentityJwtEnv()).rejects.toThrow(/retireNotBefore/);
      });
    }
    process.env.NODE_ENV = "test";
    setIdentityRetirementAdmissionForTests("skip");
    await at(h, premature, () => validateIdentityJwtEnv());
    setIdentityRetirementAdmissionForTests("enforce");
    await at(h, premature, async () => {
      await expect(validateIdentityJwtEnv()).rejects.toThrow(/retireNotBefore/);
    });
  });
});
