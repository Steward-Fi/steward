/**
 * `POST /auth/passkey/login/verify`, driven by a software authenticator that
 * signs real WebAuthn assertions. Nothing in the verifier is mocked.
 */
import { afterAll, beforeAll, describe, expect, it, setDefaultTimeout } from "bun:test";
import { createHash, generateKeyPairSync, type KeyObject, randomBytes, sign } from "node:crypto";
import { authenticators, closeDb, getDb, tenants, users, userTenants } from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import { eq } from "drizzle-orm";

setDefaultTimeout(60_000);

const RP_ID = "login.example.test";
const ORIGIN = `https://${RP_ID}`;
const TENANT_ID = "passkey-login-tenant";
const ENV = { STEWARD_PGLITE_MEMORY: "true", PASSKEY_RP_ID: RP_ID, PASSKEY_ORIGIN: ORIGIN };
const savedEnv = new Map(Object.keys(ENV).map((name) => [name, process.env[name]]));

let authRoutes: typeof import("../routes/auth").authRoutes;

beforeAll(async () => {
  Object.assign(process.env, ENV);
  const { db, client } = await createPGLiteDb("memory://");
  setPGLiteOverride(db, async () => {
    await client.close();
  });
  await getDb().insert(tenants).values({ id: TENANT_ID, name: TENANT_ID, apiKeyHash: "hash" });
  ({ authRoutes } = await import("../routes/auth"));
});

afterAll(async () => {
  await closeDb();
  for (const [name, value] of savedEnv) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
});

const sha256 = (data: string | Buffer) => createHash("sha256").update(data).digest();

type Passkey = { email: string; credentialId: string; privateKey: KeyObject };

async function register({ counter = 5, rpId = RP_ID as string | null } = {}): Promise<Passkey> {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const jwk = publicKey.export({ format: "jwk" });
  // COSE_Key map: EC2, ES256, P-256, x, y.
  const cose = Buffer.concat([
    Buffer.from("a5010203262001215820", "hex"),
    Buffer.from(jwk.x as string, "base64url"),
    Buffer.from("225820", "hex"),
    Buffer.from(jwk.y as string, "base64url"),
  ]);
  const credentialId = randomBytes(16).toString("base64url");
  const email = `${credentialId.toLowerCase()}@example.test`;
  const [user] = await getDb()
    .insert(users)
    .values({ email, emailVerified: true, walletAddress: `0x${randomBytes(20).toString("hex")}` })
    .returning({ id: users.id });
  await getDb().insert(userTenants).values({
    userId: user!.id,
    tenantId: TENANT_ID,
    role: "member",
  });
  await getDb()
    .insert(authenticators)
    .values({
      userId: user!.id,
      credentialId,
      credentialPublicKey: cose.toString("base64url"),
      counter,
      rpId,
    });
  return { email, credentialId, privateKey };
}

async function send(path: string, body: unknown) {
  const res = await authRoutes.request(path, {
    method: "POST",
    headers: { "content-type": "application/json", origin: ORIGIN },
    body: JSON.stringify(body),
  });
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
}

async function challengeFor(email: string): Promise<string> {
  const { status, body } = await send("/passkey/login/options", { email, tenantId: TENANT_ID });
  expect(status).toBe(200);
  return body.challengeId as string;
}

type Assertion = {
  counter?: number;
  rpId?: string;
  origin?: string;
  userVerified?: boolean;
  signer?: KeyObject;
  /** Challenge named in the request, when it differs from the signed one. */
  challengeId?: string;
};

async function login(passkey: Passkey, challenge: string, options: Assertion = {}) {
  const { counter = 6, rpId = RP_ID, origin = ORIGIN, userVerified = true } = options;
  const counterBytes = new Uint8Array(4);
  new DataView(counterBytes.buffer).setUint32(0, counter);
  const authenticatorData = Buffer.concat([
    sha256(rpId),
    Buffer.from([userVerified ? 0x05 : 0x01]),
    counterBytes,
  ]);
  const clientData = Buffer.from(
    JSON.stringify({ type: "webauthn.get", challenge, origin, crossOrigin: false }),
  );
  const signature = sign(
    "sha256",
    Buffer.concat([authenticatorData, sha256(clientData)]),
    options.signer ?? passkey.privateKey,
  );
  const { status, body } = await send("/passkey/login/verify", {
    email: passkey.email,
    tenantId: TENANT_ID,
    challengeId: options.challengeId ?? challenge,
    response: {
      id: passkey.credentialId,
      rawId: passkey.credentialId,
      type: "public-key",
      clientExtensionResults: {},
      response: {
        authenticatorData: authenticatorData.toString("base64url"),
        clientDataJSON: clientData.toString("base64url"),
        signature: signature.toString("base64url"),
      },
    },
  });
  return { status, token: body.token, error: body.error };
}

async function storedCounter(passkey: Passkey) {
  const [row] = await getDb()
    .select({ counter: authenticators.counter })
    .from(authenticators)
    .where(eq(authenticators.credentialId, passkey.credentialId));
  return row?.counter;
}

const refused = (status: number) => ({
  status,
  token: undefined,
  error: "Passkey authentication failed",
});

describe("POST /auth/passkey/login/verify", () => {
  it("accepts a valid assertion once and refuses its replay", async () => {
    // A counter that stays 0 is allowed, so only the challenge can stop a replay.
    const passkey = await register({ counter: 0 });
    const challenge = await challengeFor(passkey.email);
    const first = await login(passkey, challenge, { counter: 0 });
    expect(first.status).toBe(200);
    expect(first.token).toBeString();
    expect(await login(passkey, challenge, { counter: 0 })).toEqual(refused(401));
  });

  it("refuses a counter that did not advance", async () => {
    const passkey = await register({ counter: 5 });
    for (const counter of [5, 4]) {
      expect(await login(passkey, await challengeFor(passkey.email), { counter })).toEqual(
        refused(400),
      );
    }
    expect(await storedCounter(passkey)).toBe(5);
    expect((await login(passkey, await challengeFor(passkey.email))).status).toBe(200);
    expect(await storedCounter(passkey)).toBe(6);
  });

  it("refuses another user's credential and another user's challenge", async () => {
    const victim = await register();
    const attacker = await register();
    const forVictim = await challengeFor(victim.email);
    expect(await login({ ...attacker, email: victim.email }, forVictim)).toEqual(refused(401));
    expect(await login(victim, await challengeFor(attacker.email))).toEqual(refused(401));
  });

  it("refuses a credential registered for another relying party", async () => {
    const passkey = await register({ rpId: "other.example.test" });
    expect(await login(passkey, await challengeFor(passkey.email))).toEqual(refused(401));
  });

  it("refuses an assertion that does not match what was asked for", async () => {
    const passkey = await register();
    const { privateKey: otherKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const wrong: Record<string, Assertion> = {
      "another key": { signer: otherKey },
      "another origin": { origin: "https://phishing.example.test" },
      "another relying party": { rpId: "phishing.example.test" },
      "no user verification": { userVerified: false },
    };
    for (const [what, options] of Object.entries(wrong)) {
      const result = await login(passkey, await challengeFor(passkey.email), options);
      expect({ what, token: result.token, error: result.error }).toEqual({
        what,
        token: undefined,
        error: "Passkey authentication failed",
      });
    }
    const signed = randomBytes(32).toString("base64url");
    const challengeId = await challengeFor(passkey.email);
    expect(await login(passkey, signed, { challengeId })).toEqual(refused(400));
    expect(await storedCounter(passkey)).toBe(5);
  });
});
