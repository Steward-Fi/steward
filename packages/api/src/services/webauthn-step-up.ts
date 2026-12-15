import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { MemoryBackend, PasskeyAuth, type StoreBackend } from "@stwd/auth";
import { authenticators, getDb } from "@stwd/db";
import { and, eq } from "drizzle-orm";

export type StepUpActionKind =
  | "sign_transaction"
  | "wallet_export"
  | "recovery_change"
  | "transfer";

export interface StepUpActionBinding {
  tenantId: string;
  userId: string;
  agentId: string;
  action: StepUpActionKind;
  chainId?: number;
  target?: string;
  asset?: string;
  amount?: string;
  dataHash?: string;
  nonce?: string;
}

export interface StepUpChallengeRecord {
  challengeId: string;
  challenge: string;
  userId: string;
  tenantId: string;
  agentId: string;
  actionDigest: string;
  rpId: string;
  expiresAt: number;
}

export interface StepUpTokenRecord {
  userId: string;
  tenantId: string;
  agentId: string;
  actionDigest: string;
  credentialId: string;
  issuedAt: number;
  expiresAt: number;
}

export type StepUpAssertionVerifier = (input: {
  response: unknown;
  expectedChallenge: string;
  credentialPublicKey: string;
  counter: number;
  origin: string;
  rpId: string;
}) => Promise<{ verified: boolean; newCounter?: number }>;

const CHALLENGE_TTL_MS = 120_000;
const STEP_UP_TOKEN_TTL_MS = 60_000;
const CHALLENGE_KEY_PREFIX = "webauthn-stepup:challenge:";
const TOKEN_KEY_PREFIX = "webauthn-stepup:token:";

let stepUpStore: StoreBackend = new MemoryBackend();
let verifierOverrideForTests: StepUpAssertionVerifier | null = null;

export function initWebAuthnStepUpStore(backend: StoreBackend): void {
  stepUpStore = backend;
}

export function setWebAuthnStepUpVerifierForTests(verifier: StepUpAssertionVerifier | null): void {
  verifierOverrideForTests = verifier;
}

function base64UrlEncode(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64url");
}

function constantTimeHexEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a.toLowerCase(), "utf8");
  const bufB = Buffer.from(b.toLowerCase(), "utf8");
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

export function computeCalldataHash(data: string | undefined): string {
  const normalized = !data || data === "0x" ? "0x" : data.toLowerCase();
  return createHash("sha256").update(normalized, "utf8").digest("hex");
}

/**
 * Compute a deterministic canonical SHA-256 hex digest binding a WebAuthn
 * step-up assertion to the exact wallet action parameters (tenant, user,
 * wallet/agent, action kind, chainId, target, asset, amount, calldata hash, nonce).
 */
export function computeStepUpActionDigest(binding: StepUpActionBinding): string {
  const canonical = JSON.stringify({
    version: "steward-stepup-v1",
    tenantId: binding.tenantId,
    userId: binding.userId,
    agentId: binding.agentId,
    action: binding.action,
    chainId: binding.chainId ?? null,
    target: binding.target ? binding.target.toLowerCase() : null,
    asset: binding.asset ? binding.asset.toLowerCase() : null,
    amount: binding.amount ?? null,
    dataHash: binding.dataHash ? binding.dataHash.toLowerCase() : null,
    nonce: binding.nonce ?? null,
  });
  return createHash("sha256").update(canonical, "utf8").digest("hex");
}

function resolveRpAndOrigin(requestOrigin?: string): { rpId: string; origin: string } {
  const fallbackOrigin =
    process.env.STEWARD_ORIGIN ?? process.env.RP_ORIGIN ?? "http://localhost:3200";
  const rawOrigin = requestOrigin?.trim() || fallbackOrigin;
  try {
    const parsed = new URL(rawOrigin);
    const rpId = process.env.STEWARD_RP_ID ?? process.env.RP_ID ?? parsed.hostname;
    return { rpId, origin: parsed.origin };
  } catch {
    return { rpId: process.env.STEWARD_RP_ID ?? "localhost", origin: fallbackOrigin };
  }
}

export class WebAuthnStepUpError extends Error {
  constructor(
    message: string,
    readonly status: 400 | 401 | 403 | 404 = 403,
    readonly code = "step_up_failed",
  ) {
    super(message);
    this.name = "WebAuthnStepUpError";
  }
}

export async function createDigestBoundStepUpChallenge(input: {
  binding: StepUpActionBinding;
  requestOrigin?: string;
}): Promise<{
  challengeId: string;
  challenge: string;
  actionDigest: string;
  rpId: string;
  timeout: number;
  userVerification: "required";
  allowCredentials: Array<{ id: string; type: "public-key"; transports?: string[] }>;
  expiresAt: string;
}> {
  const { rpId } = resolveRpAndOrigin(input.requestOrigin);
  const db = getDb();
  const passkeys = await db
    .select({
      credentialId: authenticators.credentialId,
      rpId: authenticators.rpId,
      transports: authenticators.transports,
    })
    .from(authenticators)
    .where(eq(authenticators.userId, input.binding.userId));

  const eligible = passkeys.filter((cred) => cred.rpId === null || cred.rpId === rpId);
  if (eligible.length === 0) {
    throw new WebAuthnStepUpError(
      "No eligible passkey is registered for digest-bound step-up verification",
      404,
      "no_passkey_registered",
    );
  }

  const actionDigest = computeStepUpActionDigest(input.binding);
  const randomNonce = randomBytes(16).toString("hex");
  // Commit the actionDigest directly into the WebAuthn challenge bytes signed by the authenticator.
  const challengeBytes = createHash("sha256")
    .update(`steward-stepup:v1:${actionDigest}:${randomNonce}`, "utf8")
    .digest();
  const challenge = base64UrlEncode(challengeBytes);
  const challengeId = randomBytes(16).toString("hex");
  const expiresAt = Date.now() + CHALLENGE_TTL_MS;

  const record: StepUpChallengeRecord = {
    challengeId,
    challenge,
    userId: input.binding.userId,
    tenantId: input.binding.tenantId,
    agentId: input.binding.agentId,
    actionDigest,
    rpId,
    expiresAt,
  };

  await stepUpStore.set(
    `${CHALLENGE_KEY_PREFIX}${challengeId}`,
    JSON.stringify(record),
    CHALLENGE_TTL_MS,
  );

  return {
    challengeId,
    challenge,
    actionDigest,
    rpId,
    timeout: CHALLENGE_TTL_MS,
    userVerification: "required",
    allowCredentials: eligible.map((cred) => ({
      id: cred.credentialId,
      type: "public-key",
      ...(Array.isArray(cred.transports) && cred.transports.length > 0
        ? { transports: cred.transports }
        : {}),
    })),
    expiresAt: new Date(expiresAt).toISOString(),
  };
}

export async function verifyDigestBoundStepUpAssertion(input: {
  userId: string;
  tenantId: string;
  challengeId: string;
  response: { id?: unknown; [key: string]: unknown };
  requestOrigin?: string;
}): Promise<{
  stepUpToken: string;
  actionDigest: string;
  expiresAt: string;
}> {
  if (!input.challengeId || typeof input.challengeId !== "string") {
    throw new WebAuthnStepUpError("challengeId is required", 400, "invalid_challenge");
  }
  const credentialId = typeof input.response?.id === "string" ? input.response.id : "";
  if (!credentialId) {
    throw new WebAuthnStepUpError(
      "WebAuthn assertion response.id is required",
      400,
      "invalid_assertion",
    );
  }

  const key = `${CHALLENGE_KEY_PREFIX}${input.challengeId}`;
  // Atomically consume (single-use) so concurrent or replayed attempts cannot reuse a challenge.
  const raw = await stepUpStore.consume(key);

  if (!raw) {
    throw new WebAuthnStepUpError(
      "Invalid, expired, or already-used step-up challenge",
      401,
      "challenge_expired",
    );
  }
  const record = JSON.parse(raw) as StepUpChallengeRecord;
  if (
    Date.now() > record.expiresAt ||
    record.userId !== input.userId ||
    record.tenantId !== input.tenantId
  ) {
    throw new WebAuthnStepUpError(
      "Step-up challenge does not match active user session",
      401,
      "challenge_mismatch",
    );
  }

  const db = getDb();
  const [cred] = await db
    .select()
    .from(authenticators)
    .where(
      and(eq(authenticators.userId, input.userId), eq(authenticators.credentialId, credentialId)),
    )
    .limit(1);
  if (!cred) {
    throw new WebAuthnStepUpError(
      "Passkey credential not found for user",
      401,
      "unknown_credential",
    );
  }

  const { rpId, origin } = resolveRpAndOrigin(input.requestOrigin);
  if (cred.rpId !== null && cred.rpId !== rpId) {
    throw new WebAuthnStepUpError(
      "Passkey credential RP does not match active RP",
      401,
      "rp_mismatch",
    );
  }
  if (record.rpId !== rpId) {
    throw new WebAuthnStepUpError("Step-up challenge RP mismatch", 401, "rp_mismatch");
  }

  let verified = false;
  let newCounter: number | undefined;
  try {
    if (verifierOverrideForTests) {
      const res = await verifierOverrideForTests({
        response: input.response,
        expectedChallenge: record.challenge,
        credentialPublicKey: cred.credentialPublicKey,
        counter: cred.counter,
        origin,
        rpId,
      });
      verified = res.verified;
      newCounter = res.newCounter;
    } else {
      const passkeyAuth = new PasskeyAuth({
        rpName: process.env.STEWARD_RP_NAME ?? "Steward",
        rpID: rpId,
        origin,
      });
      const res = await passkeyAuth.verifyAuthentication(
        input.response as never,
        record.challenge,
        cred.credentialPublicKey,
        cred.counter,
      );
      verified = res.verified;
      newCounter = res.authenticationInfo?.newCounter;
    }
  } catch {
    throw new WebAuthnStepUpError(
      "Digest-bound WebAuthn verification failed",
      401,
      "verification_failed",
    );
  }

  if (!verified) {
    throw new WebAuthnStepUpError(
      "Digest-bound WebAuthn verification failed",
      401,
      "verification_failed",
    );
  }

  if (
    typeof newCounter === "number" &&
    Number.isSafeInteger(newCounter) &&
    newCounter >= cred.counter
  ) {
    await db
      .update(authenticators)
      .set({ counter: newCounter, ...(cred.rpId === null ? { rpId } : {}) })
      .where(eq(authenticators.id, cred.id));
  }

  const stepUpToken = `stwd_stepup_${randomBytes(24).toString("base64url")}`;
  const issuedAt = Date.now();
  const expiresAt = issuedAt + STEP_UP_TOKEN_TTL_MS;
  const tokenRecord: StepUpTokenRecord = {
    userId: input.userId,
    tenantId: input.tenantId,
    agentId: record.agentId,
    actionDigest: record.actionDigest,
    credentialId: cred.credentialId,
    issuedAt,
    expiresAt,
  };
  await stepUpStore.set(
    `${TOKEN_KEY_PREFIX}${stepUpToken}`,
    JSON.stringify(tokenRecord),
    STEP_UP_TOKEN_TTL_MS,
  );

  return {
    stepUpToken,
    actionDigest: record.actionDigest,
    expiresAt: new Date(expiresAt).toISOString(),
  };
}

/**
 * Atomically consume and validate a single-use digest-bound WebAuthn step-up
 * token against the exact expected user, tenant, agent, and actionDigest.
 * Always fails closed on missing, expired, replayed, or mismatched tokens.
 */
export async function consumeDigestBoundStepUpToken(input: {
  token: string | undefined | null;
  userId: string;
  tenantId: string;
  agentId: string;
  expectedActionDigest: string;
}): Promise<StepUpTokenRecord> {
  if (!input.token || typeof input.token !== "string" || !input.token.trim()) {
    throw new WebAuthnStepUpError(
      "Digest-bound WebAuthn step-up verification is required for this action",
      403,
      "step_up_required",
    );
  }
  const key = `${TOKEN_KEY_PREFIX}${input.token.trim()}`;
  const raw = await stepUpStore.consume(key);

  if (!raw) {
    throw new WebAuthnStepUpError(
      "Invalid, expired, or already-used digest-bound step-up token",
      403,
      "step_up_invalid",
    );
  }
  const record = JSON.parse(raw) as StepUpTokenRecord;
  if (Date.now() > record.expiresAt) {
    throw new WebAuthnStepUpError("Digest-bound step-up token expired", 403, "step_up_expired");
  }
  if (
    record.userId !== input.userId ||
    record.tenantId !== input.tenantId ||
    record.agentId !== input.agentId ||
    !constantTimeHexEqual(record.actionDigest, input.expectedActionDigest)
  ) {
    throw new WebAuthnStepUpError(
      "Step-up token does not match the exact requested wallet action digest",
      403,
      "step_up_digest_mismatch",
    );
  }
  return record;
}

export type ConsumeStepUpTokenResult =
  | { ok: true; record: StepUpTokenRecord }
  | { ok: false; status: 400 | 401 | 403 | 404; code: string; message: string };

/**
 * Non-throwing wrapper around {@link consumeDigestBoundStepUpToken} returning
 * bounded status/code/message results without leaking caught throwables into
 * audit sinks.
 */
export async function tryConsumeDigestBoundStepUpToken(input: {
  token: string | undefined | null;
  userId: string;
  tenantId: string;
  agentId: string;
  expectedActionDigest: string;
}): Promise<ConsumeStepUpTokenResult> {
  try {
    const record = await consumeDigestBoundStepUpToken(input);
    return { ok: true, record };
  } catch (error) {
    if (error instanceof WebAuthnStepUpError) {
      return { ok: false, status: error.status, code: error.code, message: error.message };
    }
    return {
      ok: false,
      status: 403,
      code: "step_up_required",
      message: "Digest-bound WebAuthn step-up verification failed",
    };
  }
}
