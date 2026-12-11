import { Buffer } from "node:buffer";
import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  randomBytes,
  timingSafeEqual,
} from "node:crypto";
import {
  type CryptoAgilityPolicy,
  frame,
  type HybridEnvelope,
  KEM768,
  KEM1024,
  type KemSuite,
  openHybridEnvelope,
  requireSuite,
  type SignatureSuite,
  sealHybridEnvelope,
  signPq,
  verifyPq,
} from "@stwd/shared/pqc";
import type { EncryptedKey } from "./keystore";
import type { KeystoreBackend, KeystoreContext } from "./keystore-backend";

const RECORD_PREFIX = "pqc:v1:";
const MAX_RECORD_SALT_CHARS = 4096;
const MAX_PLAIN_BYTES = 65536;
const MAX_CONTEXT_FIELD_CHARS = 512;
const WRITER_MAC_KEY_MIN_BYTES = 32;
const WRITER_MAC_KEY_MAX_BYTES = 64;
const WRITER_MAC_BYTES = 48;

export const DEFAULT_BACKUP_SIGNATURE_SUITE: SignatureSuite = "ed25519-mldsa65-v1";

const BACKUP_SIGNATURE_DOMAIN = new TextEncoder().encode("stwd/backup-manifest-sig/v1");
const encoder = new TextEncoder();

const CONTEXT_KEYS = new Set<string>([
  "tenantId",
  "agentId",
  "chainFamily",
  "name",
  "venue",
  "version",
]);
const RECORD_KEYS = new Set<string>(["ciphertext", "iv", "tag", "salt"]);
const MANIFEST_KEYS = new Set<string>([
  "version",
  "suite",
  "signatureSuite",
  "writerKeyId",
  "context",
  "envelope",
  "signature",
]);
const ENVELOPE_KEYS = new Set<string>([
  "version",
  "suite",
  "keyId",
  "ephemeral",
  "encapsulation",
  "nonce",
  "ciphertext",
]);

function rejectRecord(): never {
  throw new Error("Keystore record rejected");
}

function rejectBackup(): never {
  throw new Error("Backup bundle rejected");
}

function utf8(s: string): Uint8Array {
  return encoder.encode(s);
}

function hexBytes(s: unknown, min: number, max = min, onFail: () => never = rejectRecord): Buffer {
  if (
    typeof s !== "string" ||
    s.length < min * 2 ||
    s.length > max * 2 ||
    s.length % 2 !== 0 ||
    !/^[0-9a-f]+$/.test(s)
  ) {
    onFail();
  }
  return Buffer.from(s, "hex");
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function ownValue(obj: Record<string, unknown>, key: string): unknown {
  return Object.hasOwn(obj, key) ? obj[key] : undefined;
}

/**
 * Rejects strings containing unpaired UTF-16 surrogates so UTF-8 encoding
 * (`TextEncoder`) is strictly injective and cannot map distinct identifiers
 * to identical AAD or backup-signature bytes.
 */
function isWellFormedUtf16(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 >= s.length) return false;
      const next = s.charCodeAt(i + 1);
      if (next < 0xdc00 || next > 0xdfff) return false;
      i++;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return false;
    }
  }
  return true;
}

function requireContextString(value: unknown, allowEmpty: boolean): string {
  if (
    typeof value !== "string" ||
    (!allowEmpty && value.length === 0) ||
    value.length > MAX_CONTEXT_FIELD_CHARS ||
    !isWellFormedUtf16(value)
  ) {
    rejectRecord();
  }
  return value;
}

/**
 * Validates and copies a caller's `KeystoreContext` into a fresh null-prototype
 * object with every context field explicitly defined as an own property.
 * Prevents prototype-chain reads, unpaired-surrogate AAD collisions, and TOCTOU
 * mutation across asynchronous steps such as `rewrapRecord`.
 */
export function snapshotContext(c: KeystoreContext | undefined): KeystoreContext {
  if (!c || typeof c !== "object" || Array.isArray(c)) rejectRecord();
  const raw = c as Record<string, unknown>;
  for (const key of Object.keys(raw)) {
    if (!CONTEXT_KEYS.has(key)) rejectRecord();
  }

  const tenantId = requireContextString(ownValue(raw, "tenantId"), false);
  const agentId = requireContextString(ownValue(raw, "agentId"), false);

  const snap = Object.create(null) as KeystoreContext;
  snap.tenantId = tenantId;
  snap.agentId = agentId;
  snap.chainFamily = undefined;
  snap.name = undefined;
  snap.venue = undefined;
  snap.version = undefined;

  const chainFamily = ownValue(raw, "chainFamily");
  if (chainFamily !== undefined) {
    snap.chainFamily = requireContextString(chainFamily, true);
  }

  const name = ownValue(raw, "name");
  if (name !== undefined) {
    snap.name = requireContextString(name, true);
  }

  const venue = ownValue(raw, "venue");
  if (venue !== undefined) {
    snap.venue = venue === null ? null : requireContextString(venue, true);
  }

  const version = ownValue(raw, "version");
  if (version !== undefined) {
    if (typeof version === "number") {
      if (!Number.isSafeInteger(version)) rejectRecord();
      snap.version = version;
    } else {
      snap.version = requireContextString(version, true);
    }
  }

  return snap;
}

function contextsEqual(a: KeystoreContext, b: KeystoreContext): boolean {
  return (
    a.tenantId === b.tenantId &&
    a.agentId === b.agentId &&
    a.chainFamily === b.chainFamily &&
    a.name === b.name &&
    a.venue === b.venue &&
    a.version === b.version
  );
}

/**
 * Type-tagged field encoding so `undefined`, `null`, strings, and safe integers
 * are never conflated inside AAD transcripts.
 */
function encodeContextField(value: string | number | null | undefined): Uint8Array {
  if (value === undefined) return Uint8Array.of(0);
  if (value === null) return Uint8Array.of(1);
  if (typeof value === "string") {
    const encoded = utf8(value);
    const out = new Uint8Array(1 + encoded.length);
    out[0] = 2;
    out.set(encoded, 1);
    return out;
  }
  const encoded = utf8(String(value));
  const out = new Uint8Array(1 + encoded.length);
  out[0] = 3;
  out.set(encoded, 1);
  return out;
}

function contextAad(suite: KemSuite, ctx: KeystoreContext, label: string): Uint8Array {
  return frame(
    label,
    Uint8Array.of(1),
    utf8(suite),
    encodeContextField(ctx.tenantId),
    encodeContextField(ctx.agentId),
    encodeContextField(ctx.chainFamily),
    encodeContextField(ctx.name),
    encodeContextField(ctx.venue),
    encodeContextField(ctx.version),
  );
}

function assertStrictEncryptedRecord(record: unknown): EncryptedKey {
  if (!record || typeof record !== "object" || Array.isArray(record)) rejectRecord();
  const keys = Object.keys(record);
  if (keys.length !== 4 || keys.some((k) => !RECORD_KEYS.has(k))) rejectRecord();
  const raw = record as Record<string, unknown>;
  for (const key of RECORD_KEYS) {
    if (!Object.hasOwn(raw, key) || typeof raw[key] !== "string") rejectRecord();
  }
  return {
    ciphertext: raw.ciphertext as string,
    iv: raw.iv as string,
    tag: raw.tag as string,
    salt: raw.salt as string,
  };
}

function encodeEnvelopeSalt(e: HybridEnvelope): string {
  return (
    RECORD_PREFIX +
    [
      e.suite,
      e.keyId,
      toHex(e.ephemeral),
      toHex(e.encapsulation),
      toHex(e.nonce),
      toHex(e.ciphertext),
    ].join(":")
  );
}

function computeRecordMac(
  writerMacKey: Uint8Array,
  ad: Uint8Array,
  encodedEnvelope: string,
  iv: Uint8Array,
  tag: Uint8Array,
  ct: Uint8Array,
): Buffer {
  return createHmac("sha384", writerMacKey)
    .update(frame("stwd/record-mac/v1", ad, utf8(encodedEnvelope), iv, tag, ct))
    .digest();
}

function decodeAuthenticatedSalt(
  salt: string,
  suite: KemSuite,
): { encodedEnvelope: string; envelope: HybridEnvelope; writerMac: Buffer } {
  if (salt.length > MAX_RECORD_SALT_CHARS || !salt.startsWith(RECORD_PREFIX)) rejectRecord();
  const parts = salt.slice(RECORD_PREFIX.length).split(":");
  if (parts.length !== 7) rejectRecord();
  const [id, k, x, p, n, c, macHex] = parts;
  if (id !== suite) rejectRecord();
  hexBytes(k, 48);
  const writerMac = hexBytes(macHex, WRITER_MAC_BYTES);
  const encodedEnvelope = RECORD_PREFIX + parts.slice(0, 6).join(":");
  const envelope: HybridEnvelope = {
    version: 1,
    suite,
    keyId: k,
    ephemeral: hexBytes(x, 32),
    encapsulation: hexBytes(p, suite === KEM768 ? 1088 : 1568),
    nonce: hexBytes(n, 12),
    ciphertext: hexBytes(c, 48),
  };
  return { encodedEnvelope, envelope, writerMac };
}

export interface HybridPqKeystoreOptions {
  suite?: KemSuite;
  publicKey: Uint8Array;
  secretKey: Uint8Array;
  /** Independent 32-64 byte MAC key proving the record came from an authorized vault writer. */
  writerMacKey: Uint8Array;
  fallbackBackend?: KeystoreBackend;
  allowLegacyDecrypt?: boolean;
  policy?: CryptoAgilityPolicy;
}

export class HybridPqKeystoreBackend implements KeystoreBackend {
  readonly id: string;
  readonly suite: KemSuite;
  private readonly opts: HybridPqKeystoreOptions;

  constructor(opts: HybridPqKeystoreOptions) {
    this.suite = opts.suite === undefined ? KEM1024 : opts.suite;
    requireSuite(this.suite, "kem", opts.policy);
    if (
      !(opts.writerMacKey instanceof Uint8Array) ||
      opts.writerMacKey.length < WRITER_MAC_KEY_MIN_BYTES ||
      opts.writerMacKey.length > WRITER_MAC_KEY_MAX_BYTES
    ) {
      throw new Error("Invalid writer MAC key");
    }
    this.id = `hybrid-pqc:${this.suite}`;
    this.opts = {
      ...opts,
      publicKey: Uint8Array.from(opts.publicKey),
      secretKey: Uint8Array.from(opts.secretKey),
      writerMacKey: Uint8Array.from(opts.writerMacKey),
    };
    const probe = sealHybridEnvelope(
      this.suite,
      this.opts.publicKey,
      new Uint8Array(),
      undefined,
      this.opts.policy,
    );
    openHybridEnvelope(probe, this.opts.secretKey, undefined, this.opts.policy);
  }

  encrypt(privateKey: string, context?: KeystoreContext): EncryptedKey {
    if (
      typeof privateKey !== "string" ||
      !privateKey ||
      privateKey.length > MAX_PLAIN_BYTES ||
      utf8(privateKey).length > MAX_PLAIN_BYTES
    ) {
      rejectRecord();
    }
    const ctx = snapshotContext(context);
    const ad = contextAad(this.suite, ctx, "stwd/record");
    const dek = randomBytes(32);
    try {
      const iv = randomBytes(12);
      const cipher = createCipheriv("aes-256-gcm", dek, iv);
      cipher.setAAD(ad);
      const ct = Buffer.from(cipher.update(privateKey, "utf8", "hex") + cipher.final("hex"), "hex");
      const tag = cipher.getAuthTag();
      const encodedEnvelope = encodeEnvelopeSalt(
        sealHybridEnvelope(this.suite, this.opts.publicKey, dek, ad, this.opts.policy),
      );
      const writerMac = computeRecordMac(this.opts.writerMacKey, ad, encodedEnvelope, iv, tag, ct);
      return {
        ciphertext: ct.toString("hex"),
        iv: iv.toString("hex"),
        tag: tag.toString("hex"),
        salt: `${encodedEnvelope}:${writerMac.toString("hex")}`,
      };
    } finally {
      dek.fill(0);
    }
  }

  async decrypt(record: EncryptedKey, context?: KeystoreContext): Promise<string> {
    try {
      const ctx = snapshotContext(context);
      const rec = assertStrictEncryptedRecord(record);
      const ad = contextAad(this.suite, ctx, "stwd/record");
      if (!rec.salt.startsWith(RECORD_PREFIX)) {
        if (
          this.opts.allowLegacyDecrypt !== true ||
          this.opts.fallbackBackend?.id !== "aes-256-gcm@scrypt"
        ) {
          rejectRecord();
        }
        hexBytes(rec.salt, 16);
        hexBytes(rec.iv, 16);
        hexBytes(rec.tag, 16);
        hexBytes(rec.ciphertext, 1, MAX_PLAIN_BYTES);
        return await this.opts.fallbackBackend.decrypt(rec, ctx);
      }

      const iv = hexBytes(rec.iv, 12);
      const tag = hexBytes(rec.tag, 16);
      const ct = hexBytes(rec.ciphertext, 1, MAX_PLAIN_BYTES);
      const { encodedEnvelope, envelope, writerMac } = decodeAuthenticatedSalt(
        rec.salt,
        this.suite,
      );
      const expectedMac = computeRecordMac(
        this.opts.writerMacKey,
        ad,
        encodedEnvelope,
        iv,
        tag,
        ct,
      );
      if (writerMac.length !== expectedMac.length || !timingSafeEqual(writerMac, expectedMac)) {
        rejectRecord();
      }

      const dek = openHybridEnvelope(envelope, this.opts.secretKey, ad, this.opts.policy);
      try {
        const decipher = createDecipheriv("aes-256-gcm", dek, iv);
        decipher.setAAD(ad);
        decipher.setAuthTag(tag);
        return decipher.update(ct, undefined, "utf8") + decipher.final("utf8");
      } finally {
        dek.fill(0);
      }
    } catch {
      return rejectRecord();
    }
  }

  async rewrapRecord(record: EncryptedKey, context: KeystoreContext): Promise<EncryptedKey> {
    const ctx = snapshotContext(context);
    const rec = assertStrictEncryptedRecord(record);
    return this.encrypt(await this.decrypt(rec, ctx), ctx);
  }
}

export interface PqBackupWriterKey {
  readonly signatureSuite?: SignatureSuite;
  readonly publicKey: Uint8Array;
  readonly secretKey: Uint8Array;
}

export interface PqBackupManifest {
  readonly version: 1;
  readonly suite: KemSuite;
  readonly signatureSuite: SignatureSuite;
  readonly writerKeyId: string;
  readonly context: KeystoreContext;
  readonly envelope: HybridEnvelope;
  readonly signature: Uint8Array;
}

function backupWriterKeyId(signatureSuite: SignatureSuite, writerPublicKey: Uint8Array): string {
  return createHash("sha384")
    .update(frame("stwd/backup-writer/v1", utf8(signatureSuite), writerPublicKey))
    .digest("hex");
}

function backupSigningPayload(
  version: 1,
  suite: KemSuite,
  signatureSuite: SignatureSuite,
  writerKeyId: string,
  ad: Uint8Array,
  envelope: HybridEnvelope,
): Uint8Array {
  return frame(
    "stwd/backup-manifest/v1",
    Uint8Array.of(version),
    utf8(suite),
    utf8(signatureSuite),
    utf8(writerKeyId),
    ad,
    Uint8Array.of(envelope.version),
    utf8(envelope.suite),
    utf8(envelope.keyId),
    envelope.ephemeral,
    envelope.encapsulation,
    envelope.nonce,
    envelope.ciphertext,
  );
}

function validateEnvelopeForManifest(raw: unknown, expectedSuite: KemSuite): HybridEnvelope {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) rejectBackup();
  const keys = Object.keys(raw);
  if (keys.length !== ENVELOPE_KEYS.size || keys.some((k) => !ENVELOPE_KEYS.has(k))) {
    rejectBackup();
  }
  const obj = raw as Record<string, unknown>;
  const version = ownValue(obj, "version");
  const suite = ownValue(obj, "suite");
  const keyId = ownValue(obj, "keyId");
  const ephemeral = ownValue(obj, "ephemeral");
  const encapsulation = ownValue(obj, "encapsulation");
  const nonce = ownValue(obj, "nonce");
  const ciphertext = ownValue(obj, "ciphertext");
  if (version !== 1 || suite !== expectedSuite || typeof keyId !== "string") rejectBackup();
  hexBytes(keyId, 48, 48, rejectBackup);
  const expectedEncapLen = expectedSuite === KEM768 ? 1088 : 1568;
  if (
    !(ephemeral instanceof Uint8Array) ||
    ephemeral.length !== 32 ||
    !(encapsulation instanceof Uint8Array) ||
    encapsulation.length !== expectedEncapLen ||
    !(nonce instanceof Uint8Array) ||
    nonce.length !== 12 ||
    !(ciphertext instanceof Uint8Array) ||
    ciphertext.length < 16 ||
    ciphertext.length > 1048576 + 16
  ) {
    rejectBackup();
  }
  return {
    version: 1,
    suite: expectedSuite,
    keyId,
    ephemeral: Uint8Array.from(ephemeral),
    encapsulation: Uint8Array.from(encapsulation),
    nonce: Uint8Array.from(nonce),
    ciphertext: Uint8Array.from(ciphertext),
  };
}

export function sealPqBackupBundle(
  suite: KemSuite,
  recipientPublicKey: Uint8Array,
  bundle: Uint8Array,
  context: KeystoreContext,
  writer: PqBackupWriterKey,
  policy?: CryptoAgilityPolicy,
): PqBackupManifest {
  requireSuite(suite, "kem", policy);
  const signatureSuite = writer.signatureSuite ?? DEFAULT_BACKUP_SIGNATURE_SUITE;
  requireSuite(signatureSuite, "signature", policy);
  if (!(writer.publicKey instanceof Uint8Array) || !(writer.secretKey instanceof Uint8Array)) {
    rejectBackup();
  }
  const ctx = snapshotContext(context);
  const ad = contextAad(suite, ctx, "stwd/backup");
  const envelope = sealHybridEnvelope(suite, recipientPublicKey, bundle, ad, policy);
  const writerKeyId = backupWriterKeyId(signatureSuite, writer.publicKey);
  const payload = backupSigningPayload(1, suite, signatureSuite, writerKeyId, ad, envelope);
  const signature = signPq(
    signatureSuite,
    writer.secretKey,
    payload,
    BACKUP_SIGNATURE_DOMAIN,
    policy,
  );
  if (
    !verifyPq(signatureSuite, writer.publicKey, payload, signature, BACKUP_SIGNATURE_DOMAIN, policy)
  ) {
    rejectBackup();
  }
  return {
    version: 1,
    suite,
    signatureSuite,
    writerKeyId,
    context: ctx,
    envelope,
    signature,
  };
}

export function openPqBackupBundle(
  manifest: PqBackupManifest,
  recipientSecretKey: Uint8Array,
  trustedWriterPublicKey: Uint8Array,
  expectedContext: KeystoreContext,
  policy?: CryptoAgilityPolicy,
): Uint8Array {
  try {
    if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) rejectBackup();
    const keys = Object.keys(manifest);
    if (keys.length !== MANIFEST_KEYS.size || keys.some((k) => !MANIFEST_KEYS.has(k))) {
      rejectBackup();
    }
    if (!(trustedWriterPublicKey instanceof Uint8Array)) rejectBackup();

    const raw = manifest as unknown as Record<string, unknown>;
    const version = ownValue(raw, "version");
    const suite = ownValue(raw, "suite");
    const signatureSuite = ownValue(raw, "signatureSuite");
    const writerKeyId = ownValue(raw, "writerKeyId");
    const rawContext = ownValue(raw, "context");
    const rawEnvelope = ownValue(raw, "envelope");
    const signature = ownValue(raw, "signature");

    if (
      version !== 1 ||
      typeof suite !== "string" ||
      typeof signatureSuite !== "string" ||
      typeof writerKeyId !== "string" ||
      !(signature instanceof Uint8Array)
    ) {
      rejectBackup();
    }

    requireSuite(suite as KemSuite, "kem", policy);
    requireSuite(signatureSuite as SignatureSuite, "signature", policy);
    const kemSuite = suite as KemSuite;
    const sigSuite = signatureSuite as SignatureSuite;

    const presentedWriterKeyId = hexBytes(writerKeyId, 48, 48, rejectBackup);
    const expectedWriterKeyId = Buffer.from(
      backupWriterKeyId(sigSuite, trustedWriterPublicKey),
      "hex",
    );
    if (
      presentedWriterKeyId.length !== expectedWriterKeyId.length ||
      !timingSafeEqual(presentedWriterKeyId, expectedWriterKeyId)
    ) {
      rejectBackup();
    }

    const expectedCtx = snapshotContext(expectedContext);
    const manifestCtx = snapshotContext(rawContext as KeystoreContext | undefined);
    if (!contextsEqual(manifestCtx, expectedCtx)) rejectBackup();

    const cleanEnvelope = validateEnvelopeForManifest(rawEnvelope, kemSuite);
    const ad = contextAad(kemSuite, expectedCtx, "stwd/backup");
    const payload = backupSigningPayload(1, kemSuite, sigSuite, writerKeyId, ad, cleanEnvelope);

    if (
      !verifyPq(
        sigSuite,
        trustedWriterPublicKey,
        payload,
        signature,
        BACKUP_SIGNATURE_DOMAIN,
        policy,
      )
    ) {
      rejectBackup();
    }

    return openHybridEnvelope(cleanEnvelope, recipientSecretKey, ad, policy);
  } catch {
    return rejectBackup();
  }
}
