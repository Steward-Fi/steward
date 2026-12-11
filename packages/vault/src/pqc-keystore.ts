import { Buffer } from "node:buffer";
import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import {
  type HybridEnvelope,
  KEM768,
  KEM1024,
  type KemSuite,
  openHybridEnvelope,
  requireSuite,
  sealHybridEnvelope,
} from "@stwd/shared/pqc";
import type { EncryptedKey } from "./keystore";
import type { KeystoreBackend, KeystoreContext } from "./keystore-backend";

const prefix = "pqc:v1:";
function reject(): never {
  throw new Error("Keystore record rejected");
}
function hex(s: string, min: number, max = min) {
  if (
    typeof s !== "string" ||
    s.length < min * 2 ||
    s.length > max * 2 ||
    s.length % 2 !== 0 ||
    !/^[0-9a-f]+$/.test(s)
  )
    reject();
  return Buffer.from(s, "hex");
}
function aad(s: KemSuite, c: KeystoreContext | undefined, label: string) {
  if (
    !c ||
    typeof c.tenantId !== "string" ||
    !c.tenantId ||
    typeof c.agentId !== "string" ||
    !c.agentId
  )
    reject();
  const fields = [c.tenantId, c.agentId, c.chainFamily, c.name, c.venue, c.version];
  for (const [i, v] of fields.entries()) {
    if (v === undefined || (i === 4 && v === null) || (i === 5 && Number.isSafeInteger(v)))
      continue;
    if (typeof v !== "string" || v.length > 512) reject();
  }
  return Buffer.from(JSON.stringify([label, 1, s, ...fields]));
}
function encode(e: HybridEnvelope) {
  return (
    prefix +
    [
      e.suite,
      e.keyId,
      ...[e.ephemeral, e.encapsulation, e.nonce, e.ciphertext].map((b) =>
        Array.from(b, (byte) => byte.toString(16).padStart(2, "0")).join(""),
      ),
    ].join(":")
  );
}
function decode(s: string, suite: KemSuite): HybridEnvelope {
  if (s.length > 4000 || !s.startsWith(prefix)) reject();
  const [id, k, x, p, n, c, ...extra] = s.slice(prefix.length).split(":");
  if (extra.length || id !== suite) reject();
  hex(k, 48);
  return {
    version: 1,
    suite,
    keyId: k,
    ephemeral: hex(x, 32),
    encapsulation: hex(p, suite === KEM768 ? 1088 : 1568),
    nonce: hex(n, 12),
    ciphertext: hex(c, 48),
  };
}
export interface HybridPqKeystoreOptions {
  suite?: KemSuite;
  publicKey: Uint8Array;
  secretKey: Uint8Array;
  fallbackBackend?: KeystoreBackend;
  allowLegacyDecrypt?: boolean;
}
export class HybridPqKeystoreBackend implements KeystoreBackend {
  readonly id: string;
  readonly suite: KemSuite;
  private readonly opts: HybridPqKeystoreOptions;
  constructor(opts: HybridPqKeystoreOptions) {
    this.suite = opts.suite === undefined ? KEM1024 : opts.suite;
    requireSuite(this.suite, "kem");
    this.id = `hybrid-pqc:${this.suite}`;
    this.opts = {
      ...opts,
      publicKey: Uint8Array.from(opts.publicKey),
      secretKey: Uint8Array.from(opts.secretKey),
    };
    const probe = sealHybridEnvelope(this.suite, this.opts.publicKey, new Uint8Array());
    openHybridEnvelope(probe, this.opts.secretKey);
  }
  encrypt(privateKey: string, context?: KeystoreContext): EncryptedKey {
    if (
      typeof privateKey !== "string" ||
      !privateKey ||
      privateKey.length > 65536 ||
      new TextEncoder().encode(privateKey).length > 65536
    )
      reject();
    const ad = aad(this.suite, context, "stwd/record"),
      dek = randomBytes(32);
    try {
      const iv = randomBytes(12),
        cipher = createCipheriv("aes-256-gcm", dek, iv);
      cipher.setAAD(ad);
      return {
        ciphertext: cipher.update(privateKey, "utf8", "hex") + cipher.final("hex"),
        iv: iv.toString("hex"),
        tag: cipher.getAuthTag().toString("hex"),
        salt: encode(sealHybridEnvelope(this.suite, this.opts.publicKey, dek, ad)),
      };
    } finally {
      dek.fill(0);
    }
  }
  async decrypt(record: EncryptedKey, context?: KeystoreContext): Promise<string> {
    try {
      const ad = aad(this.suite, context, "stwd/record");
      if (!record.salt.startsWith(prefix)) {
        if (
          this.opts.allowLegacyDecrypt !== true ||
          this.opts.fallbackBackend?.id !== "aes-256-gcm@scrypt" ||
          Object.keys(record).some((k) => !["ciphertext", "iv", "tag", "salt"].includes(k))
        )
          reject();
        hex(record.salt, 16);
        hex(record.iv, 16);
        hex(record.tag, 16);
        hex(record.ciphertext, 1, 65536);
        return await this.opts.fallbackBackend.decrypt(record, context);
      }
      const iv = hex(record.iv, 12),
        tag = hex(record.tag, 16),
        ct = hex(record.ciphertext, 1, 65536);
      const dek = openHybridEnvelope(decode(record.salt, this.suite), this.opts.secretKey, ad);
      try {
        const decipher = createDecipheriv("aes-256-gcm", dek, iv);
        decipher.setAAD(ad);
        decipher.setAuthTag(tag);
        return decipher.update(ct, undefined, "utf8") + decipher.final("utf8");
      } finally {
        dek.fill(0);
      }
    } catch {
      return reject();
    }
  }
  async rewrapRecord(record: EncryptedKey, context: KeystoreContext) {
    return this.encrypt(await this.decrypt(record, context), context);
  }
}
export function sealPqBackupBundle(
  suite: KemSuite,
  publicKey: Uint8Array,
  bundle: Uint8Array,
  context: KeystoreContext,
) {
  return sealHybridEnvelope(suite, publicKey, bundle, aad(suite, context, "stwd/backup"));
}
export function openPqBackupBundle(
  envelope: HybridEnvelope,
  secretKey: Uint8Array,
  context: KeystoreContext,
) {
  return openHybridEnvelope(envelope, secretKey, aad(envelope.suite, context, "stwd/backup"));
}
