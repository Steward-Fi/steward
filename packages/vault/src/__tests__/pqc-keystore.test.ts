import { describe, expect, test } from "bun:test";
import { Buffer } from "node:buffer";
import { createCipheriv, createDecipheriv, createHmac, randomBytes } from "node:crypto";
import {
  frame,
  generateHybridKemKeypair,
  generatePqSigningKeypair,
  KEM768,
  KEM1024,
  type KemSuite,
  openHybridEnvelope,
  sealHybridEnvelope,
} from "@stwd/shared/pqc";
import { type EncryptedKey, KeyStore } from "../keystore";
import {
  backendFromKeyStore,
  type KeystoreBackend,
  type KeystoreContext,
} from "../keystore-backend";
import {
  DEFAULT_BACKUP_SIGNATURE_SUITE,
  HybridPqKeystoreBackend,
  openPqBackupBundle,
  type PqBackupManifest,
  sealPqBackupBundle,
} from "../pqc-keystore";

const encoder = new TextEncoder();

function encodeField(v: string | number | null | undefined): Uint8Array {
  if (v === undefined) return Uint8Array.of(0);
  if (v === null) return Uint8Array.of(1);
  if (typeof v === "string") {
    const b = encoder.encode(v);
    const out = new Uint8Array(1 + b.length);
    out[0] = 2;
    out.set(b, 1);
    return out;
  }
  const b = encoder.encode(String(v));
  const out = new Uint8Array(1 + b.length);
  out[0] = 3;
  out.set(b, 1);
  return out;
}

/**
 * Builds a forged PQC keystore record using ONLY public recipient material
 * (`publicKey`, `suite`, `context`) and an attacker-controlled MAC key.
 */
function forgeRecordWithPublicKeyOnly(
  suite: KemSuite,
  recipientPublicKey: Uint8Array,
  attackerPrivateKey: string,
  context: KeystoreContext,
  attackerMacKey: Uint8Array,
): { record: EncryptedKey; ad: Buffer } {
  const ad = Buffer.from(
    frame(
      "stwd/record",
      Uint8Array.of(1),
      encoder.encode(suite),
      encodeField(context.tenantId),
      encodeField(context.agentId),
      encodeField(context.chainFamily),
      encodeField(context.name),
      encodeField(context.venue),
      encodeField(context.version),
    ),
  );
  const dek = randomBytes(32);
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", dek, iv);
  cipher.setAAD(ad);
  const ct = Buffer.concat([cipher.update(attackerPrivateKey, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  const env = sealHybridEnvelope(suite, recipientPublicKey, dek, ad);
  const encodedEnvelope =
    "pqc:v1:" +
    [
      env.suite,
      env.keyId,
      Buffer.from(env.ephemeral).toString("hex"),
      Buffer.from(env.encapsulation).toString("hex"),
      Buffer.from(env.nonce).toString("hex"),
      Buffer.from(env.ciphertext).toString("hex"),
    ].join(":");
  const forgedMac = createHmac("sha384", attackerMacKey)
    .update(frame("stwd/record-mac/v1", ad, encoder.encode(encodedEnvelope), iv, tag, ct))
    .digest("hex");
  return {
    ad,
    record: {
      ciphertext: ct.toString("hex"),
      iv: iv.toString("hex"),
      tag: tag.toString("hex"),
      salt: `${encodedEnvelope}:${forgedMac}`,
    },
  };
}

describe("HybridPqKeystoreBackend", () => {
  test("record migration is explicit and scoped; unknown formats never fall back", async () => {
    const keys = {
      ...generateHybridKemKeypair(KEM1024),
      writerMacKey: crypto.getRandomValues(new Uint8Array(48)),
    };
    const writerMacKey = randomBytes(32);
    const legacy = backendFromKeyStore(new KeyStore("test", "01".repeat(32)));
    const ctx: KeystoreContext = { tenantId: "org", agentId: "agent", venue: "a" };
    const old = await legacy.encrypt("key", ctx);
    const strict = new HybridPqKeystoreBackend({ ...keys, writerMacKey, fallbackBackend: legacy });
    await expect(strict.decrypt(old, ctx)).rejects.toThrow("Keystore record rejected");

    const backend = new HybridPqKeystoreBackend({
      ...keys,
      writerMacKey,
      fallbackBackend: legacy,
      allowLegacyDecrypt: true,
    });
    const next = await backend.rewrapRecord(old, ctx);
    expect(await strict.decrypt(next, ctx)).toBe("key");
    await expect(backend.decrypt({ ...next, salt: "malformed" }, ctx)).rejects.toThrow();
    await expect(strict.decrypt(next, { ...ctx, venue: "b" })).rejects.toThrow();
  });

  test("rejects missing or out-of-range writerMacKey and extra record properties", async () => {
    const keys = {
      ...generateHybridKemKeypair(KEM1024),
      writerMacKey: crypto.getRandomValues(new Uint8Array(48)),
    };
    expect(() => new HybridPqKeystoreBackend({ ...keys, writerMacKey: randomBytes(16) })).toThrow();
    expect(() => new HybridPqKeystoreBackend({ ...keys, writerMacKey: randomBytes(65) })).toThrow();

    const writerMacKey = randomBytes(32);
    const backend = new HybridPqKeystoreBackend({ ...keys, writerMacKey });
    const ctx: KeystoreContext = { tenantId: "org", agentId: "agent" };
    const record = backend.encrypt("secret-key", ctx);
    const withExtra = { ...record, extra: "injected" } as EncryptedKey;
    await expect(backend.decrypt(withExtra, ctx)).rejects.toThrow("Keystore record rejected");
  });

  test("rejects forged records created with publicKey + context but without writerMacKey", async () => {
    const keys = {
      ...generateHybridKemKeypair(KEM1024),
      writerMacKey: crypto.getRandomValues(new Uint8Array(48)),
    };
    const writerMacKey = randomBytes(32);
    const attackerMacKey = randomBytes(32);
    const backend = new HybridPqKeystoreBackend({ ...keys, writerMacKey });
    const ctx: KeystoreContext = { tenantId: "org", agentId: "agent", venue: "perp" };

    // Prove the forged record carries a genuinely valid hybrid envelope and AES-GCM ciphertext
    // under the real recipient key and context AAD, so only writer MAC authentication stops it.
    const { record: forged, ad } = forgeRecordWithPublicKeyOnly(
      KEM1024,
      keys.publicKey,
      "attacker-injected-private-key",
      ctx,
      attackerMacKey,
    );
    const parts = forged.salt.slice("pqc:v1:".length).split(":");
    const dek = openHybridEnvelope(
      {
        version: 1,
        suite: KEM1024,
        keyId: parts[1] ?? "",
        ephemeral: Buffer.from(parts[2] ?? "", "hex"),
        encapsulation: Buffer.from(parts[3] ?? "", "hex"),
        nonce: Buffer.from(parts[4] ?? "", "hex"),
        ciphertext: Buffer.from(parts[5] ?? "", "hex"),
      },
      keys.secretKey,
      ad,
    );
    const dec = createDecipheriv("aes-256-gcm", dek, Buffer.from(forged.iv, "hex"));
    dec.setAAD(ad);
    dec.setAuthTag(Buffer.from(forged.tag, "hex"));
    expect(
      dec.update(Buffer.from(forged.ciphertext, "hex"), undefined, "utf8") + dec.final("utf8"),
    ).toBe("attacker-injected-private-key");

    await expect(backend.decrypt(forged, ctx)).rejects.toThrow("Keystore record rejected");

    // Also reject tampering with every individual field of a legitimate record.
    const valid = backend.encrypt("real-key", ctx);
    const flipHex = (h: string) => (h.startsWith("0") ? `1${h.slice(1)}` : `0${h.slice(1)}`);
    await expect(
      backend.decrypt({ ...valid, ciphertext: flipHex(valid.ciphertext) }, ctx),
    ).rejects.toThrow();
    await expect(backend.decrypt({ ...valid, iv: flipHex(valid.iv) }, ctx)).rejects.toThrow();
    await expect(backend.decrypt({ ...valid, tag: flipHex(valid.tag) }, ctx)).rejects.toThrow();
    const validParts = valid.salt.split(":");
    const badEnvSalt = [...validParts];
    badEnvSalt[4] = flipHex(badEnvSalt[4] ?? "");
    await expect(backend.decrypt({ ...valid, salt: badEnvSalt.join(":") }, ctx)).rejects.toThrow();
    const badMacSalt = [...validParts];
    badMacSalt[8] = flipHex(badMacSalt[8] ?? "");
    await expect(backend.decrypt({ ...valid, salt: badMacSalt.join(":") }, ctx)).rejects.toThrow();
  });

  test("distinguishes undefined vs null venue and number vs string version in AAD", async () => {
    const keys = generateHybridKemKeypair(KEM768);
    const backend = new HybridPqKeystoreBackend({
      suite: KEM768,
      ...keys,
      writerMacKey: randomBytes(32),
    });

    const recUndefinedVenue = backend.encrypt("k1", { tenantId: "t", agentId: "a" });
    await expect(
      backend.decrypt(recUndefinedVenue, { tenantId: "t", agentId: "a", venue: null }),
    ).rejects.toThrow();
    await expect(
      backend.decrypt(recUndefinedVenue, { tenantId: "t", agentId: "a", venue: "null" }),
    ).rejects.toThrow();

    const recNumVersion = backend.encrypt("k2", { tenantId: "t", agentId: "a", version: 1 });
    expect(await backend.decrypt(recNumVersion, { tenantId: "t", agentId: "a", version: 1 })).toBe(
      "k2",
    );
    await expect(
      backend.decrypt(recNumVersion, { tenantId: "t", agentId: "a", version: "1" }),
    ).rejects.toThrow();
  });

  test("snapshots mutable context in rewrapRecord so mutations across await cannot alter AAD", async () => {
    const keys = {
      ...generateHybridKemKeypair(KEM1024),
      writerMacKey: crypto.getRandomValues(new Uint8Array(48)),
    };
    const writerMacKey = randomBytes(32);
    const baseLegacy = backendFromKeyStore(new KeyStore("test", "02".repeat(32)));
    const mutableCtx: KeystoreContext = { tenantId: "org-orig", agentId: "agent-1", venue: "v1" };
    const legacyRecord = await baseLegacy.encrypt("my-secret", { ...mutableCtx });

    const mutatingFallback: KeystoreBackend = {
      id: "aes-256-gcm@scrypt",
      encrypt: (pk, c) => baseLegacy.encrypt(pk, c),
      async decrypt(rec, c) {
        const plain = await baseLegacy.decrypt(rec, c);
        // Simulate caller mutating the context object while decrypt() is awaited.
        mutableCtx.tenantId = "org-hijacked";
        mutableCtx.venue = "v-hijacked";
        return plain;
      },
    };

    const backend = new HybridPqKeystoreBackend({
      ...keys,
      writerMacKey,
      fallbackBackend: mutatingFallback,
      allowLegacyDecrypt: true,
    });
    const rewrapped = await backend.rewrapRecord(legacyRecord, mutableCtx);

    expect(
      await backend.decrypt(rewrapped, { tenantId: "org-orig", agentId: "agent-1", venue: "v1" }),
    ).toBe("my-secret");
    await expect(
      backend.decrypt(rewrapped, {
        tenantId: "org-hijacked",
        agentId: "agent-1",
        venue: "v-hijacked",
      }),
    ).rejects.toThrow("Keystore record rejected");
  });
});

describe("signed PQ backup manifests", () => {
  test("verifies hybrid writer signature, schema, and context before opening backup", () => {
    const recipient = generateHybridKemKeypair(KEM1024);
    const writer = generatePqSigningKeypair(DEFAULT_BACKUP_SIGNATURE_SUITE);
    const otherWriter = generatePqSigningKeypair(DEFAULT_BACKUP_SIGNATURE_SUITE);
    const ctx: KeystoreContext = { tenantId: "org", agentId: "agent", venue: null, version: 2 };
    const plain = Uint8Array.of(9, 8, 7, 6);

    const manifest = sealPqBackupBundle(KEM1024, recipient.publicKey, plain, ctx, writer);
    expect(manifest.version).toBe(1);
    expect(manifest.signatureSuite).toBe(DEFAULT_BACKUP_SIGNATURE_SUITE);
    expect(openPqBackupBundle(manifest, recipient.secretKey, writer.publicKey, ctx)).toEqual(plain);

    // Wrong trusted writer public key fails closed.
    expect(() =>
      openPqBackupBundle(manifest, recipient.secretKey, otherWriter.publicKey, ctx),
    ).toThrow("Backup bundle rejected");

    // Attacker with recipient public key signing with an untrusted writer key fails closed.
    const forgedManifest = sealPqBackupBundle(
      KEM1024,
      recipient.publicKey,
      Uint8Array.of(1, 2, 3),
      ctx,
      otherWriter,
    );
    expect(() =>
      openPqBackupBundle(forgedManifest, recipient.secretKey, writer.publicKey, ctx),
    ).toThrow("Backup bundle rejected");

    // Unsigned or tampered signature fails closed.
    const badSig = manifest.signature.slice();
    badSig[0] ^= 1;
    expect(() =>
      openPqBackupBundle(
        { ...manifest, signature: badSig },
        recipient.secretKey,
        writer.publicKey,
        ctx,
      ),
    ).toThrow("Backup bundle rejected");
    expect(() =>
      openPqBackupBundle(
        { ...manifest, signature: new Uint8Array() },
        recipient.secretKey,
        writer.publicKey,
        ctx,
      ),
    ).toThrow("Backup bundle rejected");

    // Tampered manifest metadata, extra own keys, or mismatched restore context fail closed.
    expect(() =>
      openPqBackupBundle(
        { ...manifest, extra: true } as unknown as PqBackupManifest,
        recipient.secretKey,
        writer.publicKey,
        ctx,
      ),
    ).toThrow("Backup bundle rejected");
    expect(() =>
      openPqBackupBundle(manifest, recipient.secretKey, writer.publicKey, {
        ...ctx,
        tenantId: "org2",
      }),
    ).toThrow("Backup bundle rejected");
    expect(() =>
      openPqBackupBundle(manifest, recipient.secretKey, writer.publicKey, {
        ...ctx,
        venue: undefined,
      }),
    ).toThrow("Backup bundle rejected");

    // Policy allowlist is enforced on both KEM and signature suites.
    expect(() =>
      openPqBackupBundle(manifest, recipient.secretKey, writer.publicKey, ctx, {
        allowedSuites: [KEM1024],
      }),
    ).toThrow("Backup bundle rejected");
    expect(
      openPqBackupBundle(manifest, recipient.secretKey, writer.publicKey, ctx, {
        allowedSuites: [KEM1024, DEFAULT_BACKUP_SIGNATURE_SUITE],
      }),
    ).toEqual(plain);
  });

  test("rejects ill-formed UTF-16 surrogates in context and ignores Object.prototype pollution", async () => {
    const keys = generateHybridKemKeypair(KEM768);
    const writer = generatePqSigningKeypair(DEFAULT_BACKUP_SIGNATURE_SUITE);
    const backend = new HybridPqKeystoreBackend({
      suite: KEM768,
      ...keys,
      writerMacKey: randomBytes(32),
    });

    for (const bad of ["\ud800", "\udc00", "a\ud800b", "\udc00\ud800"]) {
      expect(() => backend.encrypt("k", { tenantId: bad, agentId: "a" })).toThrow();
      expect(() => backend.encrypt("k", { tenantId: "t", agentId: bad })).toThrow();
      expect(() =>
        backend.encrypt("k", { tenantId: "t", agentId: "a", chainFamily: bad }),
      ).toThrow();
      expect(() => backend.encrypt("k", { tenantId: "t", agentId: "a", name: bad })).toThrow();
      expect(() => backend.encrypt("k", { tenantId: "t", agentId: "a", venue: bad })).toThrow();
      expect(() => backend.encrypt("k", { tenantId: "t", agentId: "a", version: bad })).toThrow();
      expect(() =>
        sealPqBackupBundle(
          KEM768,
          keys.publicKey,
          Uint8Array.of(1),
          { tenantId: bad, agentId: "a" },
          writer,
        ),
      ).toThrow();
    }

    // Valid surrogate pairs remain accepted and distinct from U+FFFD.
    const emojiRec = backend.encrypt("k-emoji", { tenantId: "t-\ud83d\udd12", agentId: "a" });
    expect(await backend.decrypt(emojiRec, { tenantId: "t-\ud83d\udd12", agentId: "a" })).toBe(
      "k-emoji",
    );
    await expect(
      backend.decrypt(emojiRec, { tenantId: "t-\ufffd", agentId: "a" }),
    ).rejects.toThrow();

    // Polluting Object.prototype on absent optional fields cannot affect AAD or backup verify.
    const cleanCtx: KeystoreContext = { tenantId: "proto-t", agentId: "proto-a" };
    const cleanRec = backend.encrypt("proto-secret", cleanCtx);
    const cleanBackup = sealPqBackupBundle(
      KEM768,
      keys.publicKey,
      Uint8Array.of(4, 2),
      cleanCtx,
      writer,
    );
    Object.defineProperty(Object.prototype, "venue", {
      value: "polluted-venue",
      configurable: true,
      writable: true,
    });
    try {
      expect(await backend.decrypt(cleanRec, cleanCtx)).toBe("proto-secret");
      expect(openPqBackupBundle(cleanBackup, keys.secretKey, writer.publicKey, cleanCtx)).toEqual(
        Uint8Array.of(4, 2),
      );
    } finally {
      delete (Object.prototype as Record<string, unknown>).venue;
    }
  });
});
