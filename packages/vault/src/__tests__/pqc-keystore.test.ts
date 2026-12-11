import { expect, test } from "bun:test";
import { generateHybridKemKeypair, KEM1024 } from "@stwd/shared/pqc";
import { KeyStore } from "../keystore";
import { backendFromKeyStore } from "../keystore-backend";
import { HybridPqKeystoreBackend, openPqBackupBundle, sealPqBackupBundle } from "../pqc-keystore";

test("record migration is explicit and scoped; unknown formats never fall back", async () => {
  const keys = generateHybridKemKeypair(KEM1024),
    legacy = backendFromKeyStore(new KeyStore("test", "01".repeat(32))),
    ctx = { tenantId: "org", agentId: "agent", venue: "a" };
  const old = await legacy.encrypt("key", ctx),
    strict = new HybridPqKeystoreBackend({ ...keys, fallbackBackend: legacy });
  await expect(strict.decrypt(old, ctx)).rejects.toThrow();
  const backend = new HybridPqKeystoreBackend({
    ...keys,
    fallbackBackend: legacy,
    allowLegacyDecrypt: true,
  });
  const next = await backend.rewrapRecord(old, ctx);
  expect(await strict.decrypt(next, ctx)).toBe("key");
  await expect(backend.decrypt({ ...next, salt: "malformed" }, ctx)).rejects.toThrow();
  await expect(strict.decrypt(next, { ...ctx, venue: "b" })).rejects.toThrow();
  const plain = Uint8Array.of(1),
    backup = sealPqBackupBundle(KEM1024, keys.publicKey, plain, ctx);
  expect(openPqBackupBundle(backup, keys.secretKey, ctx)).toEqual(plain);
  expect(() => openPqBackupBundle(backup, keys.secretKey, { ...ctx, tenantId: "org2" })).toThrow();
});
