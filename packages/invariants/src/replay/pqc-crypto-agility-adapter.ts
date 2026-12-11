/**
 * Replay adapter: `quint/pqc_crypto_agility.qnt` against the real
 * `@stwd/shared/pqc` primitives and the real `@stwd/vault`
 * `HybridPqKeystoreBackend`.
 *
 * Model level 3 maps to the X25519 + ML-KEM-768 suite and level 5 to the
 * X25519 + ML-KEM-1024 suite. Every transition runs real cryptography:
 *
 * - `rewrap3` / `rewrap5` / `wrapRetired`: real `rewrapHybridEnvelope`
 *   (suite registry, policy allowlist, downgrade rejection, authenticated
 *   open, fresh seal). A successful rewrap also migrates the keystore record
 *   through real `HybridPqKeystoreBackend` instances for the old and new suite.
 * - `open`: real `openHybridEnvelope` plus a strict backend `decrypt` of the
 *   current record, both checked against the original plaintext.
 * - `openLegacyDisabled` / `openLegacyMigration`: a real scrypt `KeyStore`
 *   record read through `HybridPqKeystoreBackend` with legacy decrypt off or
 *   on; a migration must re-seal into the hybrid format.
 * - `verify*`: real `verifyPq` over hybrid Ed25519 + ML-DSA-65 and pure
 *   ML-DSA-65 signatures, including hybrid signatures where only one half is
 *   valid.
 *
 * The level, prior level, operation and verdict are compared with the model
 * after every step. Mutants replace a single protocol seam in the adapter with
 * a plausible regression built from the same real primitives.
 */
import { createPublicKey, verify as nodeVerify, randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { isBuiltin } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  generateHybridKemKeypair,
  generatePqSigningKeypair,
  type HybridEnvelope,
  KEM768,
  KEM1024,
  type KemSuite,
  openHybridEnvelope,
  RETIRED_KEM_EXAMPLE,
  rewrapHybridEnvelope,
  type SignatureSuite,
  sealHybridEnvelope,
  signPq,
  verifyPq,
} from "@stwd/shared/pqc";
import {
  backendFromKeyStore,
  type EncryptedKey,
  HybridPqKeystoreBackend,
  type HybridPqKeystoreOptions,
  KeyStore,
  type KeystoreBackend,
  type KeystoreContext,
} from "@stwd/vault";
import {
  asBool,
  asInt,
  asStr,
  type ItfState,
  type ItfTrace,
  nondetPick,
  ReplayDivergence,
} from "./itf";

export type PqcMutant =
  | "none"
  | "pqc_allow_downgrade"
  | "pqc_accept_classical_half"
  | "pqc_ignore_retired_lifecycle"
  | "pqc_skip_writer_auth"
  | "pqc_legacy_fallback_always";

export const PQC_MUTANTS: readonly PqcMutant[] = [
  "pqc_ignore_retired_lifecycle",
  "pqc_skip_writer_auth",
  "pqc_allow_downgrade",
  "pqc_accept_classical_half",
  "pqc_legacy_fallback_always",
];

const HYBRID_SIG: SignatureSuite = "ed25519-mldsa65-v1";
const PQ_SIG: SignatureSuite = "ml-dsa-65";

const CONTEXT: KeystoreContext = { tenantId: "replay-tenant", agentId: "replay-agent" };
const PRIVATE_KEY = "replay-private-key";

const encoder = new TextEncoder();

function levelOf(suite: KemSuite): number {
  if (suite === KEM768) return 3;
  if (suite === KEM1024) return 5;
  throw new Error(`Unexpected KEM suite ${String(suite)}`);
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}

/** Length-prefixed framing used by `@stwd/shared/pqc` signatures (big-endian u32). */
function frame(label: string, ...fields: Uint8Array[]): Uint8Array {
  const parts: Uint8Array[] = [];
  for (const field of [encoder.encode(label), ...fields]) {
    const n = new Uint8Array(4);
    new DataView(n.buffer).setUint32(0, field.length);
    parts.push(n, field);
  }
  return Buffer.concat(parts);
}

interface MutatedSealModule {
  sealHybridEnvelope: typeof sealHybridEnvelope;
}

interface MutatedKeystoreModule {
  HybridPqKeystoreBackend: new (opts: HybridPqKeystoreOptions) => KeystoreBackend;
}

const SHARED_ENVELOPE_PATH = fileURLToPath(
  new URL("../../../shared/src/pqc/envelope.ts", import.meta.url),
);
const SHARED_SUITES_PATH = fileURLToPath(
  new URL("../../../shared/src/pqc/suites.ts", import.meta.url),
);
const VAULT_PQC_KEYSTORE_PATH = fileURLToPath(
  new URL("../../../vault/src/pqc-keystore.ts", import.meta.url),
);

/**
 * Builds a test-only ESM bundle of the real production module with exactly one
 * source predicate replaced, failing loudly if the target snippet does not
 * appear once. Uses an ephemeral temp file under `os.tmpdir()` cleaned up in
 * `finally` and never adds bypass hooks to production code.
 */
async function loadMutatedModule<T>(
  entrypoint: string,
  targetFile: string,
  needle: string,
  replacement: string,
  label: string,
): Promise<T> {
  const expectedPath = resolve(targetFile);
  const externalSpecifiers = new Map<string, string>();
  let matched = false;
  const built = await Bun.build({
    entrypoints: [resolve(entrypoint)],
    target: "bun",
    format: "esm",
    plugins: [
      {
        name: `mutant-${label}`,
        setup(build) {
          build.onResolve({ filter: /^[^./\\]/ }, (args) => {
            if (!args.importer) return undefined;
            if (isBuiltin(args.path)) {
              return { path: args.path, external: true };
            }
            if (/^[A-Za-z]:[\\/]/.test(args.path)) return undefined;
            const resolved = Bun.resolveSync(args.path, dirname(args.importer));
            externalSpecifiers.set(args.path, pathToFileURL(resolved).href);
            return { path: args.path, external: true };
          });
          build.onLoad({ filter: /\.ts$/ }, (args) => {
            if (resolve(args.path) !== expectedPath) return undefined;
            const source = readFileSync(args.path, "utf8");
            const parts = source.split(needle);
            if (parts.length !== 2) {
              throw new Error(
                `[${label}] expected 1 occurrence of mutation target in ${expectedPath}, found ${String(parts.length - 1)}`,
              );
            }
            matched = true;
            return { contents: parts.join(replacement), loader: "ts" };
          });
        },
      },
    ],
  });
  if (!matched || !built.success || built.outputs.length === 0) {
    const logs = built.logs.map((l) => l.message).join("; ");
    throw new Error(
      `[${label}] failed to build mutated test module: ${logs || "target not loaded"}`,
    );
  }
  const rawCode = await built.outputs[0].text();
  const code = rawCode.replace(
    /(from\s+)(["'])([^"']+)\2/g,
    (full, prefix: string, _q: string, spec: string) => {
      const mapped = externalSpecifiers.get(spec);
      return mapped ? `${prefix}${JSON.stringify(mapped)}` : full;
    },
  );
  const dir = mkdtempSync(join(tmpdir(), "stwd-pqc-mutant-"));
  const outFile = join(dir, `${label}.mjs`);
  try {
    writeFileSync(outFile, code, "utf8");
    return (await import(pathToFileURL(outFile).href)) as T;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

interface Fixtures {
  readonly kem: Readonly<Record<3 | 5, { publicKey: Uint8Array; secretKey: Uint8Array }>>;
  readonly backends: Readonly<Record<3 | 5, KeystoreBackend>>;
  readonly mutatedNoWriterAuthBackends?: Readonly<Record<3 | 5, KeystoreBackend>>;
  readonly mutatedSealHybridEnvelope?: typeof sealHybridEnvelope;
  readonly writerMacKey: Uint8Array;
  readonly otherWriter: Readonly<Record<3 | 5, KeystoreBackend>>;
  readonly legacyBackend: KeystoreBackend;
  readonly legacyRecord: EncryptedKey;
  readonly plaintext: Uint8Array;
  readonly aad: Uint8Array;
  readonly message: Uint8Array;
  readonly hybridPublicKey: Uint8Array;
  readonly pqPublicKey: Uint8Array;
  readonly hybridSig: Uint8Array;
  readonly pqSig: Uint8Array;
  /** Valid Ed25519 half, ML-DSA half from a different message. */
  readonly classicalOnlySig: Uint8Array;
  /** Valid ML-DSA half, Ed25519 half from a different message. */
  readonly pqOnlyHalfSig: Uint8Array;
}

async function buildFixtures(mutant: PqcMutant): Promise<Fixtures> {
  const kem = { 3: generateHybridKemKeypair(KEM768), 5: generateHybridKemKeypair(KEM1024) };
  const writerMacKey = randomBytes(48);
  const otherKey = randomBytes(48);
  const otherWriter = {
    3: new HybridPqKeystoreBackend({ suite: KEM768, ...kem[3], writerMacKey: otherKey }),
    5: new HybridPqKeystoreBackend({ suite: KEM1024, ...kem[5], writerMacKey: otherKey }),
  };
  const backends = {
    3: new HybridPqKeystoreBackend({ suite: KEM768, ...kem[3], writerMacKey }),
    5: new HybridPqKeystoreBackend({ suite: KEM1024, ...kem[5], writerMacKey }),
  };

  let mutatedSealHybridEnvelope: typeof sealHybridEnvelope | undefined;
  if (mutant === "pqc_ignore_retired_lifecycle") {
    // Targets the lifecycle guard in packages/shared/src/pqc/suites.ts (requireSuite).
    const mod = await loadMutatedModule<MutatedSealModule>(
      SHARED_ENVELOPE_PATH,
      SHARED_SUITES_PATH,
      'if (entry.lifecycle !== "active") throw new Error("Suite lifecycle not active");',
      "/* MUTANT: pqc_ignore_retired_lifecycle */",
      "pqc_ignore_retired_lifecycle",
    );
    mutatedSealHybridEnvelope = mod.sealHybridEnvelope;
  }

  let mutatedNoWriterAuthBackends: Readonly<Record<3 | 5, KeystoreBackend>> | undefined;
  if (mutant === "pqc_skip_writer_auth") {
    // Targets the constant-time writer MAC check in packages/vault/src/pqc-keystore.ts (decrypt).
    const mod = await loadMutatedModule<MutatedKeystoreModule>(
      VAULT_PQC_KEYSTORE_PATH,
      VAULT_PQC_KEYSTORE_PATH,
      "if (writerMac.length !== expectedMac.length || !timingSafeEqual(writerMac, expectedMac)) {",
      "if (false /* MUTANT: pqc_skip_writer_auth */) {",
      "pqc_skip_writer_auth",
    );
    mutatedNoWriterAuthBackends = {
      3: new mod.HybridPqKeystoreBackend({ suite: KEM768, ...kem[3], writerMacKey }),
      5: new mod.HybridPqKeystoreBackend({ suite: KEM1024, ...kem[5], writerMacKey }),
    };
  }

  const legacyBackend = backendFromKeyStore(new KeyStore("replay", "01".repeat(32)));
  const message = encoder.encode("stwd replay message");
  const other = encoder.encode("stwd replay other message");
  const hybrid = generatePqSigningKeypair(HYBRID_SIG);
  const pq = generatePqSigningKeypair(PQ_SIG);
  const hybridSig = signPq(HYBRID_SIG, hybrid.secretKey, message);
  const otherSig = signPq(HYBRID_SIG, hybrid.secretKey, other);
  return {
    kem,
    backends,
    mutatedNoWriterAuthBackends,
    mutatedSealHybridEnvelope,
    writerMacKey,
    otherWriter,
    legacyBackend,
    legacyRecord: legacyBackend.encrypt(PRIVATE_KEY, CONTEXT) as EncryptedKey,
    plaintext: encoder.encode(PRIVATE_KEY),
    aad: encoder.encode("stwd replay aad"),
    message,
    hybridPublicKey: hybrid.publicKey,
    pqPublicKey: pq.publicKey,
    hybridSig,
    pqSig: signPq(PQ_SIG, pq.secretKey, message),
    classicalOnlySig: Buffer.concat([hybridSig.subarray(0, 64), otherSig.subarray(64)]),
    pqOnlyHalfSig: Buffer.concat([otherSig.subarray(0, 64), hybridSig.subarray(64)]),
  };
}

class PqcSut {
  level = 3;
  prior = 3;
  operation = "init";
  accepted = true;
  private envelope: HybridEnvelope;
  private record: EncryptedKey;

  constructor(
    private readonly fx: Fixtures,
    private readonly mutant: PqcMutant,
  ) {
    this.envelope = sealHybridEnvelope(KEM768, fx.kem[3].publicKey, fx.plaintext, fx.aad);
    this.record = fx.backends[3].encrypt(PRIVATE_KEY, CONTEXT) as EncryptedKey;
  }

  private rewrap(target: KemSuite, publicKey: Uint8Array): HybridEnvelope {
    const sk = this.fx.kem[this.level as 3 | 5].secretKey;
    if (this.mutant === "pqc_allow_downgrade") {
      // MUTANT: rewrap opens and re-seals without the suite downgrade check.
      return sealHybridEnvelope(
        target,
        publicKey,
        openHybridEnvelope(this.envelope, sk, this.fx.aad),
        this.fx.aad,
      );
    }
    return rewrapHybridEnvelope(this.envelope, sk, target, publicKey, this.fx.aad);
  }

  private async tryRewrap(target: KemSuite, targetLevel: 3 | 5): Promise<boolean> {
    let next: HybridEnvelope;
    try {
      next = this.rewrap(target, this.fx.kem[targetLevel].publicKey);
    } catch {
      return false;
    }
    const opened = openHybridEnvelope(next, this.fx.kem[targetLevel].secretKey, this.fx.aad);
    if (!sameBytes(opened, this.fx.plaintext)) throw new Error("rewrapped envelope lost plaintext");
    const key = await this.fx.backends[this.level as 3 | 5].decrypt(this.record, CONTEXT);
    this.record = (await this.fx.backends[targetLevel].encrypt(key, CONTEXT)) as EncryptedKey;
    this.envelope = next;
    this.level = levelOf(next.suite);
    return true;
  }

  private async open(): Promise<boolean> {
    try {
      const sk = this.fx.kem[this.level as 3 | 5].secretKey;
      const opened = openHybridEnvelope(this.envelope, sk, this.fx.aad);
      const key = await this.fx.backends[this.level as 3 | 5].decrypt(this.record, CONTEXT);
      return (
        sameBytes(opened, this.fx.plaintext) && sameBytes(encoder.encode(key), this.fx.plaintext)
      );
    } catch {
      return false;
    }
  }

  private async openLegacy(migration: boolean): Promise<boolean> {
    const lvl = this.level as 3 | 5;
    const backend = new HybridPqKeystoreBackend({
      suite: lvl === 5 ? KEM1024 : KEM768,
      ...this.fx.kem[lvl],
      writerMacKey: this.fx.writerMacKey,
      fallbackBackend: this.fx.legacyBackend,
      // MUTANT: legacy decrypt is enabled regardless of the migration switch.
      allowLegacyDecrypt: migration || this.mutant === "pqc_legacy_fallback_always",
    });
    let migrated: EncryptedKey;
    try {
      migrated = await backend.rewrapRecord(this.fx.legacyRecord, CONTEXT);
    } catch {
      return false;
    }
    // A migration must land in the hybrid format readable by a strict backend.
    if (!migrated.salt.startsWith("pqc:v1:")) throw new Error("migration stayed classical");
    if ((await this.fx.backends[lvl].decrypt(migrated, CONTEXT)) !== PRIVATE_KEY) {
      throw new Error("migration lost key material");
    }
    return true;
  }

  private verifyHybrid(sig: Uint8Array): boolean {
    if (verifyPq(HYBRID_SIG, this.fx.hybridPublicKey, this.fx.message, sig)) return true;
    if (this.mutant !== "pqc_accept_classical_half") return false;
    // MUTANT: a hybrid signature is accepted when only the Ed25519 half verifies.
    const pk = createPublicKey({
      key: {
        kty: "OKP",
        crv: "Ed25519",
        x: Buffer.from(this.fx.hybridPublicKey.subarray(0, 32)).toString("base64url"),
      },
      format: "jwk",
    });
    const msg = frame(
      "stwd/signature/v1",
      encoder.encode(HYBRID_SIG),
      new Uint8Array(),
      this.fx.message,
    );
    return nodeVerify(null, msg, pk, sig.subarray(0, 64));
  }

  private wrapRetired(): boolean {
    const seal =
      this.mutant === "pqc_ignore_retired_lifecycle"
        ? this.fx.mutatedSealHybridEnvelope
        : sealHybridEnvelope;
    if (!seal) throw new Error("missing mutated sealHybridEnvelope fixture");
    try {
      seal(RETIRED_KEM_EXAMPLE, this.fx.kem[5].publicKey, this.fx.plaintext, this.fx.aad);
      return true;
    } catch {
      return false;
    }
  }

  private async openTampered(lvl: 3 | 5): Promise<boolean> {
    // Forged record sealed by an unauthorized writer to the victim's recipient key and context.
    const candidate = (await this.fx.otherWriter[lvl].encrypt(
      "other fixture",
      CONTEXT,
    )) as EncryptedKey;
    const backend =
      this.mutant === "pqc_skip_writer_auth"
        ? this.fx.mutatedNoWriterAuthBackends?.[lvl]
        : this.fx.backends[lvl];
    if (!backend) throw new Error("missing mutated keystore backend fixture");
    try {
      await backend.decrypt(candidate, CONTEXT);
      return true;
    } catch {
      return false;
    }
  }

  async apply(op: string): Promise<void> {
    const before = this.level;
    const lvl = before as 3 | 5;
    const stored = JSON.stringify([this.envelope, this.record]);
    let ok: boolean;
    switch (op) {
      case "rewrap3":
        ok = await this.tryRewrap(KEM768, 3);
        break;
      case "rewrap5":
        ok = await this.tryRewrap(KEM1024, 5);
        break;
      case "wrapRetired":
        ok = this.wrapRetired();
        break;
      case "openWrongContext":
        try {
          await this.fx.backends[lvl].decrypt(this.record, {
            ...CONTEXT,
            tenantId: "other-tenant",
          });
          ok = true;
        } catch {
          ok = false;
        }
        break;
      case "openTampered":
        ok = await this.openTampered(lvl);
        break;
      case "open":
        ok = await this.open();
        break;
      case "openLegacyDisabled":
        ok = await this.openLegacy(false);
        break;
      case "openLegacyMigration":
        ok = await this.openLegacy(true);
        break;
      case "verifyHybridBoth":
        ok = this.verifyHybrid(this.fx.hybridSig);
        break;
      case "verifyPqOnly":
        ok = verifyPq(PQ_SIG, this.fx.pqPublicKey, this.fx.message, this.fx.pqSig);
        break;
      case "verifyHybridClassical":
        ok = this.verifyHybrid(this.fx.classicalOnlySig);
        break;
      case "verifyHybridPq":
        ok = this.verifyHybrid(this.fx.pqOnlyHalfSig);
        break;
      default:
        throw new Error(`unknown operation '${op}'`);
    }
    if (!ok && (stored !== JSON.stringify([this.envelope, this.record]) || !(await this.open())))
      throw new Error("Rejected operation changed stored data or plaintext");
    this.prior = before;
    this.operation = op;
    this.accepted = ok;
  }
}

function fail(trace: ItfTrace, state: ItfState, detail: string): never {
  throw new ReplayDivergence(
    `[pqc_crypto_agility] divergence in ${trace.source} at state ${String(state.index)} (${String(state.vars.operation)}): ${detail}`,
  );
}

function compare(trace: ItfTrace, state: ItfState, sut: PqcSut): void {
  const v = state.vars;
  const eq = (what: string, model: unknown, impl: unknown) => {
    if (model !== impl) fail(trace, state, `${what}: model=${String(model)} impl=${String(impl)}`);
  };
  eq("operation", asStr(v.operation, "operation"), sut.operation);
  eq("accepted", asBool(v.accepted, "accepted"), sut.accepted);
  eq("level", asInt(v.level, "level"), sut.level);
  eq("prior", asInt(v.prior, "prior"), sut.prior);
}

/**
 * Replays every step of every trace (MBT runs and `quint test` witnesses)
 * through the real PQC envelope, signature, and keystore code.
 */
export async function replayPqcCryptoAgility(
  traces: readonly ItfTrace[],
  mutant: PqcMutant,
): Promise<{ steps: number; outcomes: Record<string, number> }> {
  const fx = await buildFixtures(mutant);
  let steps = 0;
  const outcomes: Record<string, number> = {};
  for (const trace of traces) {
    const sut = new PqcSut(fx, mutant);
    for (const state of trace.states) {
      const op = asStr(state.vars.operation, "operation");
      if (state.index === 0) {
        if (op !== "init") fail(trace, state, `first state is '${op}', expected init`);
      } else {
        // MBT traces also record the nondeterministic pick; it must agree.
        const pick = nondetPick(state, "op");
        if (pick !== undefined && pick !== op) {
          throw new Error(`trace ${trace.source} pick '${String(pick)}' != operation '${op}'`);
        }
        await sut.apply(op);
      }
      compare(trace, state, sut);
      const key = `${op}:${sut.accepted ? "accepted" : "rejected"}`;
      outcomes[key] = (outcomes[key] ?? 0) + 1;
      steps += 1;
    }
  }
  return { steps, outcomes };
}
