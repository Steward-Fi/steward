export const KEM768 = "x25519-mlkem768-hkdf-sha384-aes256gcm-v1";
export const KEM1024 = "x25519-mlkem1024-hkdf-sha384-aes256gcm-v1";
/**
 * Registered KEM suite whose lifecycle is "retired". It has the same
 * X25519 + ML-KEM-1024 key shapes as `KEM1024`, so a correctly shaped key
 * reaches the registry and is refused only because the suite is not active.
 */
export const RETIRED_KEM_EXAMPLE = "x25519-mlkem1024-hkdf-sha384-aes256gcm-v0";
export type KemSuite = typeof KEM768 | typeof KEM1024;
export type RetiredKemSuite = typeof RETIRED_KEM_EXAMPLE;
/** Any registered KEM suite identifier, active or not. */
export type KemSuiteId = KemSuite | RetiredKemSuite;
export type SignatureSuite =
  | "ed25519-mldsa65-v1"
  | "ed25519-mldsa87-v1"
  | "ml-dsa-65"
  | "ml-dsa-87"
  | "slh-dsa-sha2-128s";
export type PqSuite = KemSuiteId | SignatureSuite;
export type SuiteKind = "kem" | "signature" | "legacy";
export type SuiteLifecycle = "active" | "deprecated" | "retired";
export type KemParameterSet = "ml-kem-768" | "ml-kem-1024";
export interface CryptoAgilityPolicy {
  readonly allowedSuites: readonly PqSuite[];
}
export interface SuiteDescriptor {
  readonly id: string;
  readonly kind: SuiteKind;
  readonly lifecycle: SuiteLifecycle;
  /** ML-KEM parameter set, present for KEM suites only. */
  readonly parameterSet?: KemParameterSet;
}

const SIGNATURE_IDS = [
  "ed25519-mldsa65-v1",
  "ed25519-mldsa87-v1",
  "ml-dsa-65",
  "ml-dsa-87",
  "slh-dsa-sha2-128s",
] as const;

const registry = new Map<string, SuiteDescriptor>(
  (
    [
      { id: KEM768, kind: "kem", lifecycle: "active", parameterSet: "ml-kem-768" },
      { id: KEM1024, kind: "kem", lifecycle: "active", parameterSet: "ml-kem-1024" },
      { id: RETIRED_KEM_EXAMPLE, kind: "kem", lifecycle: "retired", parameterSet: "ml-kem-1024" },
      ...SIGNATURE_IDS.map((id) => ({ id, kind: "signature", lifecycle: "active" }) as const),
      { id: "aes-256-gcm@scrypt", kind: "legacy", lifecycle: "deprecated" },
    ] as const satisfies readonly SuiteDescriptor[]
  ).map((d) => [d.id, Object.freeze({ ...d })] as const),
);

/** Read-only registry lookup. Returns undefined for unregistered identifiers. */
export function describeSuite(id: string): SuiteDescriptor | undefined {
  return typeof id === "string" ? registry.get(id) : undefined;
}

/**
 * Throws unless `id` is registered, of the requested kind, active, and (when a
 * policy is supplied) explicitly allowed by that policy. Each check has its
 * own message so lifecycle enforcement is testable independently of kind.
 */
export function requireSuite(
  id: PqSuite,
  kind: "kem" | "signature",
  policy?: CryptoAgilityPolicy,
): SuiteDescriptor {
  const entry = describeSuite(id);
  if (!entry) throw new Error("Suite not registered");
  if (entry.kind !== kind) throw new Error("Suite kind not permitted");
  if (entry.lifecycle !== "active") throw new Error("Suite lifecycle not active");
  if (
    policy !== undefined &&
    (policy === null || !Array.isArray(policy.allowedSuites) || !policy.allowedSuites.includes(id))
  )
    throw new Error("Suite not permitted by policy");
  return entry;
}
