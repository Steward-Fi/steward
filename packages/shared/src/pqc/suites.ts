export const KEM768 = "x25519-mlkem768-hkdf-sha384-aes256gcm-v1";
export const KEM1024 = "x25519-mlkem1024-hkdf-sha384-aes256gcm-v1";
export type KemSuite = typeof KEM768 | typeof KEM1024;
export type SignatureSuite =
  | "ed25519-mldsa65-v1"
  | "ed25519-mldsa87-v1"
  | "ml-dsa-65"
  | "ml-dsa-87"
  | "slh-dsa-sha2-128s";
export type PqSuite = KemSuite | SignatureSuite;
export type SuiteLifecycle = "active" | "deprecated" | "retired";
export interface CryptoAgilityPolicy {
  readonly allowedSuites: readonly PqSuite[];
}
const registry = new Map<string, readonly ["kem" | "signature" | "legacy", SuiteLifecycle]>([
  [KEM768, ["kem", "active"]],
  [KEM1024, ["kem", "active"]],
  ...(
    [
      "ed25519-mldsa65-v1",
      "ed25519-mldsa87-v1",
      "ml-dsa-65",
      "ml-dsa-87",
      "slh-dsa-sha2-128s",
    ] as const
  ).map((id) => [id, ["signature", "active"]] as const),
  ["aes-256-gcm@scrypt", ["legacy", "deprecated"]],
]);
export function requireSuite(
  id: PqSuite,
  kind: "kem" | "signature",
  policy?: CryptoAgilityPolicy,
): void {
  const entry = registry.get(id);
  if (
    !entry ||
    entry[0] !== kind ||
    entry[1] !== "active" ||
    (policy !== undefined &&
      (!Array.isArray(policy.allowedSuites) || !policy.allowedSuites.includes(id)))
  )
    throw new Error("Suite not permitted");
}
