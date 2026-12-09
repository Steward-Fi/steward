/**
 * chain-rpc.ts - Explicit per-chain EVM RPC resolution, readiness preflight
 * and endpoint redaction.
 *
 * Configuration (read by the API custody authority, passed in via VaultConfig):
 *   STEWARD_EVM_RPC_URL_<chainId>            explicit endpoint for one EVM chain
 *   STEWARD_REQUIRE_EXPLICIT_RPC_CHAIN_IDS   comma list of chain ids (or `*` for
 *                                            every EVM chain) that MUST use an
 *                                            explicit https endpoint. Default
 *                                            empty: legacy behaviour.
 *
 * For a chain in the required set there is no fallback to the built-in public
 * endpoints or to the tenant-wide RPC_URL. A missing or non-https endpoint
 * throws {@link ChainRpcNotConfiguredError} before any key is decrypted. The
 * thrown message names the chain id and the env key, never the configured
 * value. Configured endpoint values usually carry a provider key: they must
 * never be logged or returned; use {@link redactRpcEndpoints} at boundaries.
 */

export const EXPLICIT_RPC_ENV_PREFIX = "STEWARD_EVM_RPC_URL_";
export const REQUIRE_EXPLICIT_RPC_CHAIN_IDS_ENV = "STEWARD_REQUIRE_EXPLICIT_RPC_CHAIN_IDS";

/** `"all"` means every EVM chain requires an explicit endpoint. */
export type RequiredExplicitRpcChains = ReadonlySet<number> | "all";

export interface ChainRpcConfig {
  /** Tenant-wide legacy endpoint (RPC_URL). */
  rpcUrl?: string;
  /** Explicit per-chain endpoints keyed by chain id (STEWARD_EVM_RPC_URL_<id>). */
  chainRpcUrls?: Readonly<Record<number, string | undefined>>;
  /** Chains that fail closed without an explicit https endpoint. */
  requireExplicitRpcChainIds?: RequiredExplicitRpcChains;
}

export class ChainRpcNotConfiguredError extends Error {
  readonly code = "rpc_endpoint_not_configured";

  constructor(
    readonly chainId: number,
    reason: "missing" | "invalid" | "insecure",
  ) {
    const envKey = chainRpcEnvKey(chainId);
    const detail =
      reason === "missing"
        ? `set ${envKey}`
        : reason === "invalid"
          ? `${envKey} is not a valid URL`
          : `${envKey} must be an https URL`;
    super(
      `RPC endpoint not configured for chainId ${chainId}: ${detail} (no public fallback for this chain)`,
    );
    this.name = "ChainRpcNotConfiguredError";
  }
}

export function isChainRpcNotConfiguredError(error: unknown): error is ChainRpcNotConfiguredError {
  try {
    return error instanceof ChainRpcNotConfiguredError;
  } catch {
    return false;
  }
}

export function chainRpcEnvKey(chainId: number): string {
  return `${EXPLICIT_RPC_ENV_PREFIX}${chainId}`;
}

function isSolanaChainId(chainId: number): boolean {
  return chainId === 101 || chainId === 102;
}

/**
 * Parse STEWARD_REQUIRE_EXPLICIT_RPC_CHAIN_IDS. Empty/unset -> empty set.
 * `*` or `all` -> "all". Non-integer entries throw so a typo cannot silently
 * disable fail-closed behaviour for a chain the operator meant to protect.
 */
export function parseRequiredExplicitRpcChainIds(
  raw: string | undefined,
): RequiredExplicitRpcChains {
  const trimmed = raw?.trim() ?? "";
  if (trimmed === "") return new Set();
  if (trimmed === "*" || trimmed.toLowerCase() === "all") return "all";
  const ids = new Set<number>();
  for (const entry of trimmed.split(",")) {
    const value = entry.trim();
    if (value === "") continue;
    if (!/^\d+$/.test(value) || !Number.isSafeInteger(Number(value)) || Number(value) <= 0) {
      throw new Error(`${REQUIRE_EXPLICIT_RPC_CHAIN_IDS_ENV} must be a comma list of chain ids`);
    }
    ids.add(Number(value));
  }
  return ids;
}

/**
 * Read explicit per-chain endpoints for `chainIds` (plus every listed
 * required chain) and the required set from an env getter. Values are passed
 * through untouched; validation happens at resolve time so a bad value fails
 * the specific chain instead of process start.
 */
export function chainRpcConfigFromEnv(
  get: (name: string) => string | undefined,
  chainIds: Iterable<number>,
): Required<Pick<ChainRpcConfig, "chainRpcUrls" | "requireExplicitRpcChainIds">> {
  const requireExplicitRpcChainIds = parseRequiredExplicitRpcChainIds(
    get(REQUIRE_EXPLICIT_RPC_CHAIN_IDS_ENV),
  );
  const ids = new Set(chainIds);
  if (requireExplicitRpcChainIds !== "all") {
    for (const id of requireExplicitRpcChainIds) ids.add(id);
  }
  const chainRpcUrls: Record<number, string | undefined> = {};
  for (const id of ids) {
    const value = get(chainRpcEnvKey(id));
    if (typeof value === "string" && value.trim() !== "") chainRpcUrls[id] = value;
  }
  return { chainRpcUrls, requireExplicitRpcChainIds };
}

export function requiresExplicitRpc(chainId: number, config: ChainRpcConfig): boolean {
  if (isSolanaChainId(chainId)) return false;
  const required = config.requireExplicitRpcChainIds;
  if (!required) return false;
  return required === "all" || required.has(chainId);
}

function parseExplicitUrl(chainId: number, raw: string, requireHttps: boolean): string {
  let parsed: URL;
  try {
    parsed = new URL(raw.trim());
  } catch {
    throw new ChainRpcNotConfiguredError(chainId, "invalid");
  }
  if (parsed.hostname.length === 0) throw new ChainRpcNotConfiguredError(chainId, "invalid");
  if (parsed.protocol === "https:") return parsed.toString();
  if (!requireHttps && parsed.protocol === "http:") return parsed.toString();
  throw new ChainRpcNotConfiguredError(chainId, requireHttps ? "insecure" : "invalid");
}

/**
 * Resolve the EVM RPC endpoint for `chainId`.
 *
 * 1. An explicit STEWARD_EVM_RPC_URL_<chainId> always wins (https required for
 *    chains in the required set, http(s) otherwise).
 * 2. Chains in the required set with no explicit endpoint throw.
 * 3. Every other chain keeps legacy behaviour: built-in public default, then
 *    the tenant-wide `rpcUrl`. May return undefined.
 */
export function resolveEvmRpcUrl(
  chainId: number,
  config: ChainRpcConfig,
  publicDefaults: Readonly<Record<number, string>> = {},
): string | undefined {
  const required = requiresExplicitRpc(chainId, config);
  const explicit = config.chainRpcUrls?.[chainId];
  if (typeof explicit === "string" && explicit.trim() !== "") {
    return parseExplicitUrl(chainId, explicit, required);
  }
  if (required) throw new ChainRpcNotConfiguredError(chainId, "missing");
  return publicDefaults[chainId] ?? config.rpcUrl;
}

/**
 * Readiness preflight. Throws the same deterministic error as
 * {@link resolveEvmRpcUrl} for a required chain without a usable endpoint.
 * Solana chain ids are a no-op. Callers run this before reserving an action,
 * claiming an approval or decrypting a key, so a configuration error changes
 * no state and the identical request succeeds once the operator fixes it.
 */
export function assertChainRpcReady(chainId: number, config: ChainRpcConfig): void {
  if (isSolanaChainId(chainId)) return;
  resolveEvmRpcUrl(chainId, config);
}

export const RPC_ENDPOINT_REDACTED = "[redacted-rpc-endpoint]";

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function stripTrailingSlashes(value: string): string {
  let end = value.length;
  while (end > 0 && value.charCodeAt(end - 1) === 47) {
    end -= 1;
  }
  return end === value.length ? value : value.slice(0, end);
}

/**
 * Redact every configured endpoint from `text` by exact match (the full URL,
 * its host, path, query and credential-length path/query fragments, plain and
 * URI-encoded), then strip any remaining http(s)/ws(s) URL by pattern.
 * Idempotent.
 */
export function redactRpcEndpoints(
  text: string,
  configuredUrls: Iterable<string | undefined> = [],
): string {
  const literals: string[] = [];
  for (const raw of configuredUrls) {
    if (typeof raw !== "string") continue;
    const trimmed = raw.trim();
    if (trimmed.length === 0) continue;
    literals.push(trimmed, stripTrailingSlashes(trimmed));
    try {
      const parsed = new URL(trimmed);
      const parsedString = parsed.toString();
      literals.push(parsedString, stripTrailingSlashes(parsedString));
      if (parsed.host.length > 0) literals.push(parsed.host);
      if (parsed.username.length >= 4) literals.push(parsed.username);
      if (parsed.password.length >= 4) literals.push(parsed.password);
      if (parsed.pathname.length > 1) {
        literals.push(parsed.pathname);
        for (const segment of parsed.pathname.split("/")) {
          if (segment.length >= 8) literals.push(segment);
        }
      }
      if (parsed.search.length > 1) {
        literals.push(parsed.search);
        for (const value of parsed.searchParams.values()) {
          if (value.length >= 8) literals.push(value);
        }
      }
    } catch {
      // Not a URL: the literal is still redacted below.
    }
  }
  let out = text;
  for (const literal of [...new Set(literals)]
    .filter((l) => l.length > 0)
    .sort((a, b) => b.length - a.length)) {
    out = out.replace(new RegExp(escapeRegExp(literal), "g"), RPC_ENDPOINT_REDACTED);
    const encoded = encodeURIComponent(literal);
    if (encoded !== literal) {
      out = out.replace(new RegExp(escapeRegExp(encoded), "g"), RPC_ENDPOINT_REDACTED);
    }
  }
  return out.replace(/\b(?:https?|wss?):\/\/[^\s"'`<>()[\]]+/gi, RPC_ENDPOINT_REDACTED);
}

/**
 * Rebuild `error` as a plain Error whose message (and up to five levels of
 * cause) has been passed through {@link redactRpcEndpoints}. The original is
 * deliberately not kept as `cause`: transport libraries attach the endpoint
 * to `details`, `metaMessages` and `cause`.
 */
export function redactRpcError(
  error: unknown,
  configuredUrls: Iterable<string | undefined>,
): Error {
  if (isChainRpcNotConfiguredError(error)) return error;
  const urls = [...configuredUrls];
  const parts: string[] = [];
  let current: unknown = error;
  try {
    for (let depth = 0; depth < 5 && current !== undefined && current !== null; depth++) {
      if (current instanceof Error) {
        if (typeof current.message === "string" && current.message.length > 0) {
          parts.push(current.message);
        }
        current = current.cause;
      } else {
        if (typeof current === "string") parts.push(current);
        break;
      }
    }
  } catch {
    // Hostile getters reduce to whatever was collected so far.
  }
  return new Error(redactRpcEndpoints(parts.join(" | ") || "RPC request failed", urls));
}
