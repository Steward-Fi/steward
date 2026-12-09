import { isChainRpcNotConfiguredError, redactRpcEndpoints } from "@stwd/vault";

const PUBLIC_API_ERROR_MESSAGES = {
  resource_already_exists: "Resource already exists",
  resource_not_found: "Resource not found",
  unsupported_chain: "Unsupported chain",
} as const;

export type PublicApiErrorCode = keyof typeof PUBLIC_API_ERROR_MESSAGES;

/** A typed error whose public text is selected from a closed, stable table. */
export class PublicApiError extends Error {
  readonly publicMessage: string;

  constructor(readonly code: PublicApiErrorCode) {
    const publicMessage = PUBLIC_API_ERROR_MESSAGES[code];
    super(publicMessage);
    this.name = "PublicApiError";
    this.publicMessage = publicMessage;
  }
}

/**
 * Public text for a missing/invalid explicit chain RPC endpoint. Rebuilt from
 * the integer chain id only, so no configured value can ever reach a client.
 */
export function publicChainRpcNotConfiguredMessage(chainId: number): string {
  return `RPC endpoint not configured for chainId ${Number.isSafeInteger(chainId) ? chainId : "unknown"}`;
}

export function sanitizePublicError(error: unknown): string {
  if (error instanceof PublicApiError) return error.publicMessage;
  if (isChainRpcNotConfiguredError(error)) return publicChainRpcNotConfiguredMessage(error.chainId);
  return "Internal server error";
}

/**
 * Redact RPC endpoints (configured literals plus any URL by pattern) from text
 * that came out of an RPC/transport failure, before it is placed in an HTTP
 * body, a log line or a webhook payload.
 */
export function redactPublicRpcText(
  text: string,
  configuredUrls: Iterable<string | undefined> = [],
): string {
  return redactRpcEndpoints(text, configuredUrls);
}
