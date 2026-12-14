/**
 * Extra rule for agent ids chosen by a caller at creation time.
 *
 * Delegation grants and audit events record the tenant API key as "api-key"
 * and internal actors as "system" / "platform" / "user"; users are identified
 * by uuids. Agent ids share one global namespace with none of these, so an
 * agent created with such an id would read as that principal anywhere an id
 * is compared without its type. Routes that honor a caller-chosen id apply
 * this check in addition to `isValidAgentId`, which is deliberately left
 * unchanged because it also validates existing ids everywhere.
 */

const RESERVED_AGENT_IDS: ReadonlySet<string> = new Set(["api-key", "system", "platform", "user"]);

/** Any RFC 4122 layout, any version or variant nibble. */
const UUID_SHAPED_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export const AGENT_ID_RESERVED_CODE = "AGENT_ID_RESERVED";

/** Returns null when the id may be assigned, else a stable error message. */
export function reservedAgentIdReason(id: string): string | null {
  if (RESERVED_AGENT_IDS.has(id.toLowerCase())) {
    return `Agent id "${id}" is reserved for a non-agent principal`;
  }
  if (UUID_SHAPED_RE.test(id)) {
    return `Agent id "${id}" is uuid-shaped; uuids are reserved for user ids`;
  }
  return null;
}
