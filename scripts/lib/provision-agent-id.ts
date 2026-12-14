/**
 * Agent lookup-or-create for scripts/provision-agent.ts, kept free of
 * workspace runtime imports so it is testable without a database.
 *
 * An existing agent is always reused, whatever its id. A NEW agent id chosen
 * on the command line gets the same reserved principal and uuid rule as the
 * API's caller-chosen create routes, so the operator CLI cannot mint an agent
 * that reads as "api-key", "system", "platform", "user" or a user id.
 */
import { reservedAgentIdReason } from "../../packages/api/src/services/assignable-agent-id";

export interface ProvisionAgentVault<T> {
  getAgent(tenantId: string, agentId: string): Promise<T | null | undefined>;
  createAgent(tenantId: string, agentId: string, name: string, platformId: string): Promise<T>;
}

export async function ensureProvisionedAgent<T>(
  store: ProvisionAgentVault<T>,
  tenantId: string,
  agentId: string,
  ownerAddress: string,
): Promise<{ agent: T; created: boolean }> {
  const existing = await store.getAgent(tenantId, agentId);
  if (existing) return { agent: existing, created: false };
  const reserved = reservedAgentIdReason(agentId);
  if (reserved) throw new Error(reserved);
  try {
    const created = await store.createAgent(
      tenantId,
      agentId,
      agentId === "sol" ? "Sol" : agentId,
      ownerAddress,
    );
    return { agent: created, created: true };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    if (!/already exists/i.test(message)) throw err;
    // Lost a create race to another provisioner: reuse what it created.
    const raced = await store.getAgent(tenantId, agentId);
    if (!raced) throw new Error(`Agent ${agentId} already exists but could not be loaded`);
    return { agent: raced, created: false };
  }
}
