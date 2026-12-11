import { type AgentProtectedConfig, agents, type getDb, tenants } from "@stwd/db";
import { and, eq } from "drizzle-orm";

type Tx = Parameters<Parameters<ReturnType<typeof getDb>["transaction"]>[0]>[0];

/** Serialize the post-insert protection update with tenant deletion. */
export async function applyProtectedAgentPosture(
  tx: Tx,
  tenantId: string,
  agentId: string,
  config: AgentProtectedConfig,
): Promise<void> {
  const [parent] = await tx
    .select({ id: tenants.id })
    .from(tenants)
    .where(eq(tenants.id, tenantId))
    .for("key share");
  if (!parent) throw new Error("Protected agent tenant no longer exists");

  const updated = await tx
    .update(agents)
    .set({ isProtected: true, protectedConfig: config, updatedAt: new Date() })
    .where(and(eq(agents.id, agentId), eq(agents.tenantId, tenantId)))
    .returning({ id: agents.id });
  if (updated.length !== 1) throw new Error("Protected agent update did not affect one agent");
}
