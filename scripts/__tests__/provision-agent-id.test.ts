import { describe, expect, test } from "bun:test";
import { ensureProvisionedAgent, type ProvisionAgentVault } from "../lib/provision-agent-id";

interface Agent {
  id: string;
}

function fakeVault(existing: string[], raceOn?: string) {
  const ids = new Set(existing);
  const created: string[] = [];
  const store: ProvisionAgentVault<Agent> & { created: string[] } = {
    created,
    async getAgent(_tenantId, agentId) {
      return ids.has(agentId) ? { id: agentId } : undefined;
    },
    async createAgent(_tenantId, agentId) {
      if (agentId === raceOn) {
        ids.add(agentId);
        throw new Error(`Agent ${agentId} already exists`);
      }
      created.push(agentId);
      ids.add(agentId);
      return { id: agentId };
    },
  };
  return store;
}

describe("provision-agent id rule", () => {
  test("creates an ordinary new agent", async () => {
    const store = fakeVault([]);
    expect(await ensureProvisionedAgent(store, "default", "sol", "0xabc")).toEqual({
      agent: { id: "sol" },
      created: true,
    });
    expect(store.created).toEqual(["sol"]);
  });

  test("refuses reserved principal names and uuid-shaped new ids before creating", async () => {
    for (const id of ["api-key", "System", "PLATFORM", "user", crypto.randomUUID()]) {
      const store = fakeVault([]);
      await expect(ensureProvisionedAgent(store, "default", id, "0xabc")).rejects.toThrow(
        /reserved|uuid-shaped/,
      );
      expect(store.created).toEqual([]);
    }
  });

  test("still reuses an existing agent whatever its id", async () => {
    const legacy = crypto.randomUUID();
    for (const id of ["api-key", legacy, "sol"]) {
      const store = fakeVault([id]);
      expect(await ensureProvisionedAgent(store, "default", id, "0xabc")).toEqual({
        agent: { id },
        created: false,
      });
      expect(store.created).toEqual([]);
    }
  });

  test("reuses the agent when another provisioner wins the create race", async () => {
    const store = fakeVault([], "sol");
    expect(await ensureProvisionedAgent(store, "default", "sol", "0xabc")).toEqual({
      agent: { id: "sol" },
      created: false,
    });
  });
});
