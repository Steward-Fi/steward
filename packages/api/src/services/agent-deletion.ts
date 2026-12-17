import {
  agents,
  agentWallets,
  approvalQueue,
  encryptedChainKeys,
  encryptedKeys,
  getDb,
  intents,
  LockClass,
  noteRowLock,
  pendingProxyRequests,
  policies,
  providerActionBindings,
  secretRoutes,
  spendAttempts,
  transactions,
  upstreamCredentialLeaseEvents,
  upstreamCredentialLeases,
  withOrderedMutation,
} from "@stwd/db";
import { and, eq, inArray, or, sql } from "drizzle-orm";
import type { AuditEventInput } from "./audit";

// The lease owner scrubs these states only after confirmed provider revocation
// (`revoked`/`failed`) or provider expiry (`expired`). Unknown/lost-ack outcomes
// remain `needs_attention` or `revoking`; deletion never scrubs lease material.
const TERMINAL_LEASE_STATUSES = new Set(["revoked", "expired", "failed"]);

export type AgentDeletionResult =
  | "deleted"
  | "missing"
  | "protected"
  | "blocked_by_spend_attempt"
  | "blocked_by_upstream_lease"
  | "blocked_by_executing_proxy"
  | "blocked_by_unresolved_execution";

interface DeleteAgentAuthorityInput {
  tenantId: string;
  agentId: string;
  authorizationAudit?: AuditEventInput;
  /** Runs for a successful deletion after the authorization audit was
   * appended and before the completion audit. Use it for non-transactional
   * effects such as token revocation: a failed authorization audit never
   * leaves them behind, and they stay in force if completion then fails.
   * It must not take database locks. */
  afterAuthorizationAudit?: () => Promise<void>;
  completionAudit: AuditEventInput;
  beforeDelete?: () => Promise<void>;
}

function leaseIsTerminalAndScrubbed(row: {
  status: string;
  tokenHash: string | null;
  tokenCiphertext: string | null;
  tokenIv: string | null;
  tokenAuthTag: string | null;
  tokenSalt: string | null;
}): boolean {
  return (
    TERMINAL_LEASE_STATUSES.has(row.status) &&
    row.tokenHash === null &&
    row.tokenCiphertext === null &&
    row.tokenIv === null &&
    row.tokenAuthTag === null &&
    row.tokenSalt === null
  );
}

function resultRows<T>(result: unknown): T[] {
  return (Array.isArray(result) ? result : ((result as { rows?: T[] } | null)?.rows ?? [])) as T[];
}

/**
 * Retire every local authority owned by an agent in one required-audit
 * transaction. Upstream provider credentials are deliberately not revoked or
 * relabeled here: deletion is refused until their independent lifecycle has
 * reached a terminal, secret-free state.
 */
export async function deleteAgentAuthority(
  input: DeleteAgentAuthorityInput,
): Promise<AgentDeletionResult> {
  const { tenantId, agentId } = input;
  // Canonical order (#966): fence (2), agent authority (5), agent row (7),
  // every linked transaction (8), and only then the lease, intent, proxy and
  // approval child rows (9) inside the mutation. Authorization and completion
  // evidence take the audit chain (10) last on this same handle.
  let precheck: Exclude<AgentDeletionResult, "deleted"> | undefined;
  const authorizationEvents = (): AuditEventInput[] =>
    input.authorizationAudit ? [input.authorizationAudit] : [];
  return withOrderedMutation<AgentDeletionResult>(
    tenantId,
    {
      deletionFence: true,
      // Check committed executing-intent fences before requesting FOR UPDATE
      // on the parent agent row. An active autonomous intent executor may
      // hold a FOR KEY SHARE lock on agents while an external RPC is in
      // flight; failing closed immediately avoids queueing deletion behind
      // network I/O.
      afterDeletionFence: async (txOrdered) => {
        const tx = txOrdered as unknown as ReturnType<typeof getDb>;
        const [existingAgent] = await tx
          .select({ id: agents.id })
          .from(agents)
          .where(and(eq(agents.id, agentId), eq(agents.tenantId, tenantId)))
          .limit(1);
        if (!existingAgent) {
          precheck = "missing";
          return false;
        }
        const [activeIntentExecution] = await tx
          .select({ id: intents.id })
          .from(intents)
          .where(
            and(
              eq(intents.tenantId, tenantId),
              eq(intents.agentId, agentId),
              eq(intents.status, "executing"),
            ),
          )
          .limit(1);
        if (activeIntentExecution) {
          precheck = "blocked_by_unresolved_execution";
          return false;
        }
        return true;
      },
      authorities: [agentId],
      agentRows: { ids: [agentId], mode: "update" },
      linkedTransactionsOf: [agentId],
    },
    async (txOrdered, locks, queueAudit): Promise<AgentDeletionResult> => {
      const tx = txOrdered as unknown as ReturnType<typeof getDb>;
      // T1 takes KEY SHARE on the agent before binding. After our UPDATE
      // lock wait a fresh statement sees every committed link. Even a T3
      // cancellation retains its immutable link: unlike tenant deletion,
      // deleting just the agent cannot cascade the attempt with its parent.
      if (locks.agents.has(agentId)) {
        const [linked] = await tx
          .select({ id: spendAttempts.id })
          .from(spendAttempts)
          .where(and(eq(spendAttempts.tenantId, tenantId), eq(spendAttempts.agentId, agentId)))
          .limit(1);
        if (linked) return "blocked_by_spend_attempt";
      }
      // Authorization evidence for the remaining outcomes is appended
      // after the mutation, before the completion audit.
      for (const event of authorizationEvents()) await queueAudit(event);
      // A refused authorized request still leaves its attempt evidence; it is
      // appended by the completion step, after every lock of this unit.
      const refuse = async (reason: Exclude<AgentDeletionResult, "deleted">) => reason;
      if (locks.stopped) return refuse(precheck ?? "missing");
      const lockedAgent = locks.agents.get(agentId);
      if (!lockedAgent) return refuse("missing");
      // Protected posture is immutable; read it under the row lock so a
      // concurrent protection cannot slip past an unlocked route precheck.
      if (lockedAgent.isProtected) return refuse("protected");
      noteRowLock(tx, LockClass.childRows);

      const [executingProxyRequest] = await tx
        .select({ id: pendingProxyRequests.id })
        .from(pendingProxyRequests)
        .where(
          and(
            eq(pendingProxyRequests.tenantId, tenantId),
            eq(pendingProxyRequests.agentId, agentId),
            eq(pendingProxyRequests.status, "executing"),
          ),
        )
        .limit(1)
        .for("update");
      if (executingProxyRequest) return refuse("blocked_by_executing_proxy");

      const [unresolvedTransaction] = await tx
        .select({ id: transactions.id })
        .from(transactions)
        .where(
          and(
            eq(transactions.agentId, agentId),
            inArray(transactions.status, ["approved", "signed", "broadcast", "outcome_unknown"]),
          ),
        )
        .limit(1);
      const [unresolvedProviderAction] = await tx
        .select({ intentId: providerActionBindings.intentId })
        .from(providerActionBindings)
        .where(
          and(
            eq(providerActionBindings.tenantId, tenantId),
            eq(providerActionBindings.actorAgentId, agentId),
            inArray(providerActionBindings.status, [
              "allowed_stub",
              "execution_ready",
              "executing",
              "outcome_unknown",
            ]),
          ),
        )
        .limit(1)
        .for("update");
      const [unresolvedIntentOnlyProviderAction] = await tx
        .select({ id: intents.id })
        .from(intents)
        .where(
          and(
            eq(intents.tenantId, tenantId),
            eq(intents.agentId, agentId),
            or(
              // Every generic intent execution reservation is a durable
              // non-replay fence. Deleting its agent would cascade-delete that
              // fence while the autonomous executor is still live or awaiting
              // recovery.
              eq(intents.status, "executing"),
              and(
                eq(intents.intentType, "provider-action"),
                inArray(intents.status, ["pending", "authorized"]),
                sql`NOT EXISTS (
                SELECT 1 FROM public.provider_action_bindings AS binding
                WHERE binding.tenant_id = ${intents.tenantId}
                  AND binding.intent_id = ${intents.id}
              )`,
              ),
            ),
          ),
        )
        .limit(1)
        .for("update");
      if (unresolvedTransaction || unresolvedProviderAction || unresolvedIntentOnlyProviderAction) {
        return refuse("blocked_by_unresolved_execution");
      }

      const leases = await tx
        .select({
          id: upstreamCredentialLeases.id,
          status: upstreamCredentialLeases.status,
          tokenHash: upstreamCredentialLeases.tokenHash,
          tokenCiphertext: upstreamCredentialLeases.tokenCiphertext,
          tokenIv: upstreamCredentialLeases.tokenIv,
          tokenAuthTag: upstreamCredentialLeases.tokenAuthTag,
          tokenSalt: upstreamCredentialLeases.tokenSalt,
        })
        .from(upstreamCredentialLeases)
        .where(
          and(
            eq(upstreamCredentialLeases.tenantId, tenantId),
            eq(upstreamCredentialLeases.agentId, agentId),
          ),
        )
        .for("update");
      if (leases.some((lease) => !leaseIsTerminalAndScrubbed(lease))) {
        return refuse("blocked_by_upstream_lease");
      }

      // Authorization evidence is appended after every conflicting child write
      // below, immediately before completion, so the chain lock is last (#966).
      if (leases.length > 0) {
        await tx.insert(upstreamCredentialLeaseEvents).values(
          leases.map((lease) => ({
            leaseId: lease.id,
            tenantId,
            action: "lease.agent_authority_deleted",
            decision: "deny",
            metadata: { terminalStatus: lease.status },
          })),
        );
      }

      // The capability plugin is optional, but its tables can remain after the
      // plugin is disabled. Revoke any surviving grant inside the same agent-row
      // lock used by plugin migration 0002's writer fence. This prevents an old
      // active grant from surviving deletion or becoming live again if an agent
      // identifier is later reused.
      const capabilityRelations = resultRows<{
        buckets: string | null;
        grants: string | null;
      }>(
        await tx.execute(sql`
        SELECT
          to_regclass('public.capability_rate_limit_buckets')::text AS buckets,
          to_regclass('public.capability_grants')::text AS grants
      `),
      )[0];
      if (capabilityRelations?.grants) {
        await tx.execute(sql`
        UPDATE public.capability_grants
        SET status = 'revoked'
        WHERE tenant_id = ${tenantId}
          AND agent_id = ${agentId}
          AND status = 'active'
      `);
      }
      if (capabilityRelations?.buckets) {
        await tx.execute(sql`
        DELETE FROM public.capability_rate_limit_buckets
        WHERE tenant_id = ${tenantId}
          AND agent_id = ${agentId}
      `);
      }

      await input.beforeDelete?.();

      // Provider bindings and legacy/recovery intent-only rows are durable
      // evidence. Live intent-only rows are rejected above; detach every
      // remaining provider intent before the agent FK cascade.
      await tx
        .update(intents)
        .set({ agentId: null })
        .where(
          and(
            eq(intents.tenantId, tenantId),
            eq(intents.agentId, agentId),
            eq(intents.intentType, "provider-action"),
          ),
        );

      await tx
        .update(secretRoutes)
        .set({ enabled: false })
        .where(
          and(
            eq(secretRoutes.tenantId, tenantId),
            eq(secretRoutes.agentId, agentId),
            eq(secretRoutes.enabled, true),
          ),
        );
      const terminalizedAt = new Date();
      await tx
        .update(pendingProxyRequests)
        .set({
          status: "denied",
          deniedAt: terminalizedAt,
          deniedBy: "system:agent-delete",
          denialReason: "agent authority deleted",
          updatedAt: terminalizedAt,
        })
        .where(
          and(
            eq(pendingProxyRequests.tenantId, tenantId),
            eq(pendingProxyRequests.agentId, agentId),
            inArray(pendingProxyRequests.status, ["pending", "approved"]),
          ),
        );
      // The linked transactions were locked (class 8) before any child row.
      await tx.delete(transactions).where(eq(transactions.agentId, agentId));
      await tx.delete(approvalQueue).where(eq(approvalQueue.agentId, agentId));
      await tx.delete(policies).where(eq(policies.agentId, agentId));
      await tx.delete(encryptedChainKeys).where(eq(encryptedChainKeys.agentId, agentId));
      await tx.delete(encryptedKeys).where(eq(encryptedKeys.agentId, agentId));
      await tx.delete(agentWallets).where(eq(agentWallets.agentId, agentId));
      const removedAgents = await tx
        .delete(agents)
        .where(and(eq(agents.id, agentId), eq(agents.tenantId, tenantId)))
        .returning({ id: agents.id });
      if (removedAgents.length !== 1) throw new Error("Agent changed concurrently");
      return "deleted";
    },
    (result) => (result === "deleted" ? input.completionAudit : null),
    async (result) => {
      if (result === "deleted") await input.afterAuthorizationAudit?.();
    },
  );
}
