/** Internal to the officer decision and governed/raw EVM signing boundaries. */
import { AsyncLocalStorage } from "node:async_hooks";
import { createHash } from "node:crypto";
import {
  type AppendRequiredAudit,
  acquireOrderedLocks,
  agents,
  approvalQueue,
  currentTenantTransactionScope,
  executionAuthorizationNonces,
  getDb,
  hasPGLiteOverride,
  hasTenantTransactionDatabase,
  LockClass,
  lockAgentSpend,
  noteRowLock,
  type OrderedTx,
  rowLockKey,
  runCommittedUnit,
  transactions,
  users,
  withOrderedAuditedTransaction,
} from "@stwd/db";
import type { ExecutionAuthorization, PolicyResult, SignRequest } from "@stwd/shared";
import { canonicalJsonStringify, type SignedArtifactEvidence } from "@stwd/shared";
import { and, asc, eq, inArray, isNotNull, isNull, lte, ne, or, sql } from "drizzle-orm";
import { ProtectedUnitAdmission } from "./protected-admission";
import {
  CLAIM_CONSUMER,
  canCloseUnclaimed,
  canRecordClaimOutcome,
  DispatchBoundary,
  decidingVoteAllowed,
  expiredProposal,
  OneShotDispatchRegistry,
  openVote,
  protectedVoteWrite,
} from "./protected-claim-core";
import {
  assertPinnedAdminForChain,
  computeProtectedReviewDigest,
  evaluateOfficerApprovalStep,
  ProtectedSignerError,
  parseProtectedOfficerApprovals,
  validateProtectedSignerConfig,
} from "./protected-signer";

type ClaimPhase = "locked" | "commit_returned" | "committed" | "recording";
const observers = new AsyncLocalStorage<(phase: ClaimPhase) => Promise<void>>();
/** Pauses only the installing test's async chain. No decision data or signing capability crosses this hook. */
export function observeProtectedVoteForTests<T>(
  observer: (phase: ClaimPhase) => Promise<void>,
  op: () => Promise<T>,
) {
  if (process.env.NODE_ENV !== "test") throw new Error("Test-only protected vote observer");
  return observers.run(observer, op);
}
const admission = new ProtectedUnitAdmission(4, 1000);

/** Bound every independent phase, including recovery/accounting on a duplicate. */
export function runProtectedUnit<T>(
  tenantId: string,
  userId: string,
  fn: () => Promise<T>,
): Promise<T> {
  if (!hasTenantTransactionDatabase({ tenantId, userId }))
    throw new ClaimRefusal("PROTECTED_SESSION_REQUIRED", 403, "Protected user session required");
  return admission.run((enter) =>
    runCommittedUnit(tenantId, { authType: "session-jwt", userId }, () => {
      enter();
      return fn();
    }),
  );
}
export { CLAIM_CONSUMER } from "./protected-claim-core";
export class ClaimRefusal extends Error {
  constructor(
    readonly code: string,
    readonly status: 400 | 403 | 404 | 409 | 423 | 429 | 503,
    message: string,
  ) {
    super(message);
  }
}
const conflict = () =>
  new ClaimRefusal(
    "PROTECTED_PROPOSAL_CLOSED",
    409,
    "Protected proposal is unavailable or already resolved",
  );
export function independentClaimSupported() {
  const driver = process.env.DATABASE_DRIVER?.trim().toLowerCase();
  return (
    !hasPGLiteOverride() &&
    process.env.STEWARD_DB_MODE !== "pglite" &&
    process.env.STEWARD_PGLITE_MEMORY !== "true" &&
    (driver === undefined || driver === "postgres-js" || driver === "neon-websocket")
  );
}
export interface ClaimBinding {
  custodyFingerprint: string;
  nonceId: string;
  policyRevisionHash: string;
  requestId: string;
  userId: string;
  tenantId: string;
  agentId: string;
  txId: string;
  queueId: string;
  generation: number;
  reviewDigest: string;
  payloadDigest: string;
  authorizationId: string;
  backend: "local-vault" | "external-custody";
  backendIdentityDigest?: string;
}
// Neither a serialized token nor an object with the right properties carries authority.
const ownerScopes = new WeakMap<Readonly<ClaimBinding>, object>();
const permits = new OneShotDispatchRegistry<Readonly<ClaimBinding>>();
const handoffs = new WeakMap<object, Readonly<ClaimBinding>>();
export function takeProtectedPermit(
  permit: object,
  rawOptions: object,
  request: SignRequest,
  txId: string | undefined,
  digest: string,
  auth: ExecutionAuthorization,
) {
  const claim = permits.take(permit);
  if (!claim) throw conflict();
  if (
    currentTenantTransactionScope() !== ownerScopes.get(claim) ||
    auth.status !== "active" ||
    !Number.isFinite(Date.parse(auth.expiresAt)) ||
    Date.parse(auth.expiresAt) <= Date.now() ||
    claim.txId !== txId ||
    claim.tenantId !== request.tenantId ||
    claim.agentId !== request.agentId ||
    claim.payloadDigest !== digest ||
    claim.authorizationId !== auth.id ||
    claim.policyRevisionHash !== auth.policyRevisionHash ||
    claim.queueId !== auth.approvalId ||
    claim.requestId !== auth.requestId ||
    auth.tenantId !== claim.tenantId ||
    auth.agentId !== claim.agentId ||
    auth.capability !== "wallet.sign_transaction" ||
    auth.payloadDigest !== digest ||
    auth.backend !== claim.backend ||
    auth.backendIdentityDigest !== claim.backendIdentityDigest
  )
    throw new ProtectedPreDispatchRefusal();
  handoffs.set(rawOptions, claim);
}
export function takeRawHandoff(rawOptions: object) {
  const claim = handoffs.get(rawOptions);
  handoffs.delete(rawOptions);
  return claim;
}
type Unit = <T>(op: (tx: OrderedTx, audit: AppendRequiredAudit) => Promise<T>) => Promise<T>;
const claimUnits = new WeakMap<Readonly<ClaimBinding>, Unit>();
const dispatchBoundaries = new WeakMap<Readonly<ClaimBinding>, DispatchBoundary>();
export function beginProtectedDispatch(binding: Readonly<ClaimBinding>) {
  if (currentTenantTransactionScope() !== ownerScopes.get(binding))
    throw new ProtectedPreDispatchRefusal();
  if (!dispatchBoundaries.get(binding)?.enter()) throw conflict();
}
type Proposal = typeof transactions.$inferSelect;
type Queue = typeof approvalQueue.$inferSelect;
interface Input {
  tenantId: string;
  agentId: string;
  txId: string;
  userId: string;
  suppliedDigest: unknown;
}
type ClaimIdentity = Omit<ClaimBinding, "generation" | "custodyFingerprint">;
interface Evaluation {
  custodyFingerprint: string;
  request: SignRequest;
  policyResults: PolicyResult[];
  backend: ClaimBinding["backend"];
  backendIdentityDigest?: string;
  payloadDigest: string;
  policyRevisionHash: string;
}
interface Dependencies {
  validate: (tx: OrderedTx, proposal: Proposal) => Promise<Evaluation>;
  authorize: (
    tx: OrderedTx,
    evaluation: Evaluation,
    queueId: string,
    authorizationId: string,
    proposal: Proposal,
  ) => Promise<{ authorization: ExecutionAuthorization; nonceId: string }>;
}
export function proposalQueueWhere(tenantId: string, agentId: string, txId: string) {
  return and(
    eq(approvalQueue.agentId, agentId),
    eq(approvalQueue.txId, txId),
    eq(approvalQueue.approvalKind, "transaction"),
    or(eq(approvalQueue.tenantId, tenantId), isNull(approvalQueue.tenantId)),
  );
}
/** Transaction-arm expiry for the vote path and maintenance callers. The
 * cutoff is internal, never an HTTP field. Recheck in a second statement
 * after the linked-row lock so a previously invisible claim excludes expiry. */
export async function expireDueProtectedProposal(
  tx: OrderedTx,
  audit: AppendRequiredAudit,
  ids: Pick<Input, "tenantId" | "agentId" | "txId" | "userId">,
  cutoff = new Date(),
): Promise<boolean> {
  const { tenantId, agentId, txId, userId } = ids;
  await lockAgentSpend(tx, agentId);
  noteRowLock(tx, LockClass.linkedTransaction, `transaction:${txId}`);
  const [row] = await tx
    .select({ status: transactions.status })
    .from(transactions)
    .innerJoin(agents, eq(agents.id, transactions.agentId))
    .where(
      and(
        eq(agents.tenantId, tenantId),
        eq(transactions.id, txId),
        eq(transactions.agentId, agentId),
      ),
    )
    .for("update", { of: transactions });
  if (!row || row.status !== "pending") return false;
  noteRowLock(tx, LockClass.childRows);
  const scope = proposalQueueWhere(tenantId, agentId, txId);
  const rows = await tx
    .select({
      id: approvalQueue.id,
      reviewDigest: approvalQueue.reviewDigest,
      consumedAt: approvalQueue.consumedAt,
    })
    .from(approvalQueue)
    .where(scope)
    .orderBy(asc(approvalQueue.id))
    .for("update");
  if (
    rows.length !== 1 ||
    !rows[0]?.reviewDigest ||
    !canCloseUnclaimed(row.status, rows[0].consumedAt !== null)
  )
    return false;
  const [expired] = await tx
    .update(approvalQueue)
    .set({ status: expiredProposal.queue })
    .where(
      and(
        scope,
        eq(approvalQueue.id, rows[0].id),
        eq(approvalQueue.status, "pending"),
        isNull(approvalQueue.consumedAt),
        lte(approvalQueue.expiresAt, cutoff),
      ),
    )
    .returning({ id: approvalQueue.id });
  if (!expired) return false;
  const [closed] = await tx
    .update(transactions)
    .set({ status: expiredProposal.tx })
    .where(
      and(
        eq(transactions.id, txId),
        eq(transactions.agentId, agentId),
        eq(transactions.status, "pending"),
      ),
    )
    .returning({ id: transactions.id });
  if (!closed) throw conflict();
  await audit({
    tenantId,
    actorType: "user",
    actorId: userId,
    action: "vault.protected.expired",
    resourceType: "transaction",
    resourceId: txId,
    metadata: { agentId, queueId: expired.id },
  });
  return true;
}
function refuseHistoricalApproval(queue: Pick<Queue, "status" | "consumedAt">) {
  if (queue.status === "approved" && queue.consumedAt === null)
    throw new ClaimRefusal(
      "PROTECTED_FRESH_SUBMISSION_REQUIRED",
      409,
      "Historical approval cannot authorize protected signing. Submit a fresh proposal.",
    );
}
export function evaluateProtectedVote(
  input: Input,
  proposal: Pick<Proposal, "status" | "chainId" | "toAddress" | "value" | "data">,
  queue: Pick<
    Queue,
    | "status"
    | "consumedAt"
    | "reviewDigest"
    | "officerApprovals"
    | "requestedByType"
    | "requestedById"
  >,
  configValue: unknown,
  now: Date,
) {
  refuseHistoricalApproval(queue);
  if (!openVote(proposal.status, queue.status, queue.consumedAt !== null)) throw conflict();
  const validated = validateProtectedSignerConfig(configValue);
  if (!validated.ok) throw new ProtectedSignerError(validated.code, validated.error);
  const config = validated.config;
  assertPinnedAdminForChain(config, proposal.chainId, proposal.toAddress);
  const reviewDigest = computeProtectedReviewDigest({
    tenantId: input.tenantId,
    agentId: input.agentId,
    chainId: proposal.chainId,
    to: proposal.toAddress,
    value: proposal.value,
    data: proposal.data ?? "0x",
  });
  if (reviewDigest !== queue.reviewDigest)
    throw new ProtectedSignerError(
      "REVIEW_DIGEST_MISMATCH",
      "Stored review digest does not match locked proposal",
    );
  if (queue.requestedByType === "user" && !queue.requestedById) throw conflict();
  const step = evaluateOfficerApprovalStep({
    config,
    existingApprovals: parseProtectedOfficerApprovals(queue.officerApprovals),
    approverUserId: input.userId,
    proposerUserId: queue.requestedByType === "user" ? queue.requestedById : null,
    suppliedReviewDigest: input.suppliedDigest,
    expectedReviewDigest: reviewDigest,
    now,
  });
  if (!step.ok) throw new ProtectedSignerError(step.code, step.error);
  return { step, reviewDigest, config };
}
async function tryWorkerFence(db: Pick<OrderedTx, "select">, userId: string, attempt: string) {
  const [row] = await db
    .select({
      held: sql<boolean>`pg_try_advisory_xact_lock(hashtextextended(${"steward_protected_worker_" + attempt},0))`,
    })
    .from(users)
    .where(eq(users.id, userId));
  if (!row || typeof row.held !== "boolean") throw conflict();
  return row.held;
}
export async function coordinateProtectedVote(input: Input, deps: Dependencies) {
  const { tenantId, agentId, txId, userId } = input;
  const driver = process.env.DATABASE_DRIVER?.trim().toLowerCase();
  if (driver !== undefined && !["postgres-js", "neon-websocket"].includes(driver))
    throw new ClaimRefusal(
      "PROTECTED_COMMIT_BOUNDARY_UNAVAILABLE",
      503,
      "Protected execution driver unsupported",
    );
  const outer = currentTenantTransactionScope();
  const separated = independentClaimSupported();
  if (!outer || !hasTenantTransactionDatabase({ tenantId, userId })) throw conflict();
  // A request-lifetime liveness key, not a domain lock. It is random per
  // invocation; neither the vote nor the signer ever waits for it on I. A
  // reconciler can only TRY this key, never take over the dead worker's vote.
  const attemptId = crypto.randomUUID();
  if (separated && !(await tryWorkerFence(getDb(), userId, attemptId))) throw conflict();
  const unit: Unit = (op) =>
    runProtectedUnit(tenantId, userId, () =>
      withOrderedAuditedTransaction(tenantId, (tx, audit) => op(tx as OrderedTx, audit)),
    );
  let unacknowledged: ClaimBinding | undefined;
  const result = await unit(async (tx, audit) => {
    if (separated) {
      if (
        !hasTenantTransactionDatabase({ tenantId, userId }) ||
        currentTenantTransactionScope() === outer
      )
        throw new ClaimRefusal(
          "PROTECTED_COMMIT_BOUNDARY_UNAVAILABLE",
          503,
          "Independent tenant transaction required",
        );
      await tx.execute(sql`set local lock_timeout = '5s'`);
      const [level] = await tx
        .select({ value: sql<string>`current_setting('transaction_isolation')` })
        .from(users)
        .where(eq(users.id, userId));
      if (level?.value !== "read committed") throw conflict();
    }
    noteRowLock(tx, LockClass.lifecycle, `user:${userId}`);
    const [active] = await tx
      .select({ id: users.id })
      .from(users)
      .where(and(eq(users.id, userId), isNull(users.deactivatedAt)))
      .for("share");
    if (!active)
      throw new ClaimRefusal("PROTECTED_MEMBERSHIP_REQUIRED", 403, "Active user required");
    const locks = await acquireOrderedLocks(tx, tenantId, {
      deletionFence: true,
      tenantParent: "key share",
      membership: { userIds: [userId] },
    });
    if (!locks.tenantPresent || !["owner", "admin"].includes(locks.members.get(userId)?.role ?? ""))
      throw new ClaimRefusal(
        "PROTECTED_MEMBERSHIP_REQUIRED",
        403,
        "Active owner or admin membership required",
      );
    await lockAgentSpend(tx, agentId);
    await acquireOrderedLocks(tx, tenantId, { authorities: [agentId] });
    noteRowLock(tx, LockClass.agentRow, rowLockKey.agent(tenantId, agentId), agentId);
    const [agent] = await tx
      .select({
        protected: agents.isProtected,
        config: agents.protectedConfig,
        generation: agents.generation,
      })
      .from(agents)
      .where(and(eq(agents.id, agentId), eq(agents.tenantId, tenantId)))
      .for("share");
    if (!agent?.protected || !Number.isSafeInteger(agent.generation)) throw conflict();
    noteRowLock(tx, LockClass.linkedTransaction, `transaction:${txId}`);
    const [proposal] = await tx
      .select()
      .from(transactions)
      .where(and(eq(transactions.id, txId), eq(transactions.agentId, agentId)))
      .for("update");
    noteRowLock(tx, LockClass.childRows);
    const scope = proposalQueueWhere(tenantId, agentId, txId);
    const rows = await tx
      .select()
      .from(approvalQueue)
      .where(scope)
      .orderBy(asc(approvalQueue.id))
      .for("update");
    const queue = rows[0];
    if (!proposal || rows.length !== 1 || !queue) throw conflict();
    await observers.getStore()?.("locked");
    refuseHistoricalApproval(queue);
    if (
      proposal.chainId === 101 ||
      proposal.chainId === 102 ||
      (proposal.actionType !== null && proposal.actionType !== "transaction") ||
      proposal.actionPayload?.type !== "transaction"
    )
      throw new ClaimRefusal(
        "PROTECTED_PRIMARY_EVM_REQUIRED",
        403,
        "Protected approvals require a primary EVM transaction",
      );
    if (
      ["pending", "broadcast", "confirmed", "outcome_unknown"].includes(proposal.status) &&
      queue.status === "approved" &&
      queue.consumedAt &&
      queue.consumedBy === CLAIM_CONSUMER
    ) {
      const cfg = validateProtectedSignerConfig(agent.config);
      if (
        (!separated && proposal.status === "pending") ||
        !cfg.ok ||
        !cfg.config.officerUserIds.includes(userId) ||
        typeof input.suppliedDigest !== "string" ||
        input.suppliedDigest !== queue.reviewDigest
      )
        throw conflict();
      const nonceRows = await tx
        .select({
          id: executionAuthorizationNonces.id,
          policyRevisionHash: executionAuthorizationNonces.policyRevisionHash,
          authorizationId: executionAuthorizationNonces.authorizationId,
          requestId: executionAuthorizationNonces.requestId,
          backend: executionAuthorizationNonces.backend,
          backendIdentityDigest: executionAuthorizationNonces.backendIdentityDigest,
          payloadDigest: executionAuthorizationNonces.payloadDigest,
        })
        .from(executionAuthorizationNonces)
        .where(
          and(
            eq(executionAuthorizationNonces.tenantId, tenantId),
            eq(executionAuthorizationNonces.agentId, agentId),
            eq(executionAuthorizationNonces.approvalId, queue.id),
            eq(executionAuthorizationNonces.status, "consumed"),
          ),
        );
      const nonce = nonceRows[0];
      if (nonceRows.length !== 1 || !nonce || !queue.resolvedById) throw conflict();
      if (nonce.backend !== "local-vault" && nonce.backend !== "external-custody") throw conflict();
      if (
        !nonce.policyRevisionHash ||
        nonce.policyRevisionHash !== proposal.executionPolicyRevisionHash ||
        nonce.payloadDigest !== proposal.executionPayloadDigest
      )
        throw conflict();
      const claim: ClaimIdentity = {
        nonceId: nonce.id,
        policyRevisionHash: nonce.policyRevisionHash,
        userId: queue.resolvedById,
        requestId: nonce.requestId,
        authorizationId: nonce.authorizationId,
        tenantId,
        agentId,
        queueId: queue.id,
        txId,
        reviewDigest: input.suppliedDigest,
        payloadDigest: nonce.payloadDigest,
        backend: nonce.backend,
        backendIdentityDigest: nonce.backendIdentityDigest ?? undefined,
      };
      if (!(await matchesConsumedClaim(tx, claim))) throw conflict();
      if (proposal.status === "outcome_unknown") return { kind: "unknown" as const };
      if (proposal.status === "broadcast" || proposal.status === "confirmed") {
        if (!proposal.txHash || !(proposal.signedAt || receiptVerifiedOutcome(proposal)))
          throw conflict();
        return { kind: "recorded" as const, txHash: proposal.txHash, status: proposal.status };
      }
      if (
        !canRecordClaimOutcome(
          proposal.status,
          true,
          !(await tryWorkerFence(tx, userId, nonce.authorizationId)),
        )
      )
        throw conflict();
      const status = await finalizeConsumedClaim(tx, audit, claim, "outcome_unknown");
      if (status !== "outcome_unknown") throw conflict();
      return { kind: "unknown" as const };
    }
    const now = new Date();
    if (
      queue.expiresAt &&
      queue.expiresAt <= now &&
      (await expireDueProtectedProposal(tx, audit, { tenantId, agentId, txId, userId }, now))
    )
      return { kind: "expired" as const };
    const { config, step, reviewDigest } = evaluateProtectedVote(
      input,
      proposal,
      queue,
      agent.config,
      now,
    );
    if (!decidingVoteAllowed(step.satisfied, separated))
      throw new ClaimRefusal(
        "PROTECTED_COMMIT_BOUNDARY_UNAVAILABLE",
        503,
        "Protected execution requires an independent tenant transaction",
      );
    const [prior] = await tx
      .select({ id: transactions.id })
      .from(transactions)
      .innerJoin(
        approvalQueue,
        and(
          eq(approvalQueue.txId, transactions.id),
          eq(approvalQueue.agentId, transactions.agentId),
        ),
      )
      .where(
        and(
          eq(transactions.agentId, agentId),
          ne(transactions.id, txId),
          inArray(transactions.status, ["pending", "outcome_unknown"]),
          eq(approvalQueue.approvalKind, "transaction"),
          eq(approvalQueue.reviewDigest, reviewDigest),
          eq(approvalQueue.consumedBy, CLAIM_CONSUMER),
          isNotNull(approvalQueue.consumedAt),
        ),
      )
      .limit(1);
    if (prior)
      throw new ClaimRefusal(
        "PROTECTED_RECONCILIATION_REQUIRED",
        409,
        "Resolve the earlier spent proposal before voting on the same call",
      );
    const evaluation = await deps.validate(tx, proposal);
    const changedRows = await tx
      .update(approvalQueue)
      .set(protectedVoteWrite(step.approvals, step.satisfied, now, userId))
      .where(
        and(
          scope,
          eq(approvalQueue.id, queue.id),
          eq(approvalQueue.status, "pending"),
          isNull(approvalQueue.consumedAt),
          eq(approvalQueue.reviewDigest, reviewDigest),
          sql`exists(select 1 from ${transactions} where ${transactions.id}=${txId} and ${transactions.agentId}=${agentId} and ${transactions.status}='pending')`,
        ),
      )
      .returning({
        id: approvalQueue.id,
        txId: approvalQueue.txId,
        consumedAt: approvalQueue.consumedAt,
      });
    if (
      changedRows.length !== 1 ||
      changedRows[0]?.txId !== txId ||
      Boolean(changedRows[0].consumedAt) !== step.satisfied
    )
      throw conflict();
    const event = {
      tenantId,
      actorId: userId,
      actorType: "user" as const,
      resourceType: "transaction",
      resourceId: txId,
    };
    if (!step.satisfied) {
      const data = {
        txId,
        status: "pending" as const,
        requiredApprovals: config.requiredApprovals,
        remaining: step.remaining,
        approvalsRecorded: config.requiredApprovals - step.remaining,
        reviewDigest,
        officerApprovals: step.approvals,
      };
      await audit({
        ...event,
        action: "vault.approve.officer_vote_recorded",
        metadata: { agentId, queueId: queue.id, reviewDigest, remaining: step.remaining },
      });
      return { kind: "pending" as const, data };
    }
    const { authorization, nonceId } = await deps.authorize(
      tx,
      evaluation,
      queue.id,
      attemptId,
      proposal,
    );
    if (authorization.id !== attemptId) throw conflict();
    const binding: ClaimBinding = {
      custodyFingerprint: evaluation.custodyFingerprint,
      nonceId,
      policyRevisionHash: evaluation.policyRevisionHash,
      requestId: authorization.requestId,
      userId,
      tenantId,
      agentId,
      txId,
      queueId: queue.id,
      generation: agent.generation,
      reviewDigest,
      payloadDigest: evaluation.payloadDigest,
      backend: evaluation.backend,
      backendIdentityDigest: evaluation.backendIdentityDigest,
      authorizationId: authorization.id,
    };
    if (!(await matchesConsumedClaim(tx, binding))) throw conflict();
    await audit({
      ...event,
      action: "vault.execution_authorization.consumed",
      resourceType: "execution_authorization",
      resourceId: authorization.id,
      metadata: {
        txId,
        queueId: queue.id,
        reviewDigest,
        payloadDigest: evaluation.payloadDigest,
        backend: evaluation.backend,
      },
    });
    await audit({
      ...event,
      action: "vault.approve.protected_claimed",
      metadata: {
        ...binding,
        requiredApprovals: config.requiredApprovals,
        policyRevisionHash: evaluation.policyRevisionHash,
      },
    });
    unacknowledged = binding;
    return { kind: "claimed" as const, evaluation, authorization, binding };
  })
    .then(async (decision) => {
      if (decision.kind === "claimed") await observers.getStore()?.("commit_returned");
      return decision;
    })
    .catch(async (error) => {
      // The callback returned but COMMIT may not have been acknowledged. An
      // independent read may settle that attempt; it can NEVER mint a permit.
      const claim = unacknowledged;
      if (claim) {
        const status = await unit(async (tx, audit) =>
          (await matchesConsumedClaim(tx, claim))
            ? finalizeConsumedClaim(tx, audit, claim, "outcome_unknown")
            : null,
        ).catch(() => "unconfirmed" as const);
        if (status === "outcome_unknown" || status === "unconfirmed")
          return { kind: "unknown" as const };
      }
      throw error;
    });
  if (result.kind !== "claimed") return result;
  await observers.getStore()?.("committed");
  const binding = Object.freeze(result.binding);
  const permit = permits.issue(binding);
  ownerScopes.set(binding, outer);
  claimUnits.set(binding, unit);
  dispatchBoundaries.set(binding, new DispatchBoundary());
  return { ...result, permit };
}

/** Reads never mint authority. Called under the locked agent snapshot or
 * after taking the transaction lock during completion. */
export async function matchesConsumedClaim(
  db: Pick<OrderedTx, "select">,
  claim: Readonly<ClaimIdentity>,
) {
  const rows = await db
    .select({ queue: approvalQueue.id, nonce: executionAuthorizationNonces.authorizationId })
    .from(approvalQueue)
    .innerJoin(
      executionAuthorizationNonces,
      and(
        eq(executionAuthorizationNonces.id, claim.nonceId),
        eq(executionAuthorizationNonces.version, 1),
        eq(executionAuthorizationNonces.capability, "wallet.sign_transaction"),
        isNotNull(executionAuthorizationNonces.consumedAt),
        eq(executionAuthorizationNonces.policyRevisionHash, claim.policyRevisionHash),
        eq(executionAuthorizationNonces.authorizationId, claim.authorizationId),
        eq(executionAuthorizationNonces.approvalId, approvalQueue.id),
        eq(executionAuthorizationNonces.tenantId, claim.tenantId),
        eq(executionAuthorizationNonces.agentId, claim.agentId),
        eq(executionAuthorizationNonces.requestId, claim.requestId),
        eq(executionAuthorizationNonces.payloadDigest, claim.payloadDigest),
        eq(executionAuthorizationNonces.backend, claim.backend),
        claim.backendIdentityDigest
          ? eq(executionAuthorizationNonces.backendIdentityDigest, claim.backendIdentityDigest)
          : isNull(executionAuthorizationNonces.backendIdentityDigest),
        eq(executionAuthorizationNonces.status, "consumed"),
      ),
    )
    .where(
      and(
        proposalQueueWhere(claim.tenantId, claim.agentId, claim.txId),
        eq(approvalQueue.id, claim.queueId),
        eq(approvalQueue.resolvedById, claim.userId),
        eq(approvalQueue.resolvedByType, "user"),
        eq(approvalQueue.reviewDigest, claim.reviewDigest),
        eq(approvalQueue.status, "approved"),
        isNotNull(approvalQueue.consumedAt),
        eq(approvalQueue.consumedBy, CLAIM_CONSUMER),
      ),
    );
  return rows.length === 1;
}
/** Called on the independent snapshot backend, never R: a free key means
 * the request that committed the vote is gone. A try-lock never waits. */
export async function liveClaimForSnapshot(
  tx: Pick<OrderedTx, "select">,
  claim: Readonly<ClaimBinding>,
) {
  return (
    (await matchesConsumedClaim(tx, claim)) &&
    !(await tryWorkerFence(tx, claim.userId, claim.authorizationId))
  );
}
/**
 * A claimed row reaches broadcast or confirmed without signedAt only through
 * the receipt poller: an exact-hash, classified success receipt promotes an
 * unknown outcome and settles the reservation in the same guarded UPDATE.
 * That is a verified chain outcome, so the recorded branch may repair its
 * idempotent accounting. The poller records the exact hash it verified, and
 * the row's current hash must equal it, so a hash changed by any other writer
 * is never attributed a receipt it did not have. It grants no signing
 * authority: the branch returns before any permit, nonce or signer call, and
 * never clears consumed_at.
 */
export function receiptVerifiedOutcome(row: {
  status: string;
  txHash: string | null;
  actionPayload: unknown;
}): boolean {
  if (row.status !== "broadcast" && row.status !== "confirmed") return false;
  if (!row.txHash || !/^0x[0-9a-f]{64}$/i.test(row.txHash)) return false;
  const payload = row.actionPayload as Record<string, unknown> | null;
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) return false;
  const polling = payload.lifecyclePolling as Record<string, unknown> | undefined;
  const reservation = payload.protectedSpendReservation as Record<string, unknown> | undefined;
  return (
    !!polling &&
    typeof polling === "object" &&
    polling.receiptStatus === "success" &&
    // Bound to the hash the receipt was verified for. Rows written before
    // the binding existed carry no receiptHash and are not verified.
    polling.receiptHash === row.txHash &&
    typeof polling.blockNumber === "string" &&
    /^[0-9]+$/.test(polling.blockNumber) &&
    !!reservation &&
    typeof reservation === "object" &&
    reservation.state === "settled"
  );
}
export type ClaimOutcome = "prepared" | "signed" | "broadcast" | "failed" | "outcome_unknown";
/** Terminal results are never overwritten. A prepared hash is evidence for
 * reconciliation, not publication or a second authorization. */
async function finalizeConsumedClaim(
  tx: OrderedTx,
  audit: AppendRequiredAudit,
  claim: Readonly<ClaimIdentity>,
  outcome: ClaimOutcome,
  details: {
    hash?: string;
    evidence?: SignedArtifactEvidence;
    policyResults?: PolicyResult[];
  } = {},
) {
  noteRowLock(tx, LockClass.linkedTransaction, `transaction:${claim.txId}`);
  const identity = and(eq(transactions.id, claim.txId), eq(transactions.agentId, claim.agentId));
  const [row] = await tx
    .select({
      status: transactions.status,
      hash: transactions.txHash,
      evidenceDigest: transactions.signedArtifactEvidenceDigest,
    })
    .from(transactions)
    .where(identity)
    .for("update");
  if (!row || !(await matchesConsumedClaim(tx, claim))) throw conflict();
  const digest = details.evidence
    ? createHash("sha256").update(canonicalJsonStringify(details.evidence)).digest("hex")
    : undefined;
  if (outcome === "signed" && !digest) throw conflict();
  if (
    (outcome === "broadcast" || outcome === "prepared") &&
    !/^0x[0-9a-f]{64}$/i.test(details.hash ?? "")
  )
    throw conflict();
  if (!canRecordClaimOutcome(row.status, true, false)) {
    if (outcome === "signed" && row.status === "signed" && digest !== row.evidenceDigest)
      throw conflict();
    if (outcome === "broadcast" && row.status === "broadcast" && details.hash !== row.hash)
      throw conflict();
    return row.status;
  }
  if (outcome === "failed" && row.hash) outcome = "outcome_unknown";
  if (row.hash && details.hash && row.hash !== details.hash) throw conflict();
  const evidence = details.evidence;
  await observers.getStore()?.("recording");
  const [changed] = await tx
    .update(transactions)
    .set({
      status: outcome === "prepared" ? "pending" : outcome,
      txHash: details.hash ?? row.hash,
      ...(outcome === "failed" || outcome === "signed" || outcome === "broadcast"
        ? {
            actionPayload: sql`jsonb_set(${transactions.actionPayload},'{protectedSpendReservation,state}',to_jsonb(${outcome === "failed" ? "released" : "settled"}::text),false)`,
          }
        : {}),
      ...(["signed", "broadcast"].includes(outcome)
        ? { signedAt: new Date(), policyResults: details.policyResults }
        : {}),
      ...(evidence
        ? {
            signedArtifactEvidence: evidence,
            signedArtifactEvidenceDigest: digest,
          }
        : {}),
    })
    .where(and(identity, eq(transactions.status, "pending")))
    .returning({ status: transactions.status });
  if (!changed) throw conflict();
  await audit({
    tenantId: claim.tenantId,
    actorType: "system",
    actorId: CLAIM_CONSUMER,
    resourceType: "transaction",
    resourceId: claim.txId,
    action: `vault.protected.${outcome}`,
    metadata: {
      queueId: claim.queueId,
      agentId: claim.agentId,
      authorizationId: claim.authorizationId,
      nonceId: claim.nonceId,
      reviewDigest: claim.reviewDigest,
      txHash: details.hash ?? row.hash,
    },
  });
  return changed.status;
}
export function recordProtectedOutcome(
  claim: Readonly<ClaimBinding>,
  outcome: ClaimOutcome,
  details?: Parameters<typeof finalizeConsumedClaim>[4],
) {
  const unit = claimUnits.get(claim);
  if (!unit) throw conflict();
  if (outcome === "failed" && dispatchBoundaries.get(claim)?.started) outcome = "outcome_unknown";
  return unit((tx, audit) => finalizeConsumedClaim(tx, audit, claim, outcome, details));
}

export class ProtectedPreDispatchRefusal extends Error {
  constructor() {
    super("Protected signing refused before dispatch");
  }
}
export function withClaimSnapshot<T>(
  claim: Readonly<ClaimBinding>,
  op: (tx: OrderedTx) => Promise<T>,
): Promise<T> {
  const unit = claimUnits.get(claim);
  if (!unit) throw conflict();
  return unit(op);
}
