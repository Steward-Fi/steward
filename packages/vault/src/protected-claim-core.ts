import type { ProtectedOfficerApproval } from "./protected-signer";

export const CLAIM_CONSUMER = "steward-protected-signer";
export const expiredProposal = Object.freeze({ tx: "rejected", queue: "expired" } as const);
export function protectedVoteWrite(
  approvals: ProtectedOfficerApproval[],
  satisfied: boolean,
  now: Date,
  userId: string,
) {
  return {
    officerApprovals: approvals,
    ...(satisfied
      ? {
          status: "approved" as const,
          resolvedAt: now,
          resolvedBy: `user:${userId}`,
          resolvedByType: "user",
          resolvedById: userId,
          consumedAt: now,
          consumedBy: CLAIM_CONSUMER,
        }
      : {}),
  };
}

/** Driver-independent predicates used at the decision, custody and result boundaries. */
export function openVote(txStatus: string, queueStatus: string, consumed: boolean): boolean {
  return txStatus === "pending" && queueStatus === "pending" && !consumed;
}
export function decidingVoteAllowed(satisfied: boolean, independent: boolean): boolean {
  return !satisfied || independent;
}
export function canCloseUnclaimed(
  txStatus: string,
  consumed: boolean,
  allowApproved = false,
): boolean {
  return !consumed && (txStatus === "pending" || (allowApproved && txStatus === "approved"));
}
export function canRecordClaimOutcome(
  txStatus: string,
  consumed: boolean,
  otherWorker: boolean,
): boolean {
  return consumed && txStatus === "pending" && !otherWorker;
}
/** A consumed protected claim has one family of writers. Every writer
 * outside it (generic lifecycle, replacement) asks this after locking the
 * linked row and re-reading the durable consumed identity. */
export function nonClaimWriteRefused(consumedProtectedProposal: boolean): boolean {
  return consumedProtectedProposal;
}
export function custodySnapshotAuthorized(
  protectedRow: boolean,
  generation: number,
  expectedGeneration?: number,
): boolean {
  return expectedGeneration === undefined
    ? !protectedRow
    : protectedRow && generation === expectedGeneration;
}
class DispatchPermit {
  readonly opaque = Symbol("protected dispatch");
  toJSON(): never {
    throw new Error("Dispatch permit cannot be serialized");
  }
}
/** Each registry is a separate capability domain. Only the coordinator owns
 * the production registry. A fixture's registry can never issue production
 * permits; a DB lookup, object copy or cloned instance has no entry. */
export class OneShotDispatchRegistry<T> {
  readonly #entries = new WeakMap<object, T>();
  issue(binding: T): object {
    const token = Object.freeze(new DispatchPermit());
    this.#entries.set(token, binding);
    return token;
  }
  take(token: object): T | undefined {
    const entry = this.#entries.get(token);
    this.#entries.delete(token);
    return entry;
  }
}

/** A signer call is a one-way boundary even if the provider throws before it
 * returns evidence. Only the holder can enter; keys are not serializable. */
export class DispatchBoundary {
  #started = false;
  get started() {
    return this.#started;
  }
  enter() {
    if (this.#started) return false;
    this.#started = true;
    return true;
  }
}
