import {
  type CommittedUnitPrincipal,
  runCommittedUnit,
  withOrderedAuditedTransaction,
} from "@stwd/db";
import { type AppendRequiredAudit, type AuditEventInput, writeAuditEvent } from "./audit";

export { type CommittedUnitPrincipal, committedUnitRlsUserId, runCommittedUnit } from "@stwd/db";
export function runCommittedAuditedUnit<T>(
  tenantId: string,
  principal: CommittedUnitPrincipal,
  fn: (tx: unknown, appendRequiredAudit: AppendRequiredAudit) => Promise<T>,
): Promise<T> {
  return runCommittedUnit(tenantId, principal, () => withOrderedAuditedTransaction(tenantId, fn));
}
/** Commit attempt evidence before the caller's ordered resource locks. The
 * unit holds nothing but the tenant audit chain, so it is trivially ordered. */
export function commitPreflightAudit(
  event: AuditEventInput,
  principal: CommittedUnitPrincipal,
): Promise<void> {
  return runCommittedUnit(event.tenantId, principal, () => writeAuditEvent(event));
}
