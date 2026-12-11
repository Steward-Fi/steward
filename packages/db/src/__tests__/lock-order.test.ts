import { describe, expect, test } from "bun:test";
import {
  custodyLockKey,
  LockClass,
  LockOrderViolation,
  noteLockAcquisition,
  sortCustodyTuples,
} from "../lock-order";

describe("canonical lock order", () => {
  test("allows skipping classes and repeating a class", () => {
    const tx = {};
    noteLockAcquisition(tx, LockClass.deletionFence);
    noteLockAcquisition(tx, LockClass.agentAuthority);
    noteLockAcquisition(tx, LockClass.agentAuthority);
    noteLockAcquisition(tx, LockClass.auditChain);
  });

  test("rejects an earlier class after a later one in the same transaction", () => {
    const tx = {};
    noteLockAcquisition(tx, LockClass.auditChain);
    expect(() => noteLockAcquisition(tx, LockClass.agentRow)).toThrow(LockOrderViolation);
    noteLockAcquisition({}, LockClass.agentRow);
  });

  test("sorts custody by family then venue with a null venue first", () => {
    const sorted = sortCustodyTuples([
      { chainFamily: "solana", venue: null },
      { chainFamily: "evm", venue: "hyperliquid" },
      { chainFamily: "evm", venue: null },
    ]);
    expect(sorted).toEqual([
      { chainFamily: "evm", venue: null },
      { chainFamily: "evm", venue: "hyperliquid" },
      { chainFamily: "solana", venue: null },
    ]);
  });

  test("custody key keeps the vault-custody-v1 tuple encoding", () => {
    expect(custodyLockKey("t", "a", "evm", null)).toBe('["vault-custody-v1","t","a","evm",null]');
  });
});
