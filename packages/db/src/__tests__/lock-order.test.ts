import { describe, expect, test } from "bun:test";
import {
  custodyLockKey,
  highestHeldLockClass,
  LockClass,
  LockOrderViolation,
  markLockOrderSavepoint,
  noteLockAcquisition,
  runInLockOrderScope,
  runInRequestLockOrderScope,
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

  test("rejects same-class keys acquired out of ascending order", () => {
    const tx = {};
    noteLockAcquisition(tx, LockClass.agentAuthority, "authority:t:b", "t:b");
    expect(() => noteLockAcquisition(tx, LockClass.agentAuthority, "authority:t:a", "t:a")).toThrow(
      LockOrderViolation,
    );
    // Ascending keys and a re-acquisition of a held key are fine.
    noteLockAcquisition(tx, LockClass.agentAuthority, "authority:t:c", "t:c");
    noteLockAcquisition(tx, LockClass.agentAuthority, "authority:t:b", "t:b");
  });

  test("spend precedes authority inside the shared class", async () => {
    const { lockAgentAuthorities, lockAgentSpend } = await import("../lock-order");
    const previous = process.env.STEWARD_DB_MODE;
    process.env.STEWARD_DB_MODE = "pglite";
    try {
      const ordered = {};
      await lockAgentSpend(ordered as never, "a");
      await lockAgentAuthorities(ordered as never, "t", ["a"]);
      const inverted = {};
      await lockAgentAuthorities(inverted as never, "t", ["a"]);
      await expect(lockAgentSpend(inverted as never, "a")).rejects.toThrow(LockOrderViolation);
    } finally {
      if (previous === undefined) delete process.env.STEWARD_DB_MODE;
      else process.env.STEWARD_DB_MODE = previous;
    }
  });

  test("unwinds observations when a savepoint rolls back, keeps them when it is released", () => {
    const tx = {};
    noteLockAcquisition(tx, LockClass.agentAuthority, "authority:t:a", "t:a");
    const unwind = markLockOrderSavepoint(tx);
    noteLockAcquisition(tx, LockClass.auditChain, "audit:t");
    expect(highestHeldLockClass(tx)).toBe(LockClass.auditChain);
    expect(() => noteLockAcquisition(tx, LockClass.agentRow)).toThrow(LockOrderViolation);
    unwind();
    expect(highestHeldLockClass(tx)).toBe(LockClass.agentAuthority);
    noteLockAcquisition(tx, LockClass.agentRow);
    // A released savepoint is not unwound: its chain lock is still held.
    markLockOrderSavepoint(tx);
    noteLockAcquisition(tx, LockClass.auditChain, "audit:t");
    expect(() => noteLockAcquisition(tx, LockClass.agentRow, "agent:t:z")).toThrow(
      LockOrderViolation,
    );
  });

  test("request scope spans handles: an append on one handle flags a lock on another", async () => {
    await runInRequestLockOrderScope(async () => {
      noteLockAcquisition({}, LockClass.auditChain, "audit:t");
      expect(() => noteLockAcquisition({}, LockClass.agentAuthority, "authority:t:a")).toThrow(
        LockOrderViolation,
      );
      // An independent committed unit has its own scope and its own order.
      await runInLockOrderScope(async () => {
        noteLockAcquisition({}, LockClass.agentAuthority, "authority:t:a");
        noteLockAcquisition({}, LockClass.auditChain, "audit:t");
        expect(() => noteLockAcquisition({}, LockClass.agentRow)).toThrow(LockOrderViolation);
      });
    });
  });

  test("the production exemption is exactly NODE_ENV === production", () => {
    const previous = process.env.NODE_ENV;
    try {
      for (const value of [undefined, "", "test", "development", "staging", "Production"]) {
        if (value === undefined) delete process.env.NODE_ENV;
        else process.env.NODE_ENV = value;
        const tx = {};
        noteLockAcquisition(tx, LockClass.auditChain);
        expect(() => noteLockAcquisition(tx, LockClass.agentRow)).toThrow(LockOrderViolation);
      }
      process.env.NODE_ENV = "production";
      const tx = {};
      noteLockAcquisition(tx, LockClass.auditChain);
      noteLockAcquisition(tx, LockClass.agentRow);
    } finally {
      if (previous === undefined) delete process.env.NODE_ENV;
      else process.env.NODE_ENV = previous;
    }
  });
});
