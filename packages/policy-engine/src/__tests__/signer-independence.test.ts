import { describe, expect, test } from "bun:test";
import {
  evaluateSignerIndependence,
  parseSignerIndependenceConfig,
  type SignerIndependenceSigner,
} from "../index";

const A = "0x1000000000000000000000000000000000000001";
const B = "0x2000000000000000000000000000000000000002";
const C = "0x3000000000000000000000000000000000000003";
const D = "0x4000000000000000000000000000000000000004";

const institutionalRoles = parseSignerIndependenceConfig({
  disjointRoles: [
    ["minter", "burner"],
    ["minter", "pauser"],
    ["registrar", "guardian"],
    ["proposer", "approver"],
  ],
  requireDistinctPhysicalSigners: true,
  minExternalSigners: 1,
});

const signers: SignerIndependenceSigner[] = [
  {
    address: A,
    roles: ["minter", "proposer"],
    custody: "steward",
    physicalSignerId: "steward-kms-1",
  },
  {
    address: B,
    roles: ["burner", "approver"],
    custody: "external",
    physicalSignerId: "ledger-ops-1",
  },
  {
    address: C,
    roles: ["pauser", "guardian", "approver"],
    custody: "external",
    physicalSignerId: "yubikey-sec-1",
  },
];

describe("signer independence policy", () => {
  test("accepts a role-separated hybrid 2-of-3 configuration", () => {
    const result = evaluateSignerIndependence({
      config: institutionalRoles,
      signers,
      threshold: 2,
    });
    expect(result).toEqual({ passed: true, violations: [] });
  });

  test("rejects disjoint role violations by address and by physical signer", () => {
    const byAddress = evaluateSignerIndependence({
      config: institutionalRoles,
      signers: [{ ...signers[0], roles: ["minter", "burner"] }, signers[1], signers[2]],
      threshold: 2,
    });
    expect(byAddress.passed).toBe(false);
    expect(byAddress.violations.map((v) => v.code)).toContain("role_conflict");

    const samePerson = evaluateSignerIndependence({
      config: { disjointRoles: [["registrar", "guardian"]] },
      signers: [
        { address: A, roles: ["registrar"], custody: "external", physicalSignerId: "alice" },
        { address: B, roles: ["guardian"], custody: "external", physicalSignerId: "alice" },
        signers[2],
      ],
      threshold: 2,
    });
    expect(samePerson.violations[0]).toMatchObject({ code: "role_conflict", subjects: [A, B] });
  });

  test("rejects duplicate physical signers in configuration and in a quorum", () => {
    const config = evaluateSignerIndependence({
      config: { requireDistinctPhysicalSigners: true },
      signers: [signers[0], { ...signers[1], physicalSignerId: "steward-kms-1" }, signers[2]],
      threshold: 2,
    });
    expect(config.violations.map((v) => v.code)).toEqual(["duplicate_physical_signer"]);

    const quorum = evaluateSignerIndependence({
      config: { requireDistinctPhysicalSigners: true },
      signers,
      threshold: 2,
      approvals: [
        { address: B, physicalSignerId: "shared-device" },
        { address: C, physicalSignerId: "shared-device" },
      ],
    });
    expect(quorum.passed).toBe(false);
    expect(quorum.quorum?.satisfied).toBe(false);
    expect(quorum.violations.map((v) => v.code)).toContain("duplicate_physical_signer");
  });

  test("minExternalSigners prevents Steward alone from reaching threshold", () => {
    const stewardHeavy = evaluateSignerIndependence({
      config: { minExternalSigners: 1 },
      signers: [
        { address: A, custody: "steward" },
        { address: B, custody: "steward" },
        { address: C, custody: "external" },
      ],
      threshold: 2,
    });
    expect(stewardHeavy.violations.map((v) => v.code)).toContain("steward_can_satisfy_threshold");

    const noExternal = evaluateSignerIndependence({
      config: { minExternalSigners: 2 },
      signers: [
        { address: A, custody: "steward" },
        { address: B, custody: "external" },
        { address: C, custody: "steward" },
        { address: D, custody: "steward" },
      ],
      threshold: 3,
    });
    expect(noExternal.violations.map((v) => v.code)).toEqual(
      expect.arrayContaining(["insufficient_external_owners", "steward_can_satisfy_threshold"]),
    );
  });

  test("quorum accounting requires external signatures and blocks proposer self-approval", () => {
    const partial = evaluateSignerIndependence({
      config: institutionalRoles,
      signers,
      threshold: 2,
      approvals: [{ address: B }],
    });
    expect(partial.passed).toBe(true);
    expect(partial.quorum).toMatchObject({ distinctApprovers: 1, satisfied: false });

    const hybrid = evaluateSignerIndependence({
      config: institutionalRoles,
      signers,
      threshold: 2,
      approvals: [{ address: A }, { address: B }],
    });
    expect(hybrid.quorum).toMatchObject({
      distinctApprovers: 2,
      externalApprovers: 1,
      satisfied: true,
    });

    // A Steward-configured owner cannot launder itself as external.
    const laundered = evaluateSignerIndependence({
      config: { minExternalSigners: 2 },
      signers: [
        { address: A, custody: "steward" },
        { address: B, custody: "external" },
        { address: C, custody: "external" },
      ],
      threshold: 2,
      approvals: [{ address: A, custody: "external" }, { address: B }],
    });
    expect(laundered.violations.map((v) => v.code)).toContain("insufficient_external_signatures");

    const selfApproval = evaluateSignerIndependence({
      config: institutionalRoles,
      signers,
      threshold: 2,
      proposer: A,
      approvals: [{ address: A }, { address: B }],
    });
    expect(selfApproval.violations.map((v) => v.code)).toContain("proposer_self_approval");
    expect(selfApproval.quorum?.satisfied).toBe(false);
  });

  test("config parser fails closed", () => {
    expect(() => parseSignerIndependenceConfig({ disjointRoles: [["minter"]] })).toThrow();
    expect(() => parseSignerIndependenceConfig({ disjointRoles: [["a", "a"]] })).toThrow();
    expect(() => parseSignerIndependenceConfig({ minExternalSigners: -1 })).toThrow();
    expect(() =>
      parseSignerIndependenceConfig({ requireDistinctPhysicalSigners: "yes" }),
    ).toThrow();
    expect(parseSignerIndependenceConfig(undefined)).toEqual({});
    expect(
      evaluateSignerIndependence({ config: { minExternalSigners: 3 }, signers, threshold: 2 })
        .violations[0].code,
    ).toBe("invalid_config");
    expect(evaluateSignerIndependence({ config: {}, signers, threshold: 4 }).passed).toBe(false);
  });
});
