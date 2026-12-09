import { describe, expect, test } from "bun:test";
import { encodeFunctionData, parseAbi } from "viem";
import {
  buildInstitutionalContractAllowlistRule,
  decodeInstitutionalEvmCalldata,
  ERC20_SELECTORS,
  isUnlimitedApprovalAmount,
  MAX_UINT256,
  PolicyEngine,
  UNLIMITED_APPROVAL_THRESHOLD,
} from "../index";

const TOKEN = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const SPENDER = "0x1111111111111111111111111111111111111111";
const OTHER_SPENDER = "0x2222222222222222222222222222222222222222";
const OWNER = "0x3333333333333333333333333333333333333333";

const ABI = parseAbi([
  "function transfer(address to, uint256 amount) returns (bool)",
  "function approve(address spender, uint256 amount) returns (bool)",
  "function increaseAllowance(address spender, uint256 addedValue) returns (bool)",
  "function permit(address owner, address spender, uint256 value, uint256 deadline, uint8 v, bytes32 r, bytes32 s)",
  "function setApprovalForAll(address operator, bool approved)",
]);

describe("Institutional ERC-20 and calldata policy guards", () => {
  test("decodes ERC-20 transfer, approve, increaseAllowance, permit, and setApprovalForAll strictly", () => {
    const approveMax = encodeFunctionData({
      abi: ABI,
      functionName: "approve",
      args: [SPENDER, MAX_UINT256],
    });
    const decodedApprove = decodeInstitutionalEvmCalldata(approveMax);
    expect(decodedApprove?.kind).toBe("erc20-approve");
    if (decodedApprove?.kind === "erc20-approve") {
      expect(decodedApprove.spender).toBe(SPENDER.toLowerCase());
      expect(decodedApprove.amount).toBe(MAX_UINT256);
      expect(decodedApprove.unlimited).toBe(true);
    }

    const permitData = encodeFunctionData({
      abi: ABI,
      functionName: "permit",
      args: [
        OWNER,
        SPENDER,
        1_000_000n,
        1_900_000_000n,
        27,
        "0x1111111111111111111111111111111111111111111111111111111111111111",
        "0x2222222222222222222222222222222222222222222222222222222222222222",
      ],
    });
    const decodedPermit = decodeInstitutionalEvmCalldata(permitData);
    expect(decodedPermit?.kind).toBe("erc20-permit");
    if (decodedPermit?.kind === "erc20-permit") {
      expect(decodedPermit.owner).toBe(OWNER.toLowerCase());
      expect(decodedPermit.spender).toBe(SPENDER.toLowerCase());
      expect(decodedPermit.amount).toBe(1_000_000n);
      expect(decodedPermit.unlimited).toBe(false);
    }

    // Truncated calldata fails closed (returns null)
    expect(decodeInstitutionalEvmCalldata(approveMax.slice(0, approveMax.length - 4))).toBeNull();
    expect(isUnlimitedApprovalAmount(UNLIMITED_APPROVAL_THRESHOLD)).toBe(true);
    expect(isUnlimitedApprovalAmount(UNLIMITED_APPROVAL_THRESHOLD - 1n)).toBe(false);
  });

  test("blocks blind MAX_UINT256 approve, increaseAllowance, permit, and setApprovalForAll(true)", async () => {
    const engine = new PolicyEngine();
    const rule = buildInstitutionalContractAllowlistRule({
      maxApprovalAmount: "10000000", // 10 USDC (6 decimals)
      contracts: [
        {
          address: TOKEN,
          selectors: [
            ERC20_SELECTORS.transfer,
            ERC20_SELECTORS.approve,
            ERC20_SELECTORS.increaseAllowance,
            ERC20_SELECTORS.permit,
            ERC20_SELECTORS.setApprovalForAll,
          ],
          constraints: {
            [ERC20_SELECTORS.approve]: { spenderAllowlist: [SPENDER] },
            [ERC20_SELECTORS.increaseAllowance]: { spenderAllowlist: [SPENDER] },
            [ERC20_SELECTORS.permit]: { spenderAllowlist: [SPENDER], fromAllowlist: [OWNER] },
            [ERC20_SELECTORS.transfer]: { recipientAllowlist: [SPENDER], maxAmount: "5000000" },
          },
        },
      ],
    });

    const evalTx = (data: `0x${string}`) =>
      engine.evaluate([rule], {
        request: {
          agentId: "user-wallet-1",
          tenantId: "personal-1",
          to: TOKEN,
          value: "0",
          data,
          chainId: 8453,
        },
        recentTxCount1h: 0,
        recentTxCount24h: 0,
        spentLast24h: 0n,
        spentLast7d: 0n,
      });

    // Blind MAX_UINT256 approve blocked
    const maxApprove = await evalTx(
      encodeFunctionData({ abi: ABI, functionName: "approve", args: [SPENDER, MAX_UINT256] }),
    );
    expect(maxApprove.approved).toBe(false);
    expect(maxApprove.results[0].reason).toContain("unlimited token approval");

    // Blind increaseAllowance blocked
    const maxInc = await evalTx(
      encodeFunctionData({
        abi: ABI,
        functionName: "increaseAllowance",
        args: [SPENDER, UNLIMITED_APPROVAL_THRESHOLD],
      }),
    );
    expect(maxInc.approved).toBe(false);

    // Blind EIP-2612 permit blocked
    const maxPermit = await evalTx(
      encodeFunctionData({
        abi: ABI,
        functionName: "permit",
        args: [
          OWNER,
          SPENDER,
          MAX_UINT256,
          1_900_000_000n,
          27,
          "0x1111111111111111111111111111111111111111111111111111111111111111",
          "0x2222222222222222222222222222222222222222222222222222222222222222",
        ],
      }),
    );
    expect(maxPermit.approved).toBe(false);

    // Blanket setApprovalForAll(true) blocked, revocation (false) allowed
    const blanketOn = await evalTx(
      encodeFunctionData({ abi: ABI, functionName: "setApprovalForAll", args: [SPENDER, true] }),
    );
    expect(blanketOn.approved).toBe(false);

    const blanketOff = await evalTx(
      encodeFunctionData({ abi: ABI, functionName: "setApprovalForAll", args: [SPENDER, false] }),
    );
    expect(blanketOff.approved).toBe(true);

    // Exceeding global maxApprovalAmount blocked
    const overCapApprove = await evalTx(
      encodeFunctionData({ abi: ABI, functionName: "approve", args: [SPENDER, 10_000_001n] }),
    );
    expect(overCapApprove.approved).toBe(false);

    // Wrong spender blocked
    const badSpenderApprove = await evalTx(
      encodeFunctionData({ abi: ABI, functionName: "approve", args: [OTHER_SPENDER, 1_000_000n] }),
    );
    expect(badSpenderApprove.approved).toBe(false);

    // Bounded approval to allowlisted spender succeeds
    const goodApprove = await evalTx(
      encodeFunctionData({ abi: ABI, functionName: "approve", args: [SPENDER, 5_000_000n] }),
    );
    expect(goodApprove.approved).toBe(true);

    // Bounded ERC-20 transfer to allowlisted recipient succeeds; over-cap fails
    const goodTransfer = await evalTx(
      encodeFunctionData({ abi: ABI, functionName: "transfer", args: [SPENDER, 5_000_000n] }),
    );
    expect(goodTransfer.approved).toBe(true);

    const overTransfer = await evalTx(
      encodeFunctionData({ abi: ABI, functionName: "transfer", args: [SPENDER, 5_000_001n] }),
    );
    expect(overTransfer.approved).toBe(false);

    // Truncated approval calldata fails closed
    const truncated = encodeFunctionData({
      abi: ABI,
      functionName: "approve",
      args: [SPENDER, 1_000n],
    }).slice(0, 80) as `0x${string}`;
    const truncRes = await evalTx(truncated);
    expect(truncRes.approved).toBe(false);
  });
});
