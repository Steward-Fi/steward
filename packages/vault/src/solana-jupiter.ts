import { PublicKey } from "@solana/web3.js";
import type { ParsedInstruction } from "./solana-instructions";

/** Jupiter Aggregator v6 program ID. */
export const JUPITER_V6_PROGRAM_ID = "JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4";
/** Canonical Jupiter v6 event authority PDA. */
export const JUPITER_EVENT_AUTHORITY = "D8cy77BBepLMngZx6ZukaTff5hCt1HrWyKk3Hnd9oitf";
/** Orca Whirlpool program ID. */
export const ORCA_WHIRLPOOL_PROGRAM_ID = "whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc";
/** Wrapped SOL mint address. */
export const WRAPPED_SOL_MINT = "So11111111111111111111111111111111111111112";

const TOKEN_PROGRAM_ID = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const TOKEN_2022_PROGRAM_ID = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";
const MEMO_PROGRAM_ID = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr";
const ASSOCIATED_TOKEN_PROGRAM_ID = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";
const SPL_TOKEN_PROGRAMS = new Set<string>([TOKEN_PROGRAM_ID, TOKEN_2022_PROGRAM_ID]);

/**
 * Canonical associated token account for (owner, mint, tokenProgram). Swap
 * source/destination accounts must equal this so a "verified" swap cannot
 * route its output into a token account controlled by someone else while the
 * policy envelope only sees the Jupiter program as the recipient.
 */
function canonicalAta(owner: string, mint: string, tokenProgram: string): string | null {
  try {
    const [ata] = PublicKey.findProgramAddressSync(
      [
        new PublicKey(owner).toBuffer(),
        new PublicKey(tokenProgram).toBuffer(),
        new PublicKey(mint).toBuffer(),
      ],
      new PublicKey(ASSOCIATED_TOKEN_PROGRAM_ID),
    );
    return ata.toBase58();
  } catch {
    return null;
  }
}

/** sha256("global:route_v2")[0..8] = bb64facc31c4af14 */
export const JUPITER_ROUTE_V2_DISCRIMINATOR = new Uint8Array([
  0xbb, 0x64, 0xfa, 0xcc, 0x31, 0xc4, 0xaf, 0x14,
]);
/** sha256("global:shared_accounts_route_v2")[0..8] = d19853937cfed8e9 */
export const JUPITER_SHARED_ACCOUNTS_ROUTE_V2_DISCRIMINATOR = new Uint8Array([
  0xd1, 0x98, 0x53, 0x93, 0x7c, 0xfe, 0xd8, 0xe9,
]);

const WHIRLPOOL_V1_VARIANT = 17;
const WHIRLPOOL_V2_VARIANT = 47;
const FULL_BPS = 10_000;

interface DecodedWhirlpoolLeg {
  variant: typeof WHIRLPOOL_V1_VARIANT | typeof WHIRLPOOL_V2_VARIANT;
  aToB: boolean;
  bps: number;
  inputIndex: number;
  outputIndex: number;
}

function matchesPrefix(data: Uint8Array, prefix: Uint8Array): boolean {
  if (data.length < prefix.length) return false;
  for (let i = 0; i < prefix.length; i += 1) {
    if (data[i] !== prefix[i]) return false;
  }
  return true;
}

function readU16LE(data: Uint8Array, offset: number): number {
  return (data[offset] | (data[offset + 1] << 8)) >>> 0;
}

function readU32LE(data: Uint8Array, offset: number): number {
  return (
    (data[offset] |
      (data[offset + 1] << 8) |
      (data[offset + 2] << 16) |
      (data[offset + 3] << 24)) >>>
    0
  );
}

function readU64LE(data: Uint8Array, offset: number): bigint {
  const lo = BigInt(readU32LE(data, offset));
  const hi = BigInt(readU32LE(data, offset + 4));
  return (hi << 32n) | lo;
}

/**
 * Exact integer-ceiling minimum output floor for a Jupiter exact-in quote:
 *   ceil(quotedOutAmount * (10000 - slippageBps) / 10000)
 */
export function computeJupiterMinimumOutput(quotedOutAmount: bigint, slippageBps: number): bigint {
  if (quotedOutAmount <= 0n) {
    throw new Error("quotedOutAmount must be positive");
  }
  if (!Number.isInteger(slippageBps) || slippageBps < 0 || slippageBps >= FULL_BPS) {
    throw new Error("slippageBps must be an integer in [0, 9999]");
  }
  const scaled = quotedOutAmount * BigInt(FULL_BPS - slippageBps);
  return (scaled + BigInt(FULL_BPS - 1)) / BigInt(FULL_BPS);
}

function decodeWhirlpoolLegs(
  data: Uint8Array,
  startOffset: number,
  legCount: number,
): DecodedWhirlpoolLeg[] | string {
  if (legCount < 1 || legCount > 2) {
    return `unsupported Jupiter route_v2 leg count ${legCount}`;
  }

  const legs: DecodedWhirlpoolLeg[] = [];
  let cursor = startOffset;

  for (let i = 0; i < legCount; i += 1) {
    if (cursor + 6 > data.length) {
      return `truncated Jupiter route_v2 leg ${i}`;
    }
    const variant = data[cursor];
    const direction = data[cursor + 1];
    if (direction !== 0 && direction !== 1) {
      return `invalid Jupiter Whirlpool leg ${i} direction byte ${direction}`;
    }

    if (variant === WHIRLPOOL_V1_VARIANT) {
      const bps = readU16LE(data, cursor + 2);
      const inputIndex = data[cursor + 4];
      const outputIndex = data[cursor + 5];
      if (bps <= 0 || inputIndex === outputIndex) {
        return `invalid Jupiter Whirlpool v1 leg ${i} split or indices`;
      }
      legs.push({
        variant: WHIRLPOOL_V1_VARIANT,
        aToB: direction === 1,
        bps,
        inputIndex,
        outputIndex,
      });
      cursor += 6;
      continue;
    }

    if (variant === WHIRLPOOL_V2_VARIANT) {
      if (cursor + 7 > data.length) {
        return `truncated Jupiter Whirlpool v2 leg ${i}`;
      }
      if (data[cursor + 2] !== 0) {
        return `unsupported Jupiter Whirlpool v2 remainingAccountsInfo length ${data[cursor + 2]}`;
      }
      const bps = readU16LE(data, cursor + 3);
      const inputIndex = data[cursor + 5];
      const outputIndex = data[cursor + 6];
      if (bps <= 0 || inputIndex === outputIndex) {
        return `invalid Jupiter Whirlpool v2 leg ${i} split or indices`;
      }
      legs.push({
        variant: WHIRLPOOL_V2_VARIANT,
        aToB: direction === 1,
        bps,
        inputIndex,
        outputIndex,
      });
      cursor += 7;
      continue;
    }

    return `unsupported Jupiter route venue variant ${variant}`;
  }

  if (cursor !== data.length) {
    return `unexpected trailing bytes in Jupiter swap data (${data.length - cursor} extra byte(s))`;
  }

  if (legs.length === 1) {
    if (legs[0].bps !== FULL_BPS) {
      return `single-leg Jupiter swap must allocate ${FULL_BPS} bps (got ${legs[0].bps})`;
    }
  } else {
    const [first, second] = legs;
    const parallelSplit =
      first.inputIndex === second.inputIndex &&
      first.outputIndex === second.outputIndex &&
      first.bps + second.bps === FULL_BPS;
    const sequentialHop =
      first.outputIndex === second.inputIndex &&
      first.inputIndex !== second.outputIndex &&
      first.bps === FULL_BPS &&
      second.bps === FULL_BPS;
    if (!parallelSplit && !sequentialHop) {
      return "invalid 2-leg Jupiter route split or hop topology";
    }
  }

  return legs;
}

function verifyWhirlpoolCpiGroups(params: {
  accounts: PublicKey[];
  startOffset: number;
  legs: DecodedWhirlpoolLeg[];
  cpiOwner: string;
  sourceTokenAccount: string;
  destinationTokenAccount: string;
  isParallelOrSingle: boolean;
}): string | null {
  const {
    accounts,
    startOffset,
    legs,
    cpiOwner,
    sourceTokenAccount,
    destinationTokenAccount,
    isParallelOrSingle,
  } = params;

  // For single-leg and parallel-split routes every leg moves source -> destination.
  // For a sequential 2-hop route the first leg must still debit the swap source
  // and the second leg must still credit the swap destination; only the
  // intermediate account is left to Jupiter's on-chain checks.
  const legOwnerAccountsMismatch = (
    ownerA: string,
    ownerB: string,
    leg: DecodedWhirlpoolLeg,
    legIndex: number,
  ): boolean => {
    const [legInput, legOutput] = leg.aToB ? [ownerA, ownerB] : [ownerB, ownerA];
    if (isParallelOrSingle) {
      return legInput !== sourceTokenAccount || legOutput !== destinationTokenAccount;
    }
    if (legIndex === 0) {
      return legInput !== sourceTokenAccount || legOutput === destinationTokenAccount;
    }
    return legOutput !== destinationTokenAccount || legInput === sourceTokenAccount;
  };

  let offset = startOffset;
  for (let i = 0; i < legs.length; i += 1) {
    const leg = legs[i];
    const groupLen = leg.variant === WHIRLPOOL_V1_VARIANT ? 12 : 16;
    if (offset + groupLen > accounts.length) {
      return `truncated Whirlpool CPI account group for leg ${i}`;
    }
    const group = accounts.slice(offset, offset + groupLen).map((k) => k.toBase58());
    if (group[0] !== ORCA_WHIRLPOOL_PROGRAM_ID) {
      return `unexpected AMM program ${group[0]} in Jupiter leg ${i} (expected Orca Whirlpool)`;
    }

    if (leg.variant === WHIRLPOOL_V1_VARIANT) {
      if (group[1] !== TOKEN_PROGRAM_ID || group[2] !== cpiOwner) {
        return `Whirlpool v1 leg ${i} token program or authority mismatch`;
      }
      const mismatch = legOwnerAccountsMismatch(group[4], group[6], leg, i);
      if (mismatch) {
        return `Whirlpool v1 leg ${i} owner token accounts do not match swap source/destination`;
      }
    } else {
      if (
        !SPL_TOKEN_PROGRAMS.has(group[1]) ||
        !SPL_TOKEN_PROGRAMS.has(group[2]) ||
        group[3] !== MEMO_PROGRAM_ID ||
        group[4] !== cpiOwner
      ) {
        return `Whirlpool v2 leg ${i} token/memo program or authority mismatch`;
      }
      const mismatch = legOwnerAccountsMismatch(group[8], group[10], leg, i);
      if (mismatch) {
        return `Whirlpool v2 leg ${i} owner token accounts do not match swap source/destination`;
      }
    }

    offset += groupLen;
  }

  if (offset !== accounts.length) {
    return `unexpected trailing Jupiter accounts (${accounts.length - offset} extra account(s))`;
  }

  return null;
}

/**
 * Strictly fail-closed byte-level decoder for Jupiter v6 `route_v2` and
 * `shared_accounts_route_v2` instructions with verified Orca Whirlpool legs.
 */
export function decodeJupiterSwapInstruction(
  index: number,
  data: Uint8Array,
  accounts: PublicKey[],
  feePayer: string | undefined,
): ParsedInstruction {
  const unparsed = (reason: string): ParsedInstruction => ({
    programId: JUPITER_V6_PROGRAM_ID,
    index,
    unparsed: true,
    reason,
    fields: {},
  });

  const isRouteV2 = matchesPrefix(data, JUPITER_ROUTE_V2_DISCRIMINATOR);
  const isSharedRouteV2 =
    !isRouteV2 && matchesPrefix(data, JUPITER_SHARED_ACCOUNTS_ROUTE_V2_DISCRIMINATOR);

  if (!isRouteV2 && !isSharedRouteV2) {
    return unparsed("unsupported Jupiter instruction discriminator");
  }

  const headerOffset = isSharedRouteV2 ? 9 : 8;
  const minLength = headerOffset + 26;
  if (data.length < minLength) {
    return unparsed(
      `truncated Jupiter ${isSharedRouteV2 ? "shared_accounts_route_v2" : "route_v2"} header`,
    );
  }

  const routeId = isSharedRouteV2 ? data[8] : undefined;
  const inAmount = readU64LE(data, headerOffset);
  const quotedOutAmount = readU64LE(data, headerOffset + 8);
  const slippageBps = readU16LE(data, headerOffset + 16);
  const platformFeeBps = readU16LE(data, headerOffset + 18);
  const positiveSlippageBps = readU16LE(data, headerOffset + 20);
  const legCount = readU32LE(data, headerOffset + 22);

  if (inAmount <= 0n || quotedOutAmount <= 0n) {
    return unparsed("Jupiter swap inAmount and quotedOutAmount must be positive");
  }
  if (slippageBps >= FULL_BPS) {
    return unparsed(`Jupiter swap slippageBps ${slippageBps} exceeds maximum`);
  }
  if (platformFeeBps !== 0) {
    return unparsed(`Jupiter swap nonzero platformFeeBps (${platformFeeBps}) is unsupported`);
  }
  if (positiveSlippageBps !== 0) {
    return unparsed(
      `Jupiter swap nonzero positiveSlippageBps (${positiveSlippageBps}) is unsupported`,
    );
  }

  const legsOrError = decodeWhirlpoolLegs(data, headerOffset + 26, legCount);
  if (typeof legsOrError === "string") {
    return unparsed(legsOrError);
  }
  const legs = legsOrError;
  const isParallelOrSingle =
    legs.length === 1 ||
    (legs[0].inputIndex === legs[1].inputIndex && legs[0].outputIndex === legs[1].outputIndex);

  let owner: string;
  let sourceTokenAccount: string;
  let destinationTokenAccount: string;
  let inputMint: string;
  let outputMint: string;
  let cpiOwner: string;
  let cpiSourceTokenAccount: string;
  let cpiDestinationTokenAccount: string;
  let cpiStartOffset: number;

  if (isRouteV2) {
    if (accounts.length < 10) {
      return unparsed("truncated Jupiter route_v2 fixed accounts");
    }
    const keys = accounts.slice(0, 10).map((k) => k.toBase58());
    const [
      userTransferAuthority,
      userSourceTokenAccount,
      userDestinationTokenAccount,
      sourceMint,
      destinationMint,
      sourceTokenProgram,
      destinationTokenProgram,
      platformFeeAccount,
      eventAuthority,
      programAccount,
    ] = keys;

    if (feePayer && userTransferAuthority !== feePayer) {
      return unparsed("Jupiter route_v2 authority does not match transaction fee payer");
    }
    if (sourceMint === destinationMint) {
      return unparsed("Jupiter route_v2 source and destination mints must differ");
    }
    if (
      !SPL_TOKEN_PROGRAMS.has(sourceTokenProgram) ||
      !SPL_TOKEN_PROGRAMS.has(destinationTokenProgram)
    ) {
      return unparsed("Jupiter route_v2 token program accounts are invalid");
    }
    if (
      platformFeeAccount !== JUPITER_V6_PROGRAM_ID ||
      eventAuthority !== JUPITER_EVENT_AUTHORITY ||
      programAccount !== JUPITER_V6_PROGRAM_ID
    ) {
      return unparsed("Jupiter route_v2 program/event/fee sentinel accounts are invalid");
    }

    if (
      userSourceTokenAccount !==
        canonicalAta(userTransferAuthority, sourceMint, sourceTokenProgram) ||
      userDestinationTokenAccount !==
        canonicalAta(userTransferAuthority, destinationMint, destinationTokenProgram)
    ) {
      return unparsed(
        "Jupiter route_v2 source/destination token accounts are not the authority's associated token accounts",
      );
    }

    owner = userTransferAuthority;
    sourceTokenAccount = userSourceTokenAccount;
    destinationTokenAccount = userDestinationTokenAccount;
    inputMint = sourceMint;
    outputMint = destinationMint;
    cpiOwner = userTransferAuthority;
    cpiSourceTokenAccount = userSourceTokenAccount;
    cpiDestinationTokenAccount = userDestinationTokenAccount;
    cpiStartOffset = 10;
  } else {
    if (accounts.length < 12) {
      return unparsed("truncated Jupiter shared_accounts_route_v2 fixed accounts");
    }
    const programAuthority = accounts[0].toBase58();
    const userTransferAuthority = accounts[1].toBase58();
    const userSourceTokenAccount = accounts[2].toBase58();
    const programSourceTokenAccount = accounts[3].toBase58();
    const programDestinationTokenAccount = accounts[4].toBase58();
    const userDestinationTokenAccount = accounts[5].toBase58();
    const sourceMint = accounts[6].toBase58();
    const destinationMint = accounts[7].toBase58();
    const sourceTokenProgram = accounts[8].toBase58();
    const destinationTokenProgram = accounts[9].toBase58();

    if (feePayer && userTransferAuthority !== feePayer) {
      return unparsed(
        "Jupiter shared_accounts_route_v2 authority does not match transaction fee payer",
      );
    }
    if (sourceMint === destinationMint) {
      return unparsed("Jupiter shared_accounts_route_v2 source and destination mints must differ");
    }
    if (
      !SPL_TOKEN_PROGRAMS.has(sourceTokenProgram) ||
      !SPL_TOKEN_PROGRAMS.has(destinationTokenProgram)
    ) {
      return unparsed("Jupiter shared_accounts_route_v2 token program accounts are invalid");
    }

    // Support both canonical 12-account layout ([10]=eventAuthority, [11]=program)
    // and 13-account layout with zero-fee platformFeeAccount sentinel at [10]=JUP6.
    const k10 = accounts[10].toBase58();
    const k11 = accounts[11].toBase58();
    if (k10 === JUPITER_EVENT_AUTHORITY && k11 === JUPITER_V6_PROGRAM_ID) {
      cpiStartOffset = 12;
    } else if (
      accounts.length >= 13 &&
      k10 === JUPITER_V6_PROGRAM_ID &&
      k11 === JUPITER_EVENT_AUTHORITY &&
      accounts[12].toBase58() === JUPITER_V6_PROGRAM_ID
    ) {
      cpiStartOffset = 13;
    } else {
      return unparsed(
        "Jupiter shared_accounts_route_v2 program/event/fee sentinel accounts are invalid",
      );
    }

    if (
      userSourceTokenAccount !==
        canonicalAta(userTransferAuthority, sourceMint, sourceTokenProgram) ||
      userDestinationTokenAccount !==
        canonicalAta(userTransferAuthority, destinationMint, destinationTokenProgram)
    ) {
      return unparsed(
        "Jupiter shared_accounts_route_v2 source/destination token accounts are not the authority's associated token accounts",
      );
    }

    owner = userTransferAuthority;
    sourceTokenAccount = userSourceTokenAccount;
    destinationTokenAccount = userDestinationTokenAccount;
    inputMint = sourceMint;
    outputMint = destinationMint;
    cpiOwner = programAuthority;
    cpiSourceTokenAccount = programSourceTokenAccount;
    cpiDestinationTokenAccount = programDestinationTokenAccount;
  }

  const cpiError = verifyWhirlpoolCpiGroups({
    accounts,
    startOffset: cpiStartOffset,
    legs,
    cpiOwner,
    sourceTokenAccount: cpiSourceTokenAccount,
    destinationTokenAccount: cpiDestinationTokenAccount,
    isParallelOrSingle,
  });
  if (cpiError) {
    return unparsed(cpiError);
  }

  const minimumOutput = computeJupiterMinimumOutput(quotedOutAmount, slippageBps);
  const venues = Array.from(
    new Set(
      legs.map((leg) => (leg.variant === WHIRLPOOL_V1_VARIANT ? "whirlpool-v1" : "whirlpool-v2")),
    ),
  );

  return {
    programId: JUPITER_V6_PROGRAM_ID,
    index,
    instructionType: isSharedRouteV2 ? "jupiter:SharedAccountsRouteV2" : "jupiter:RouteV2",
    unparsed: false,
    fields: {
      owner,
      inputMint,
      outputMint,
      sourceTokenAccount,
      destinationTokenAccount,
      inputAmount: inAmount.toString(),
      quotedOutput: quotedOutAmount.toString(),
      minimumOutput: minimumOutput.toString(),
      slippageBps,
      legCount: legs.length,
      venues: venues.join(","),
      ...(routeId !== undefined ? { routeId } : {}),
    },
  };
}
