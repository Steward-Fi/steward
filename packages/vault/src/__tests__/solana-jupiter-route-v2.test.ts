import { describe, expect, test } from "bun:test";
import {
  AddressLookupTableAccount,
  ComputeBudgetProgram,
  Keypair,
  MessageV0,
  PublicKey,
  SystemProgram,
  TransactionInstruction,
  VersionedTransaction,
} from "@solana/web3.js";
import {
  ASSOCIATED_TOKEN_PROGRAM_ID,
  computeJupiterMinimumOutput,
  deriveSolanaPolicyFields,
  executionPayloadDigestForGovernedSolanaParsedSign,
  extractSolanaLookupTableAddresses,
  JUPITER_EVENT_AUTHORITY,
  JUPITER_ROUTE_V2_DISCRIMINATOR,
  JUPITER_SHARED_ACCOUNTS_ROUTE_V2_DISCRIMINATOR,
  JUPITER_V6_PROGRAM_ID,
  MEMO_PROGRAM_ID,
  normalizedSolanaMessageDigest,
  ORCA_WHIRLPOOL_PROGRAM_ID,
  parseSolanaTransaction,
  SYSTEM_PROGRAM_ID,
  TOKEN_PROGRAM_ID,
  WRAPPED_SOL_MINT,
} from "../index";

const RECENT_BLOCKHASH = "11111111111111111111111111111111";
const USDC_MINT = new PublicKey("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v");
const WSOL_MINT = new PublicKey(WRAPPED_SOL_MINT);
const JUPITER_PROGRAM = new PublicKey(JUPITER_V6_PROGRAM_ID);
const JUPITER_EVENT = new PublicKey(JUPITER_EVENT_AUTHORITY);
const WHIRLPOOL_PROGRAM = new PublicKey(ORCA_WHIRLPOOL_PROGRAM_ID);
const TOKEN_PROGRAM = new PublicKey(TOKEN_PROGRAM_ID);
const ATA_PROGRAM = new PublicKey(ASSOCIATED_TOKEN_PROGRAM_ID);
const MEMO_PROGRAM = new PublicKey(MEMO_PROGRAM_ID);

function deriveAta(owner: PublicKey, mint: PublicKey, tokenProgram = TOKEN_PROGRAM): PublicKey {
  return PublicKey.findProgramAddressSync(
    [owner.toBuffer(), tokenProgram.toBuffer(), mint.toBuffer()],
    ATA_PROGRAM,
  )[0];
}

function u16le(value: number): Uint8Array {
  const out = new Uint8Array(2);
  new DataView(out.buffer).setUint16(0, value, true);
  return out;
}

function u32le(value: number): Uint8Array {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value, true);
  return out;
}

function u64le(value: bigint): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, value, true);
  return out;
}

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function whirlpoolV1Leg(aToB: boolean, bps: number, inputIndex = 0, outputIndex = 1): Uint8Array {
  return concatBytes(
    new Uint8Array([17, aToB ? 1 : 0]),
    u16le(bps),
    new Uint8Array([inputIndex, outputIndex]),
  );
}

function whirlpoolV2Leg(
  aToB: boolean,
  bps: number,
  inputIndex = 0,
  outputIndex = 1,
  remainingAccountsInfoLen = 0,
): Uint8Array {
  return concatBytes(
    new Uint8Array([47, aToB ? 1 : 0, remainingAccountsInfoLen]),
    u16le(bps),
    new Uint8Array([inputIndex, outputIndex]),
  );
}

function whirlpoolV1Accounts(
  owner: PublicKey,
  sourceAta: PublicKey,
  targetAta: PublicKey,
  aToB: boolean,
): PublicKey[] {
  const [ownerA, ownerB] = aToB ? [sourceAta, targetAta] : [targetAta, sourceAta];
  return [
    WHIRLPOOL_PROGRAM,
    TOKEN_PROGRAM,
    owner,
    Keypair.generate().publicKey, // whirlpool state
    ownerA,
    Keypair.generate().publicKey, // vault A
    ownerB,
    Keypair.generate().publicKey, // vault B
    Keypair.generate().publicKey, // tick array 0
    Keypair.generate().publicKey, // tick array 1
    Keypair.generate().publicKey, // tick array 2
    Keypair.generate().publicKey, // oracle
  ];
}

function whirlpoolV2Accounts(
  owner: PublicKey,
  sourceAta: PublicKey,
  targetAta: PublicKey,
  aToB: boolean,
): PublicKey[] {
  const [ownerA, ownerB] = aToB ? [sourceAta, targetAta] : [targetAta, sourceAta];
  return [
    WHIRLPOOL_PROGRAM,
    TOKEN_PROGRAM,
    TOKEN_PROGRAM,
    MEMO_PROGRAM,
    owner,
    Keypair.generate().publicKey, // whirlpool state
    WSOL_MINT,
    USDC_MINT,
    ownerA,
    Keypair.generate().publicKey, // vault A
    ownerB,
    Keypair.generate().publicKey, // vault B
    Keypair.generate().publicKey, // tick array 0
    Keypair.generate().publicKey, // tick array 1
    Keypair.generate().publicKey, // tick array 2
    Keypair.generate().publicKey, // oracle
  ];
}

function ataCreateIdempotentIx(
  payer: PublicKey,
  owner: PublicKey,
  mint: PublicKey,
  ataOverride?: PublicKey,
): TransactionInstruction {
  const ata = ataOverride ?? deriveAta(owner, mint);
  return new TransactionInstruction({
    programId: ATA_PROGRAM,
    keys: [
      { pubkey: payer, isSigner: true, isWritable: true },
      { pubkey: ata, isSigner: false, isWritable: true },
      { pubkey: owner, isSigner: false, isWritable: false },
      { pubkey: mint, isSigner: false, isWritable: false },
      { pubkey: new PublicKey(SYSTEM_PROGRAM_ID), isSigner: false, isWritable: false },
      { pubkey: TOKEN_PROGRAM, isSigner: false, isWritable: false },
    ],
    data: Buffer.from([1]),
  });
}

function syncNativeIx(account: PublicKey): TransactionInstruction {
  return new TransactionInstruction({
    programId: TOKEN_PROGRAM,
    keys: [{ pubkey: account, isSigner: false, isWritable: true }],
    data: Buffer.from([17]),
  });
}

function closeAccountIx(
  account: PublicKey,
  destination: PublicKey,
  owner: PublicKey,
): TransactionInstruction {
  return new TransactionInstruction({
    programId: TOKEN_PROGRAM,
    keys: [
      { pubkey: account, isSigner: false, isWritable: true },
      { pubkey: destination, isSigner: false, isWritable: true },
      { pubkey: owner, isSigner: true, isWritable: false },
    ],
    data: Buffer.from([9]),
  });
}

function buildRouteV2Ix(params: {
  owner: PublicKey;
  sourceAta: PublicKey;
  targetAta: PublicKey;
  inputMint: PublicKey;
  outputMint: PublicKey;
  inAmount: bigint;
  quotedOutAmount: bigint;
  slippageBps: number;
  platformFeeBps?: number;
  positiveSlippageBps?: number;
  legs: Uint8Array[];
  cpiAccounts: PublicKey[];
  discriminator?: Uint8Array;
  trailingData?: Uint8Array;
  platformFeeAccount?: PublicKey;
}): TransactionInstruction {
  const data = concatBytes(
    params.discriminator ?? JUPITER_ROUTE_V2_DISCRIMINATOR,
    u64le(params.inAmount),
    u64le(params.quotedOutAmount),
    u16le(params.slippageBps),
    u16le(params.platformFeeBps ?? 0),
    u16le(params.positiveSlippageBps ?? 0),
    u32le(params.legs.length),
    ...params.legs,
    ...(params.trailingData ? [params.trailingData] : []),
  );
  const fixedAccounts: PublicKey[] = [
    params.owner,
    params.sourceAta,
    params.targetAta,
    params.inputMint,
    params.outputMint,
    TOKEN_PROGRAM,
    TOKEN_PROGRAM,
    params.platformFeeAccount ?? JUPITER_PROGRAM,
    JUPITER_EVENT,
    JUPITER_PROGRAM,
  ];
  return new TransactionInstruction({
    programId: JUPITER_PROGRAM,
    keys: [...fixedAccounts, ...params.cpiAccounts].map((pubkey, idx) => ({
      pubkey,
      isSigner: idx === 0,
      isWritable: idx === 1 || idx === 2,
    })),
    data: Buffer.from(data),
  });
}

function buildSharedAccountsRouteV2Ix(params: {
  programAuthority: PublicKey;
  owner: PublicKey;
  sourceAta: PublicKey;
  programSourceAta: PublicKey;
  programDestAta: PublicKey;
  targetAta: PublicKey;
  inputMint: PublicKey;
  outputMint: PublicKey;
  routeId: number;
  inAmount: bigint;
  quotedOutAmount: bigint;
  slippageBps: number;
  legs: Uint8Array[];
  cpiAccounts: PublicKey[];
  includePlatformFeeSentinel?: boolean;
}): TransactionInstruction {
  const data = concatBytes(
    JUPITER_SHARED_ACCOUNTS_ROUTE_V2_DISCRIMINATOR,
    new Uint8Array([params.routeId]),
    u64le(params.inAmount),
    u64le(params.quotedOutAmount),
    u16le(params.slippageBps),
    u16le(0),
    u16le(0),
    u32le(params.legs.length),
    ...params.legs,
  );
  const fixedAccounts: PublicKey[] = [
    params.programAuthority,
    params.owner,
    params.sourceAta,
    params.programSourceAta,
    params.programDestAta,
    params.targetAta,
    params.inputMint,
    params.outputMint,
    TOKEN_PROGRAM,
    TOKEN_PROGRAM,
    ...(params.includePlatformFeeSentinel ? [JUPITER_PROGRAM] : []),
    JUPITER_EVENT,
    JUPITER_PROGRAM,
  ];
  return new TransactionInstruction({
    programId: JUPITER_PROGRAM,
    keys: [...fixedAccounts, ...params.cpiAccounts].map((pubkey, idx) => ({
      pubkey,
      isSigner: idx === 1,
      isWritable: idx >= 2 && idx <= 5,
    })),
    data: Buffer.from(data),
  });
}

function compileV0Base64(
  payer: PublicKey,
  instructions: TransactionInstruction[],
  lookupTables: AddressLookupTableAccount[] = [],
): string {
  const message = MessageV0.compile({
    payerKey: payer,
    instructions,
    recentBlockhash: RECENT_BLOCKHASH,
    addressLookupTableAccounts: lookupTables,
  });
  return Buffer.from(new VersionedTransaction(message).serialize()).toString("base64");
}

function makeLookupTable(addresses: PublicKey[]): {
  account: AddressLookupTableAccount;
  map: Record<string, string[]>;
} {
  const key = Keypair.generate().publicKey;
  const account = new AddressLookupTableAccount({
    key,
    state: {
      deactivationSlot: BigInt("18446744073709551615"),
      lastExtendedSlot: 1,
      lastExtendedSlotStartIndex: 0,
      authority: undefined,
      addresses,
    },
  });
  return {
    account,
    map: { [key.toBase58()]: addresses.map((a) => a.toBase58()) },
  };
}

describe("computeJupiterMinimumOutput", () => {
  test("computes integer ceiling floor matching Open Scouter boundary fixtures", () => {
    expect(computeJupiterMinimumOutput(9_014_047n, 50)).toBe(8_968_977n);
    expect(computeJupiterMinimumOutput(110_911_204n, 50)).toBe(110_356_648n);
    expect(computeJupiterMinimumOutput(1n, 50)).toBe(1n);
  });
});

describe("v0 Address Lookup Table resolution", () => {
  test("fails closed without lookupTables and resolves cleanly with trusted lookupTables", () => {
    const payer = Keypair.generate().publicKey;
    const recipient = Keypair.generate().publicKey;
    const { account, map } = makeLookupTable([recipient]);
    const base64 = compileV0Base64(
      payer,
      [SystemProgram.transfer({ fromPubkey: payer, toPubkey: recipient, lamports: 42_000 })],
      [account],
    );

    expect(extractSolanaLookupTableAddresses(base64)).toEqual([account.key.toBase58()]);

    const withoutLuts = parseSolanaTransaction(base64);
    expect(withoutLuts.fullyParsed).toBe(false);

    const withLuts = parseSolanaTransaction(base64, { lookupTables: map });
    expect(withLuts.fullyParsed).toBe(true);
    expect(withLuts.totalLamports).toBe("42000");
    expect(withLuts.lamportRecipients).toEqual([recipient.toBase58()]);

    const missingLut = parseSolanaTransaction(base64, { lookupTables: {} });
    expect(missingLut.fullyParsed).toBe(false);
    expect(missingLut.unparsedReasons[0]).toContain("missing resolved address lookup table");

    const truncatedLut = parseSolanaTransaction(base64, {
      lookupTables: { [account.key.toBase58()]: [] },
    });
    expect(truncatedLut.fullyParsed).toBe(false);
    expect(truncatedLut.unparsedReasons[0]).toContain("out of range");
  });
});

describe("Jupiter route_v2 & shared_accounts_route_v2 decoding", () => {
  test("decodes a full SOL->USDC route_v2 Whirlpool v1 swap with wrapping, ATA, and self-refund close", () => {
    const owner = Keypair.generate().publicKey;
    const wsolAta = deriveAta(owner, WSOL_MINT);
    const usdcAta = deriveAta(owner, USDC_MINT);
    const inAmount = 100_000_000n;
    const quotedOut = 9_014_047n;
    const cpiAccounts = whirlpoolV1Accounts(owner, wsolAta, usdcAta, true);

    const base64 = compileV0Base64(owner, [
      ComputeBudgetProgram.setComputeUnitLimit({ units: 250_000 }),
      ComputeBudgetProgram.setComputeUnitPrice({ microLamports: 1_000 }),
      ataCreateIdempotentIx(owner, owner, WSOL_MINT),
      ataCreateIdempotentIx(owner, owner, USDC_MINT),
      SystemProgram.transfer({ fromPubkey: owner, toPubkey: wsolAta, lamports: Number(inAmount) }),
      syncNativeIx(wsolAta),
      buildRouteV2Ix({
        owner,
        sourceAta: wsolAta,
        targetAta: usdcAta,
        inputMint: WSOL_MINT,
        outputMint: USDC_MINT,
        inAmount,
        quotedOutAmount: quotedOut,
        slippageBps: 50,
        legs: [whirlpoolV1Leg(true, 10_000)],
        cpiAccounts,
      }),
      closeAccountIx(wsolAta, owner, owner),
    ]);

    const summary = parseSolanaTransaction(base64);
    expect(summary.fullyParsed).toBe(true);
    expect(summary.unparsedReasons).toEqual([]);
    expect(summary.swaps).toHaveLength(1);
    expect(summary.swaps[0]).toEqual({
      programId: JUPITER_V6_PROGRAM_ID,
      instructionType: "jupiter:RouteV2",
      owner: owner.toBase58(),
      inputMint: WRAPPED_SOL_MINT,
      outputMint: USDC_MINT.toBase58(),
      sourceTokenAccount: wsolAta.toBase58(),
      destinationTokenAccount: usdcAta.toBase58(),
      inputAmount: "100000000",
      quotedOutput: "9014047",
      minimumOutput: "8968977",
      slippageBps: 50,
      legCount: 1,
      venues: ["whirlpool-v1"],
    });

    const derived = deriveSolanaPolicyFields(summary);
    expect(derived.fullyParsed).toBe(true);
    expect(derived.to).toBe(JUPITER_V6_PROGRAM_ID);
    expect(derived.value).toBe("100000000");
    expect(derived.movesNativeSol).toBe(true);
    expect(derived.mints).toEqual([WRAPPED_SOL_MINT, USDC_MINT.toBase58()]);
    expect(derived.programIds).toContain(JUPITER_V6_PROGRAM_ID);
    expect(derived.programIds).toContain(ORCA_WHIRLPOOL_PROGRAM_ID);

    // Governed payload digest binds decoded swap terms.
    const messageDigest = normalizedSolanaMessageDigest(base64);
    const baseSwapEffect = {
      programId: JUPITER_V6_PROGRAM_ID,
      inputMint: WRAPPED_SOL_MINT,
      outputMint: USDC_MINT.toBase58(),
      inputAmount: "100000000",
      minimumOutput: "8968977",
      slippageBps: 50,
      venues: ["whirlpool-v1"],
    };
    const digestA = executionPayloadDigestForGovernedSolanaParsedSign(
      {
        agentId: "agent-1",
        tenantId: "tenant-1",
        transaction: base64,
        chainId: 101,
        broadcast: false,
      },
      {
        messageDigest,
        policyRevisionHash: "rev-1",
        parsedEffects: {
          movesNativeSol: derived.movesNativeSol,
          programIds: derived.programIds,
          tokenTransfers: [],
          swaps: [baseSwapEffect],
        },
      },
    );
    const digestB = executionPayloadDigestForGovernedSolanaParsedSign(
      {
        agentId: "agent-1",
        tenantId: "tenant-1",
        transaction: base64,
        chainId: 101,
        broadcast: false,
      },
      {
        messageDigest,
        policyRevisionHash: "rev-1",
        parsedEffects: {
          movesNativeSol: derived.movesNativeSol,
          programIds: derived.programIds,
          tokenTransfers: [],
          swaps: [{ ...baseSwapEffect, minimumOutput: "8968976" }],
        },
      },
    );
    expect(digestA).not.toBe(digestB);
  });

  test("decodes a 2-leg USDC->SOL route_v2 split (Whirlpool v1 + v2) over a v0 Address Lookup Table", () => {
    const owner = Keypair.generate().publicKey;
    const wsolAta = deriveAta(owner, WSOL_MINT);
    const usdcAta = deriveAta(owner, USDC_MINT);
    const cpi1 = whirlpoolV1Accounts(owner, usdcAta, wsolAta, false);
    const cpi2 = whirlpoolV2Accounts(owner, usdcAta, wsolAta, false);
    const { account: lut, map: lookupTables } = makeLookupTable([...cpi1, ...cpi2]);

    const base64 = compileV0Base64(
      owner,
      [
        ataCreateIdempotentIx(owner, owner, WSOL_MINT),
        buildRouteV2Ix({
          owner,
          sourceAta: usdcAta,
          targetAta: wsolAta,
          inputMint: USDC_MINT,
          outputMint: WSOL_MINT,
          inAmount: 10_000_000n,
          quotedOutAmount: 110_911_204n,
          slippageBps: 50,
          legs: [whirlpoolV1Leg(false, 6_000), whirlpoolV2Leg(false, 4_000)],
          cpiAccounts: [...cpi1, ...cpi2],
        }),
        closeAccountIx(wsolAta, owner, owner),
      ],
      [lut],
    );

    expect(parseSolanaTransaction(base64).fullyParsed).toBe(false);

    const summary = parseSolanaTransaction(base64, { lookupTables });
    expect(summary.fullyParsed).toBe(true);
    expect(summary.swaps).toHaveLength(1);
    expect(summary.swaps[0].minimumOutput).toBe("110356648");
    expect(summary.swaps[0].legCount).toBe(2);
    expect(summary.swaps[0].venues).toEqual(["whirlpool-v1", "whirlpool-v2"]);

    const derived = deriveSolanaPolicyFields(summary);
    expect(derived.movesNativeSol).toBe(false);
    expect(derived.value).toBe("10000000");
    expect(derived.to).toBe(JUPITER_V6_PROGRAM_ID);
  });

  test("decodes shared_accounts_route_v2 (12-account and 13-account sentinel layouts)", () => {
    const owner = Keypair.generate().publicKey;
    const programAuthority = Keypair.generate().publicKey;
    const sourceAta = deriveAta(owner, USDC_MINT);
    const targetAta = deriveAta(owner, WSOL_MINT);
    const programSourceAta = Keypair.generate().publicKey;
    const programDestAta = Keypair.generate().publicKey;
    const cpiAccounts = whirlpoolV2Accounts(
      programAuthority,
      programSourceAta,
      programDestAta,
      false,
    );

    for (const includePlatformFeeSentinel of [false, true]) {
      const base64 = compileV0Base64(owner, [
        buildSharedAccountsRouteV2Ix({
          programAuthority,
          owner,
          sourceAta,
          programSourceAta,
          programDestAta,
          targetAta,
          inputMint: USDC_MINT,
          outputMint: WSOL_MINT,
          routeId: 3,
          inAmount: 5_000_000n,
          quotedOutAmount: 50_000_000n,
          slippageBps: 100,
          legs: [whirlpoolV2Leg(false, 10_000)],
          cpiAccounts,
          includePlatformFeeSentinel,
        }),
      ]);

      const summary = parseSolanaTransaction(base64);
      expect(summary.fullyParsed).toBe(true);
      expect(summary.swaps).toHaveLength(1);
      expect(summary.swaps[0].instructionType).toBe("jupiter:SharedAccountsRouteV2");
      expect(summary.swaps[0].minimumOutput).toBe("49500000");
      expect(summary.swaps[0].venues).toEqual(["whirlpool-v2"]);
    }
  });
});

describe("Jupiter swap fail-closed adversarial rejections", () => {
  test("rejects unsupported discriminator, unknown venue, nonzero platform fee, trailing byte, and authority mismatch", () => {
    const owner = Keypair.generate().publicKey;
    const other = Keypair.generate().publicKey;
    const wsolAta = deriveAta(owner, WSOL_MINT);
    const usdcAta = deriveAta(owner, USDC_MINT);
    const cpi = whirlpoolV1Accounts(owner, wsolAta, usdcAta, true);

    const cases: Array<{ label: string; ix: TransactionInstruction; expectedReason: string }> = [
      {
        label: "legacy route discriminator",
        ix: buildRouteV2Ix({
          owner,
          sourceAta: wsolAta,
          targetAta: usdcAta,
          inputMint: WSOL_MINT,
          outputMint: USDC_MINT,
          inAmount: 1_000n,
          quotedOutAmount: 1_000n,
          slippageBps: 50,
          legs: [whirlpoolV1Leg(true, 10_000)],
          cpiAccounts: cpi,
          discriminator: new Uint8Array([0xe5, 0x17, 0xcb, 0x97, 0x7a, 0xe3, 0xad, 0x2a]),
        }),
        expectedReason: "unsupported Jupiter instruction discriminator",
      },
      {
        label: "unknown venue variant",
        ix: buildRouteV2Ix({
          owner,
          sourceAta: wsolAta,
          targetAta: usdcAta,
          inputMint: WSOL_MINT,
          outputMint: USDC_MINT,
          inAmount: 1_000n,
          quotedOutAmount: 1_000n,
          slippageBps: 50,
          legs: [concatBytes(new Uint8Array([99, 1]), u16le(10_000), new Uint8Array([0, 1]))],
          cpiAccounts: cpi,
        }),
        expectedReason: "unsupported Jupiter route venue variant 99",
      },
      {
        label: "nonzero platformFeeBps",
        ix: buildRouteV2Ix({
          owner,
          sourceAta: wsolAta,
          targetAta: usdcAta,
          inputMint: WSOL_MINT,
          outputMint: USDC_MINT,
          inAmount: 1_000n,
          quotedOutAmount: 1_000n,
          slippageBps: 50,
          platformFeeBps: 25,
          legs: [whirlpoolV1Leg(true, 10_000)],
          cpiAccounts: cpi,
        }),
        expectedReason: "nonzero platformFeeBps",
      },
      {
        label: "trailing byte in data",
        ix: buildRouteV2Ix({
          owner,
          sourceAta: wsolAta,
          targetAta: usdcAta,
          inputMint: WSOL_MINT,
          outputMint: USDC_MINT,
          inAmount: 1_000n,
          quotedOutAmount: 1_000n,
          slippageBps: 50,
          legs: [whirlpoolV1Leg(true, 10_000)],
          cpiAccounts: cpi,
          trailingData: new Uint8Array([0x01]),
        }),
        expectedReason: "unexpected trailing bytes",
      },
      {
        label: "authority differs from fee payer",
        ix: buildRouteV2Ix({
          owner: other,
          sourceAta: wsolAta,
          targetAta: usdcAta,
          inputMint: WSOL_MINT,
          outputMint: USDC_MINT,
          inAmount: 1_000n,
          quotedOutAmount: 1_000n,
          slippageBps: 50,
          legs: [whirlpoolV1Leg(true, 10_000)],
          cpiAccounts: whirlpoolV1Accounts(other, wsolAta, usdcAta, true),
        }),
        expectedReason: "does not match transaction fee payer",
      },
      {
        label: "third-party fee sentinel",
        ix: buildRouteV2Ix({
          owner,
          sourceAta: wsolAta,
          targetAta: usdcAta,
          inputMint: WSOL_MINT,
          outputMint: USDC_MINT,
          inAmount: 1_000n,
          quotedOutAmount: 1_000n,
          slippageBps: 50,
          legs: [whirlpoolV1Leg(true, 10_000)],
          cpiAccounts: cpi,
          platformFeeAccount: other,
        }),
        expectedReason: "program/event/fee sentinel accounts are invalid",
      },
    ];

    for (const testCase of cases) {
      const base64 = compileV0Base64(owner, [testCase.ix]);
      const summary = parseSolanaTransaction(base64);
      expect(summary.fullyParsed, testCase.label).toBe(false);
      expect(summary.unparsedReasons.join("; "), testCase.label).toContain(testCase.expectedReason);
    }
  });

  test("rejects mismatched WSOL funding, third-party close-account, ATA PDA spoof, and stacked swaps", () => {
    const owner = Keypair.generate().publicKey;
    const attacker = Keypair.generate().publicKey;
    const wsolAta = deriveAta(owner, WSOL_MINT);
    const usdcAta = deriveAta(owner, USDC_MINT);
    const cpi = whirlpoolV1Accounts(owner, wsolAta, usdcAta, true);
    const validSwap = buildRouteV2Ix({
      owner,
      sourceAta: wsolAta,
      targetAta: usdcAta,
      inputMint: WSOL_MINT,
      outputMint: USDC_MINT,
      inAmount: 100_000n,
      quotedOutAmount: 10_000n,
      slippageBps: 50,
      legs: [whirlpoolV1Leg(true, 10_000)],
      cpiAccounts: cpi,
    });

    // 1. Extra SOL drained to attacker alongside swap
    const solDrain = compileV0Base64(owner, [
      SystemProgram.transfer({ fromPubkey: owner, toPubkey: attacker, lamports: 100_000 }),
      validSwap,
    ]);
    expect(parseSolanaTransaction(solDrain).fullyParsed).toBe(false);

    // 2. Mismatched WSOL transfer amount
    const amountMismatch = compileV0Base64(owner, [
      SystemProgram.transfer({ fromPubkey: owner, toPubkey: wsolAta, lamports: 200_000 }),
      validSwap,
    ]);
    expect(parseSolanaTransaction(amountMismatch).fullyParsed).toBe(false);

    // 3. Third-party CloseAccount destination inside swap
    const thirdPartyClose = compileV0Base64(owner, [
      validSwap,
      closeAccountIx(wsolAta, attacker, owner),
    ]);
    expect(parseSolanaTransaction(thirdPartyClose).fullyParsed).toBe(false);

    // 4. Spoofed ATA PDA in CreateIdempotent
    const spoofedAta = compileV0Base64(owner, [
      ataCreateIdempotentIx(owner, owner, WSOL_MINT, attacker),
      validSwap,
    ]);
    expect(parseSolanaTransaction(spoofedAta).fullyParsed).toBe(false);

    // 5. Multiple Jupiter swap instructions stacked in one tx
    const stackedSwaps = compileV0Base64(owner, [validSwap, validSwap]);
    const stackedSummary = parseSolanaTransaction(stackedSwaps);
    expect(stackedSummary.fullyParsed).toBe(false);
    expect(stackedSummary.unparsedReasons[0]).toContain("multiple Jupiter swap instructions");
  });
});

describe("Jupiter swap hardening: token account binding, numeric bounds, malformed input", () => {
  function swapIx(overrides: Partial<Parameters<typeof buildRouteV2Ix>[0]> = {}) {
    const owner = overrides.owner ?? Keypair.generate().publicKey;
    const wsolAta = deriveAta(owner, WSOL_MINT);
    const usdcAta = deriveAta(owner, USDC_MINT);
    return {
      owner,
      wsolAta,
      usdcAta,
      ix: buildRouteV2Ix({
        owner,
        sourceAta: wsolAta,
        targetAta: usdcAta,
        inputMint: WSOL_MINT,
        outputMint: USDC_MINT,
        inAmount: 1_000n,
        quotedOutAmount: 1_000n,
        slippageBps: 50,
        legs: [whirlpoolV1Leg(true, 10_000)],
        cpiAccounts: whirlpoolV1Accounts(owner, wsolAta, usdcAta, true),
        ...overrides,
      }),
    };
  }

  test("rejects a swap whose output lands in a token account the authority does not own", () => {
    const owner = Keypair.generate().publicKey;
    const attacker = Keypair.generate().publicKey;
    const wsolAta = deriveAta(owner, WSOL_MINT);
    const attackerUsdc = deriveAta(attacker, USDC_MINT);
    const { ix } = swapIx({
      owner,
      sourceAta: wsolAta,
      targetAta: attackerUsdc,
      cpiAccounts: whirlpoolV1Accounts(owner, wsolAta, attackerUsdc, true),
    });
    const summary = parseSolanaTransaction(compileV0Base64(owner, [ix]));
    expect(summary.fullyParsed).toBe(false);
    expect(summary.unparsedReasons.join("; ")).toContain("not the authority's associated token");
    expect(summary.swaps).toEqual([]);
  });

  test("rejects a swap whose source/destination accounts are swapped relative to the mints", () => {
    const owner = Keypair.generate().publicKey;
    const wsolAta = deriveAta(owner, WSOL_MINT);
    const usdcAta = deriveAta(owner, USDC_MINT);
    const { ix } = swapIx({
      owner,
      sourceAta: usdcAta,
      targetAta: wsolAta,
      cpiAccounts: whirlpoolV1Accounts(owner, usdcAta, wsolAta, true),
    });
    const summary = parseSolanaTransaction(compileV0Base64(owner, [ix]));
    expect(summary.fullyParsed).toBe(false);
  });

  test("rejects a sequential 2-hop route whose first leg does not debit the swap source", () => {
    const owner = Keypair.generate().publicKey;
    const wsolAta = deriveAta(owner, WSOL_MINT);
    const usdcAta = deriveAta(owner, USDC_MINT);
    const foreign = Keypair.generate().publicKey;
    const mid = Keypair.generate().publicKey;
    const { ix } = swapIx({
      owner,
      legs: [whirlpoolV1Leg(true, 10_000, 0, 1), whirlpoolV1Leg(true, 10_000, 1, 2)],
      cpiAccounts: [
        ...whirlpoolV1Accounts(owner, foreign, mid, true),
        ...whirlpoolV1Accounts(owner, mid, usdcAta, true),
      ],
    });
    const summary = parseSolanaTransaction(compileV0Base64(owner, [ix]));
    expect(summary.fullyParsed).toBe(false);
    expect(summary.unparsedReasons.join("; ")).toContain("owner token accounts do not match");

    // Sanity: the same topology anchored on the real source/destination decodes.
    const { ix: okIx } = swapIx({
      owner,
      legs: [whirlpoolV1Leg(true, 10_000, 0, 1), whirlpoolV1Leg(true, 10_000, 1, 2)],
      cpiAccounts: [
        ...whirlpoolV1Accounts(owner, wsolAta, mid, true),
        ...whirlpoolV1Accounts(owner, mid, usdcAta, true),
      ],
    });
    expect(parseSolanaTransaction(compileV0Base64(owner, [okIx])).fullyParsed).toBe(true);
  });

  test("rejects zero amounts and out-of-range slippage; u64-max amounts stay exact", () => {
    const cases: Array<[Partial<Parameters<typeof buildRouteV2Ix>[0]>, string]> = [
      [{ inAmount: 0n }, "must be positive"],
      [{ quotedOutAmount: 0n }, "must be positive"],
      [{ slippageBps: 10_000 }, "exceeds maximum"],
      [{ slippageBps: 0xffff }, "exceeds maximum"],
      [{ positiveSlippageBps: 1 }, "positiveSlippageBps"],
    ];
    for (const [overrides, reason] of cases) {
      const { owner, ix } = swapIx(overrides);
      const summary = parseSolanaTransaction(compileV0Base64(owner, [ix]));
      expect(summary.fullyParsed, reason).toBe(false);
      expect(summary.unparsedReasons.join("; "), reason).toContain(reason);
    }

    const max = (1n << 64n) - 1n;
    const { owner, ix } = swapIx({ inAmount: max, quotedOutAmount: max, slippageBps: 9_999 });
    const summary = parseSolanaTransaction(compileV0Base64(owner, [ix]));
    expect(summary.fullyParsed).toBe(true);
    expect(summary.swaps[0].inputAmount).toBe(max.toString());
    expect(deriveSolanaPolicyFields(summary).value).toBe(max.toString());
    expect(() => computeJupiterMinimumOutput(1n, -1)).toThrow();
    expect(() => computeJupiterMinimumOutput(1n, 1.5)).toThrow();
  });

  test("rejects a spoofed swap program id and a truncated header", () => {
    const { owner, ix } = swapIx();
    const spoofed = new TransactionInstruction({
      programId: Keypair.generate().publicKey,
      keys: ix.keys,
      data: ix.data,
    });
    const spoofedSummary = parseSolanaTransaction(compileV0Base64(owner, [spoofed]));
    expect(spoofedSummary.fullyParsed).toBe(false);
    expect(spoofedSummary.swaps).toEqual([]);

    const truncated = new TransactionInstruction({
      programId: JUPITER_PROGRAM,
      keys: ix.keys,
      data: ix.data.subarray(0, 20),
    });
    const truncatedSummary = parseSolanaTransaction(compileV0Base64(owner, [truncated]));
    expect(truncatedSummary.fullyParsed).toBe(false);
    expect(truncatedSummary.unparsedReasons.join("; ")).toContain("truncated");
  });

  test("fails closed on partial ALT truncation, invalid ALT entries, and malformed v0 bytes", () => {
    const owner = Keypair.generate().publicKey;
    const wsolAta = deriveAta(owner, WSOL_MINT);
    const usdcAta = deriveAta(owner, USDC_MINT);
    const cpi = whirlpoolV1Accounts(owner, wsolAta, usdcAta, true);
    const { ix } = swapIx({ owner, cpiAccounts: cpi });
    const { account, map } = makeLookupTable(cpi.slice(3));
    const base64 = compileV0Base64(owner, [ix], [account]);
    const tableKey = account.key.toBase58();

    expect(parseSolanaTransaction(base64, { lookupTables: map }).fullyParsed).toBe(true);
    expect(parseSolanaTransaction(base64).fullyParsed).toBe(false);

    const partial = parseSolanaTransaction(base64, {
      lookupTables: { [tableKey]: map[tableKey].slice(0, 2) },
    });
    expect(partial.fullyParsed).toBe(false);
    expect(partial.unparsedReasons.join("; ")).toContain("out of range");

    const invalid = parseSolanaTransaction(base64, {
      lookupTables: { [tableKey]: map[tableKey].map(() => "not-a-pubkey") },
    });
    expect(invalid.fullyParsed).toBe(false);
    expect(invalid.unparsedReasons.join("; ")).toContain("invalid pubkey");

    const bytes = Buffer.from(base64, "base64");
    const malformed = bytes.subarray(0, bytes.length - 7).toString("base64");
    expect(() => parseSolanaTransaction(malformed, { lookupTables: map })).toThrow();
    expect(() => extractSolanaLookupTableAddresses("%%%not-base64%%%")).toThrow();
  });
});
