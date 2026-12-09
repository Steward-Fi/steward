#!/usr/bin/env node
/**
 * steward-verify-receipt — offline verifier for `steward.receipt.v1` receipts
 * and `steward.receipt-bundle.v1` bundles.
 *
 *   steward-verify-receipt --receipt <path> --jwks <path> [--json]
 *                          [--strict-quorum <n>] [--verify-at <iso>]
 *
 * Exit codes: 0 valid, 1 invalid/tampered, 2 usage or input error.
 * Makes no network calls: keys are read only from the --jwks file.
 */

import { readFile, realpath } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import {
  type ReceiptTrustedKeys,
  type VerifyReceiptOptions,
  verifyStewardReceipt,
  verifyStewardReceiptBundle,
} from "./receipt-verifier.ts";

export const VERIFY_RECEIPT_USAGE =
  "usage: steward-verify-receipt --receipt <path> --jwks <path> [--json] [--strict-quorum <n>] [--verify-at <iso>]";

const MAX_INPUT_BYTES = 8 * 1024 * 1024;

export interface VerifyReceiptCliIo {
  stdout: (line: string) => void;
  stderr: (line: string) => void;
  readText?: (path: string) => Promise<string>;
}

interface ParsedArgs {
  receipt: string;
  jwks: string;
  json: boolean;
  strictQuorum?: number;
  verifyAt?: string;
}

function parseArgs(argv: string[]): ParsedArgs | string {
  const out: Partial<ParsedArgs> = { json: false };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    const next = (): string | undefined => {
      const value = argv[i + 1];
      i += 1;
      return value;
    };
    switch (arg) {
      case "--receipt":
        out.receipt = next();
        break;
      case "--jwks":
        out.jwks = next();
        break;
      case "--json":
        out.json = true;
        break;
      case "--strict-quorum": {
        const raw = next();
        if (!raw || !/^\d{1,4}$/.test(raw)) return "--strict-quorum must be a non-negative integer";
        out.strictQuorum = Number(raw);
        break;
      }
      case "--verify-at":
        out.verifyAt = next();
        if (!out.verifyAt || Number.isNaN(Date.parse(out.verifyAt))) {
          return "--verify-at must be an ISO-8601 timestamp";
        }
        break;
      case "-h":
      case "--help":
        return "help";
      default:
        return "unknown argument";
    }
  }
  if (!out.receipt || !out.jwks) return "--receipt and --jwks are required";
  return out as ParsedArgs;
}

async function readJson(path: string, io: VerifyReceiptCliIo, label: string): Promise<unknown> {
  const read = io.readText ?? ((p: string) => readFile(p, "utf8"));
  let text: string;
  try {
    text = await read(path);
  } catch {
    throw new Error(`could not read ${label} file`);
  }
  if (text.length > MAX_INPUT_BYTES) throw new Error(`${label} file exceeds size cap`);
  try {
    return JSON.parse(text);
  } catch {
    throw new Error(`${label} file is not valid JSON`);
  }
}

/** Run the CLI and return the process exit code (never calls process.exit). */
export async function runVerifyReceiptCli(argv: string[], io: VerifyReceiptCliIo): Promise<number> {
  const args = parseArgs(argv);
  if (typeof args === "string") {
    if (args === "help") {
      io.stdout(VERIFY_RECEIPT_USAGE);
      return 0;
    }
    io.stderr(`error: ${args}`);
    io.stderr(VERIFY_RECEIPT_USAGE);
    return 2;
  }
  let receipt: unknown;
  let keys: unknown;
  try {
    receipt = await readJson(args.receipt, io, "receipt");
    keys = await readJson(args.jwks, io, "jwks");
  } catch (err) {
    // Messages above are fixed strings authored here; never a raw I/O error.
    io.stderr(`error: ${err instanceof Error ? err.message.slice(0, 120) : "input error"}`);
    return 2;
  }
  const options: VerifyReceiptOptions = {
    minApprovals: args.strictQuorum,
    verifyAt: args.verifyAt,
  };
  const isBundle =
    typeof receipt === "object" &&
    receipt !== null &&
    (receipt as { schemaVersion?: unknown }).schemaVersion === "steward.receipt-bundle.v1";
  if (isBundle) {
    const result = await verifyStewardReceiptBundle(receipt, keys as ReceiptTrustedKeys, options);
    if (args.json) io.stdout(JSON.stringify(result, null, 2));
    else {
      io.stdout(`${result.valid ? "VALID" : "INVALID"} bundle (${result.results.length} receipts)`);
      for (const error of result.errors) io.stdout(`  error: ${error}`);
      result.results.forEach((r, i) => {
        for (const error of r.errors) io.stdout(`  [${i}] error: ${error}`);
      });
    }
    return result.valid ? 0 : 1;
  }
  const result = await verifyStewardReceipt(receipt, keys as ReceiptTrustedKeys, options);
  if (args.json) io.stdout(JSON.stringify(result, null, 2));
  else {
    io.stdout(
      `${result.valid ? "VALID" : "INVALID"} ${result.kind ?? "receipt"} digest=${result.payloadDigest || "-"} kid=${result.keyId ?? "-"}`,
    );
    for (const error of result.errors) io.stdout(`  error: ${error}`);
    for (const warning of result.warnings) io.stdout(`  warning: ${warning}`);
  }
  return result.valid ? 0 : 1;
}

async function isMainModule(): Promise<boolean> {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return (await realpath(entry)) === (await realpath(fileURLToPath(import.meta.url)));
  } catch {
    return false;
  }
}

if (await isMainModule()) {
  const code = await runVerifyReceiptCli(process.argv.slice(2), {
    stdout: (line) => process.stdout.write(`${line}\n`),
    stderr: (line) => process.stderr.write(`${line}\n`),
  });
  process.exitCode = code;
}
