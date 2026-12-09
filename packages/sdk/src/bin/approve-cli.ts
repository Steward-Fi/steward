#!/usr/bin/env node
/**
 * steward-approve: attended officer review of one pending vault transaction.
 *
 *   steward-approve show    <agentId> <txId>
 *   steward-approve approve <agentId> <txId> [--confirm-digest D] [--comment TEXT]
 *   steward-approve reject  <agentId> <txId> [--confirm-digest D] [--reason TEXT]
 *
 * See ../approve-cli.ts for the safety properties. Prompts go to stderr so
 * stdout carries only the review and the result.
 */
import { readFile } from "node:fs/promises";
import { createInterface } from "node:readline";
import { type ApproveCliIo, runApproveCli } from "../approve-cli.ts";

function readLine(prompt: string): Promise<string | null> {
  return new Promise((resolve) => {
    const input = process.stdin;
    const rl = createInterface({
      input,
      output: process.stderr,
      terminal: Boolean(input.isTTY),
      historySize: 0,
    });
    let answered = false;
    rl.once("line", (line) => {
      answered = true;
      rl.close();
      resolve(line);
    });
    rl.once("close", () => {
      if (!answered) resolve(null);
    });
    rl.setPrompt(prompt);
    rl.prompt();
  });
}

const io: ApproveCliIo = {
  out: (line) => {
    process.stdout.write(`${line}\n`);
  },
  err: (line) => {
    process.stderr.write(`${line}\n`);
  },
  readLine,
  readFile: (path) => readFile(path, "utf8"),
  fetch: globalThis.fetch,
};

const code = await runApproveCli(
  process.argv.slice(2),
  {
    STEWARD_API_URL: process.env.STEWARD_API_URL,
    STEWARD_TENANT_ID: process.env.STEWARD_TENANT_ID,
    STEWARD_TOKEN: process.env.STEWARD_TOKEN,
  },
  io,
);
process.exitCode = code;
process.stdin.pause();
