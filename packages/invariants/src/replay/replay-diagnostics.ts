import { AsyncLocalStorage } from "node:async_hooks";
import { redactedThrownDiagnostics } from "@stwd/shared";
import { type ItfState, type ItfTrace, ReplayDivergence } from "./itf";

// Only the CLI records progress. Library calls and concurrent runs do not
// share a cursor. Never put the trace payload or nondeterministic picks in it.
export const replayProgress = new AsyncLocalStorage<{ location?: string }>();

export function noteReplayStep(protocol: string, trace: ItfTrace, state: ItfState) {
  const cursor = replayProgress.getStore();
  if (!cursor) return;
  const file = /^(?:trace|\w{1,80}Test)_\d{1,8}\.itf\.json$/.test(trace.source)
    ? trace.source
    : "unknown trace";
  cursor.location = `${protocol} ${file} step ${String(state.index)}`;
}

// Only report the harness's structured parity vocabulary. Arbitrary error
// messages, Quint stderr, database queries, absolute paths and even the first
// line of a stack can carry credentials. Keep source locations, not arguments.
function safeMessage(error: Error): string {
  const message = error.message;
  if (error instanceof ReplayDivergence) {
    const match = /^\[\w+\] divergence in \w+\.itf\.json at state \d+(?: \(\w+\))?: (.*)$/.exec(
      message,
    );
    if (!match) return "replay divergence";
    const detail = match[1] ?? "";
    const comparison =
      /^(?:row|priv)\.(?:status|env|hash|signedOrigin) model=(\w+) code=(\w+)$/.exec(detail);
    const scalar =
      /^(?:none|pending|approved|signed|broadcast|outcome_unknown|confirmed|failed|complete|true|false|\d{1,6})$/;
    if (comparison && scalar.test(comparison[1] ?? "") && scalar.test(comparison[2] ?? ""))
      return message;
    return `${message.slice(0, message.length - detail.length)}[redacted]`;
  }
  if (/^\[\w+\] vacuous replay: outcomes never exercised: /.test(message))
    return "vacuous replay: missing required outcomes";
  const shape = /^Expected (int|string|bool|record|map|set) for /.exec(message);
  if (shape) return `Expected ${shape[1]} in ITF trace`;
  if (message.startsWith("quint ")) return "quint invocation failed";
  if (message.startsWith("Unknown REPLAY_MUTANT")) return "Unknown REPLAY_MUTANT";
  return "[redacted]";
}

export function sanitizeErrorMessage(value: unknown, depth = 0): string {
  const { errorClass, errorCode } = redactedThrownDiagnostics(value);
  const label = errorCode ?? errorClass;
  try {
    if (!(value instanceof Error)) return label;
    const frames = (value.stack ?? "")
      .split("\n")
      .slice(1, 24)
      .flatMap((line) => {
        const frame = /^\s*at .*\/(packages\/[\w-]+\/src\/[\w/-]+\.ts:\d+:\d+)\)?$/.exec(line);
        return frame ? [`    at ${frame[1]}`] : [];
      });
    const cause =
      depth < 3 && value.cause !== undefined
        ? `\nCaused by: ${sanitizeErrorMessage(value.cause, depth + 1)}`
        : "";
    return [`${label}: ${safeMessage(value)}`, ...frames].join("\n") + cause;
  } catch {
    return label;
  }
}
