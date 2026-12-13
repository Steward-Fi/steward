"use client";

import type { StewardAuthContextValue } from "@stwd/react";
import type { StewardMfaRequiredResult } from "@stwd/sdk";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";

export const SIGN_IN_IN_PROGRESS = "another sign-in is already in progress";

type MfaChallenge = StewardMfaRequiredResult["mfa"];

// Every call that can establish a session or return a second-factor
// challenge. Each one is a first-factor attempt.
const FIRST_FACTOR_METHODS = [
  "signInAsGuest",
  "upgradeGuestWithEmail",
  "signInWithPasskey",
  "verifySmsOtp",
  "verifyWhatsAppOtp",
  "signInWithSIWE",
  "signInWithSolana",
  "signInWithOAuth",
  "signInWithTelegram",
  "signInWithFarcaster",
] as const;

// Second-factor completions take the challenge id as their first argument,
// except passkey, which completes the single pending passkey challenge.
const MFA_COMPLETIONS = ["completeTotpMfa", "completeRecoveryCodeMfa", "completeSmsMfa"] as const;

type AnyAsync = (...args: unknown[]) => Promise<unknown>;

export interface ActiveChallenge {
  attempt: number;
  challenge: MfaChallenge;
}

/**
 * Attempt identity for the login page.
 *
 * The SDK stores a session before it resolves a successful exchange, so
 * ignoring a stale result in the UI cannot undo a stale session. The fence
 * therefore serializes attempts *before* they reach the SDK:
 *
 * - Each first-factor call (form or wallet slot) gets a monotonically
 *   increasing attempt id. A call made while another attempt is in flight,
 *   while a challenge is active, or while a completion is in flight is
 *   rejected without calling the SDK, so at most one exchange can ever be
 *   pending and no competing session or challenge can be produced.
 * - Results are tagged with their attempt id. Only a challenge from the
 *   latest attempt may become the active challenge; the owning attempt is
 *   pinned until completion or an explicit restart.
 * - Second-factor completions are accepted only for the active challenge id.
 * - Success closes admission synchronously, even if routing takes time.
 * - A restart is refused while any exchange is in flight, then bumps the
 *   attempt id so any result still tagged with the old id is ignored.
 */
export function useLoginAttemptFence(
  upstream: StewardAuthContextValue | null,
  cancelDelayMs = 15_000,
) {
  const closed = useRef<"already signed in" | "Sign-in cancelled" | null>(null);
  const [cancelled, setCancelled] = useState(false);
  const [succeeded, setSucceeded] = useState(false);
  const close = useCallback(() => {
    closed.current = "already signed in";
    setSucceeded(true);
  }, []);
  // Session notifications can precede the exchange promise settling.
  useLayoutEffect(() => {
    if (upstream?.isAuthenticated && upstream.session?.token) close();
  }, [upstream?.isAuthenticated, upstream?.session?.token, close]);
  const latestAttempt = useRef(0);
  const inFlight = useRef<"first" | "mfa" | null>(null);
  const active = useRef<ActiveChallenge | null>(null);
  const owners = useRef(new WeakMap<object, number>());
  const [busy, setBusy] = useState(false);
  const [canCancel, setCanCancel] = useState(false);
  useEffect(() => {
    if (!busy || succeeded) return;
    const timer = window.setTimeout(() => setCanCancel(true), cancelDelayMs);
    return () => window.clearTimeout(timer);
  }, [busy, succeeded, cancelDelayMs]);
  const [activeChallenge, setActiveChallenge] = useState<ActiveChallenge | null>(null);

  const begin = useCallback((kind: "first" | "mfa") => {
    inFlight.current = kind;
    setBusy(true);
  }, []);
  const end = useCallback(() => {
    inFlight.current = null;
    setBusy(false);
    setCanCancel(false);
  }, []);

  // There is no SDK abort signal. Release the busy UI and invalidate the
  // attempt, but retry in a fresh document only: the old SDK can still write
  // a session before resolving. Until reload, only a real auth notification
  // can turn a cancelled attempt into success. Never race a second writer.
  const cancel = useCallback(() => {
    if (closed.current || !inFlight.current) return;
    closed.current = "Sign-in cancelled";
    latestAttempt.current += 1;
    active.current = null;
    setActiveChallenge(null);
    end();
    setCancelled(true);
  }, [end]);

  const fenced = useMemo<StewardAuthContextValue | null>(() => {
    if (!upstream) return null;
    // Disable the form's own controls while any attempt is in flight.
    const wrapped: Record<string, unknown> = { ...upstream, isLoading: upstream.isLoading || busy };
    for (const name of FIRST_FACTOR_METHODS) {
      const original = upstream[name] as AnyAsync | undefined;
      if (typeof original !== "function") continue;
      wrapped[name] = async (...args: unknown[]) => {
        if (closed.current) throw new Error(closed.current);
        if (inFlight.current !== null || active.current !== null) {
          throw new Error(SIGN_IN_IN_PROGRESS);
        }
        const attempt = ++latestAttempt.current;
        begin("first");
        try {
          const result = await original(...args);
          if (attempt !== latestAttempt.current) throw new Error("Sign-in cancelled");
          if (typeof result === "object" && result !== null) {
            if ("token" in result && result.token) close();
            else owners.current.set(result, attempt);
          }
          return result;
        } finally {
          end();
        }
      };
    }
    const completion =
      (original: AnyAsync, challengeIdOf: (args: unknown[]) => string | null) =>
      async (...args: unknown[]) => {
        const current = active.current;
        const challengeId = challengeIdOf(args);
        if (closed.current) throw new Error(closed.current);
        if (
          inFlight.current !== null ||
          !current ||
          (challengeId !== null && challengeId !== current.challenge.challengeId) ||
          (challengeId === null && current.challenge.type !== "passkey")
        ) {
          throw new Error("this verification is no longer active; start sign-in again");
        }
        begin("mfa");
        try {
          const result = await original(...args);
          if (current.attempt !== latestAttempt.current) throw new Error("Sign-in cancelled");
          close();
          return result;
        } finally {
          end();
        }
      };
    for (const name of MFA_COMPLETIONS) {
      const original = upstream[name] as AnyAsync | undefined;
      if (typeof original !== "function") continue;
      wrapped[name] = completion(original, (args) => String(args[0] ?? ""));
    }
    if (typeof upstream.completePasskeyMfa === "function") {
      wrapped.completePasskeyMfa = completion(upstream.completePasskeyMfa as AnyAsync, () => null);
    }
    return wrapped as unknown as StewardAuthContextValue;
  }, [upstream, busy, begin, end, close]);

  /**
   * Pin a challenge result. Returns false (and changes nothing) unless the
   * result came from the latest attempt and no challenge is active.
   */
  const claimChallenge = useCallback((result: object, challenge: MfaChallenge): boolean => {
    const attempt = owners.current.get(result);
    if (
      closed.current ||
      attempt === undefined ||
      attempt !== latestAttempt.current ||
      active.current
    ) {
      return false;
    }
    const next = { attempt, challenge };
    active.current = next;
    setActiveChallenge(next);
    return true;
  }, []);

  /** Abandon the active challenge. Refused while an exchange is in flight. */
  const restart = useCallback((): boolean => {
    if (closed.current || inFlight.current !== null) return false;
    latestAttempt.current += 1;
    active.current = null;
    setActiveChallenge(null);
    return true;
  }, []);

  return {
    fenced,
    succeeded,
    cancel,
    canCancel: busy && !succeeded && canCancel,
    cancelled,
    busy,
    activeChallenge,
    claimChallenge,
    restart,
  };
}

/** Expired, unknown, or attempt-exhausted challenges need a new first factor. */
export function isTerminalChallengeError(error: Error): boolean {
  // MFA completion exposes only status and message, not an exhaustion code.
  // The API also returns 429 before even looking up the challenge.
  if ((error as { status?: unknown }).status === 429) {
    return error.message.startsWith("Too many invalid codes.");
  }
  return /invalid or expired mfa challenge|no longer active/i.test(error.message);
}
