"use client";

import { StewardAuthContext, StewardLogin, StewardMfaChallenge, useAuth } from "@stwd/react";
import type { StewardMfaRequiredResult } from "@stwd/sdk";
import Image from "next/image";
import { useRouter } from "next/navigation";
import { useCallback, useEffect, useRef } from "react";
import { isTerminalChallengeError, useLoginAttemptFence } from "@/components/login-attempts";
import { LoginWallets } from "@/components/login-wallets";
import { SelfHostPrompt } from "@/components/self-host-prompt";
import { useApiReachability } from "@/lib/api-reachability";

const Logo = (
  <div className="flex items-center justify-center gap-2.5">
    <Image src="/logo.png" alt="" width={28} height={28} className="w-7 h-7 opacity-70" />
    <span className="font-display text-xl font-bold tracking-tight">steward</span>
  </div>
);

function LoginLoading() {
  return (
    <div className="min-h-screen bg-bg flex items-center justify-center">
      <div className="w-5 h-5 border border-text-tertiary border-t-accent animate-spin" />
    </div>
  );
}

type MfaChallenge = StewardMfaRequiredResult["mfa"];

function mfaChallengeOf(result: unknown): MfaChallenge | null {
  if (typeof result !== "object" || result === null) return null;
  const candidate = result as Partial<StewardMfaRequiredResult>;
  return candidate.mfaRequired === true && candidate.mfa ? candidate.mfa : null;
}

export default function LoginPage() {
  const router = useRouter();
  const auth = useAuth();
  const fence = useLoginAttemptFence(auth);
  const { claimChallenge, restart } = fence;
  const navigated = useRef(false);
  // Only the fence can confirm a session. A duplicate or stale UI callback
  // must never navigate on its own.
  useEffect(() => {
    if (!fence.succeeded || navigated.current) return;
    navigated.current = true;
    router.push("/dashboard");
  }, [fence.succeeded, router]);
  const handleSignInResult = useCallback(
    (result: unknown) => {
      if (typeof result !== "object" || result === null) return;
      const challenge = mfaChallengeOf(result);
      if (challenge) claimChallenge(result, challenge);
    },
    [claimChallenge],
  );
  const logError = useCallback((err: Error) => console.error("Login error:", err), []);
  const active = fence.activeChallenge;
  const handleChallengeError = useCallback(
    (err: Error) => {
      logError(err);
      // Expired or exhausted challenges cannot succeed; go back to the
      // first factors so the user can start a new attempt.
      if (isTerminalChallengeError(err)) restart();
    },
    [logError, restart],
  );
  // Same gate as dashboard: if the API is unreachable the public demo
  // doesn’t have a control plane to log into. Surface the self-host CTA
  // instead of rendering a login form whose every action will fail.
  const api = useApiReachability();

  if (fence.cancelled) {
    if (fence.succeeded) return <LoginLoading />;
    return (
      <div className="min-h-screen bg-bg flex items-center justify-center px-4">
        <div className="max-w-sm text-center">
          <p role="alert">
            Stopped waiting for sign-in. It may still finish. Dismiss any open sign-in prompts, then
            reload to try again.
          </p>
          <button
            type="button"
            className="mt-4 underline"
            data-testid="login-retry"
            onClick={() => window.location.reload()}
          >
            reload and try again
          </button>
        </div>
      </div>
    );
  }

  if (api.status === "checking") return <LoginLoading />;

  if (api.status === "unreachable") {
    return (
      <div className="min-h-screen bg-bg">
        <SelfHostPrompt detail={api.detail} onRetry={api.refresh} />
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-bg flex items-center justify-center px-4 sm:px-6">
      <div className="w-full max-w-sm">
        {active && (
          <div data-testid="login-mfa" hidden={fence.succeeded}>
            <StewardAuthContext.Provider value={fence.fenced}>
              <StewardMfaChallenge
                // Keyed by challenge so entered codes, mode, and errors never
                // carry over to a different challenge.
                key={active.challenge.challengeId}
                challenge={active.challenge}
                onError={handleChallengeError}
              />
            </StewardAuthContext.Provider>
            <button
              type="button"
              className="mt-4 w-full text-center text-xs text-text-tertiary underline disabled:opacity-50"
              disabled={fence.busy || fence.succeeded}
              data-testid="login-restart"
              onClick={() => restart()}
            >
              use a different sign-in method
            </button>
          </div>
        )}
        {/* Hidden, not unmounted, during a challenge so the form keeps its
            state (including typed input) and never remounts. */}
        <div hidden={active !== null || fence.succeeded}>
          {/* The fenced auth context serializes first-factor attempts across
              the form and the wallet slot before they reach the SDK. */}
          <StewardAuthContext.Provider value={fence.fenced}>
            <StewardLogin
              variant="card"
              title="Sign in to Steward"
              subtitle="Manage your agents, wallets, and policies"
              logo={Logo}
              showPasskey
              showEmail
              showGoogle
              showDiscord
              // Wallet panels never render inside the form: they need wallet
              // providers, and wrapping the form in providers that load late
              // would remount it. LoginWallets owns them, as a sibling.
              showWallets={false}
              onSuccess={handleSignInResult}
              onError={logError}
            />
            {!auth.isAuthenticated && (
              <LoginWallets onResult={handleSignInResult} onError={logError} />
            )}
          </StewardAuthContext.Provider>
        </div>
        {fence.busy && !fence.succeeded && (
          <button
            type="button"
            className="mt-4 w-full text-center text-sm underline"
            data-testid="login-cancel"
            onClick={fence.cancel}
          >
            cancel and retry sign-in
          </button>
        )}
      </div>
    </div>
  );
}
