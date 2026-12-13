"use client";

import { StewardLogin, StewardMfaChallenge } from "@stwd/react";
import type { StewardMfaRequiredResult } from "@stwd/sdk";
import Image from "next/image";
import { useRouter } from "next/navigation";
import { useCallback, useRef, useState } from "react";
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
  const [mfaChallenge, setMfaChallenge] = useState<MfaChallenge | null>(null);
  const navigated = useRef(false);
  const goToDashboard = useCallback(() => {
    if (navigated.current) return;
    navigated.current = true;
    router.push("/dashboard");
  }, [router]);
  // One handler for every first-factor result (form or wallet). A second
  // factor challenge has no session yet, so stay here and complete it;
  // navigate only once a session exists.
  const handleSignInResult = useCallback(
    (result: unknown) => {
      const challenge = mfaChallengeOf(result);
      if (challenge) {
        setMfaChallenge(challenge);
        return;
      }
      goToDashboard();
    },
    [goToDashboard],
  );
  const logError = useCallback((err: Error) => console.error("Login error:", err), []);
  // Same gate as dashboard: if the API is unreachable the public demo
  // doesn’t have a control plane to log into. Surface the self-host CTA
  // instead of rendering a login form whose every action will fail.
  const api = useApiReachability();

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
        {mfaChallenge && (
          <StewardMfaChallenge
            challenge={mfaChallenge}
            onSuccess={goToDashboard}
            onError={logError}
          />
        )}
        {/* Hidden, not unmounted, during a challenge so the form keeps its
            state and never remounts. */}
        <div hidden={mfaChallenge !== null}>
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
          <LoginWallets onResult={handleSignInResult} onError={logError} />
        </div>
      </div>
    </div>
  );
}
