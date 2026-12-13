"use client";

import { useAuth } from "@stwd/react";
import { type ReactNode, useEffect, useState } from "react";

type WalletLoginComponent = React.ComponentType<{
  chains: "evm" | "solana" | "both";
  className?: string;
  classes?: Record<string, string>;
  onSuccess?: (result: unknown, kind: "evm" | "solana") => void;
  onError?: (error: Error, kind: "evm" | "solana") => void;
  onPanelLoadError?: (error: Error, kind: "evm" | "solana") => void;
  evmSignLabel?: (walletName: string | undefined) => string;
  solanaSignLabel?: (walletName: string | undefined) => string;
}>;

interface WalletRuntime {
  EVMWalletProvider: React.ComponentType<{ config: unknown; children: ReactNode }>;
  SolanaWalletProvider: React.ComponentType<{ endpoint: string; children: ReactNode }>;
  WalletLogin: WalletLoginComponent;
  config: unknown;
  rpc: string;
}

export type WalletRuntimeState =
  | { status: "loading" }
  | { status: "ready"; runtime: WalletRuntime }
  | { status: "failed" };

type WalletRuntimeLoader = () => Promise<
  readonly [typeof import("@stwd/react/wallet"), typeof import("@/lib/wagmi")]
>;

export async function resolveWalletRuntime(
  load: WalletRuntimeLoader = () =>
    Promise.all([import("@stwd/react/wallet"), import("@/lib/wagmi")]),
  timeoutMs = 10_000,
): Promise<WalletRuntimeState> {
  let timeout: ReturnType<typeof setTimeout> | undefined;
  try {
    const [wallet, wagmi] = await Promise.race([
      load(),
      new Promise<never>((_, reject) => {
        timeout = setTimeout(() => reject(new Error("Wallet runtime load timed out")), timeoutMs);
      }),
    ]);
    return {
      status: "ready",
      runtime: {
        EVMWalletProvider: wallet.EVMWalletProvider as never,
        SolanaWalletProvider: wallet.SolanaWalletProvider as never,
        WalletLogin: wallet.WalletLogin as never,
        config: wagmi.getWagmiConfig(),
        rpc: wagmi.SOLANA_RPC_URL,
      },
    };
  } catch {
    // Wallet sign-in is optional. A chunk, config, or timeout failure only
    // hides the wallet buttons; the other sign-in methods are unaffected.
    return { status: "failed" };
  } finally {
    if (timeout) clearTimeout(timeout);
  }
}

// Match the wallet panel styling `<StewardLogin showWallets>` used inline.
const WALLET_CLASSES = {
  column: "stwd-login__wallet-col",
  heading: "stwd-login__wallet-heading",
  status: "stwd-login__wallet-status",
  signButton: "stwd-login__btn stwd-login__btn--wallet",
  hint: "stwd-login__wallet-hint",
  error: "stwd-login__error",
};

/**
 * Optional wallet sign-in, rendered as a sibling of the login form.
 *
 * The login form is never placed under wallet providers, so a late wallet
 * runtime can never remount it and email/passkey/OAuth sign-in are usable
 * immediately. The form is rendered with `showWallets={false}`, so it never
 * reads the global wallet panel registry that importing `@stwd/react/wallet`
 * populates as a side effect.
 *
 * This slot is the single place wallet panels can appear. It uses the
 * `WalletLogin` component from the loaded runtime and renders it only inside
 * the EVM and Solana providers, after the runtime (modules and config) has
 * fully resolved within the deadline. Import failure, config failure, and
 * timeout all settle to `failed`, which is final: a module that finishes
 * loading after the deadline is ignored, so no panel can ever render outside
 * its providers. A panel chunk that fails after the runtime resolved also
 * settles the slot to `failed`.
 *
 * The runtime is imported in an effect, never during prerender, and only
 * when provider discovery reports SIWE or SIWS.
 */
export function LoginWallets({
  onResult,
  onError,
  loadRuntime = resolveWalletRuntime,
}: {
  /** Receives every wallet exchange result. A successful exchange has
   *  already written the session, so the form's authenticated-state effect
   *  performs the single redirect; hosts only need to act on results that
   *  carry no session. */
  onResult?: (result: unknown) => void;
  onError?: (error: Error) => void;
  loadRuntime?: () => Promise<WalletRuntimeState>;
}) {
  const { providers, isAuthenticated, isLoading } = useAuth();
  const wantEvm = providers?.siwe === true;
  const wantSolana = providers?.siws === true;
  // Like the inline panels this replaces (which `StewardLogin` hid once a
  // session existed), no wallet sign-in can start once authenticated: the
  // slot renders nothing and does not load the runtime.
  const wanted = (wantEvm || wantSolana) && !isAuthenticated;
  const [walletRuntime, setWalletRuntime] = useState<WalletRuntimeState>({ status: "loading" });
  const settled = walletRuntime.status !== "loading";

  useEffect(() => {
    if (!wanted || settled) return;
    let cancelled = false;
    void loadRuntime().then((runtime) => {
      if (cancelled) return;
      if (runtime.status === "failed") {
        console.error("Wallet runtime unavailable; wallet sign-in is disabled");
      }
      setWalletRuntime(runtime);
    });
    return () => {
      cancelled = true;
    };
  }, [wanted, settled, loadRuntime]);

  if (!wanted || walletRuntime.status === "failed") return null;

  if (walletRuntime.status === "loading") {
    return (
      <p
        className="mt-4 text-center text-xs text-text-tertiary"
        role="status"
        data-testid="stwd-login-wallets-loading"
      >
        loading wallet sign-in...
      </p>
    );
  }

  const Mounted = walletRuntime.runtime;
  const chains = wantEvm && wantSolana ? "both" : wantEvm ? "evm" : "solana";

  return (
    <Mounted.EVMWalletProvider config={Mounted.config}>
      <Mounted.SolanaWalletProvider endpoint={Mounted.rpc}>
        {/* While any first-factor exchange (form or wallet) is in flight,
            the wallet controls are disabled in place rather than unmounted,
            so a pending wallet signature keeps its providers. */}
        <fieldset
          className="mt-4 min-w-0 border-0 p-0 disabled:opacity-60"
          data-testid="stwd-login-wallets"
          disabled={isLoading}
          aria-busy={isLoading}
        >
          <Mounted.WalletLogin
            chains={chains}
            className="stwd-login__wallets"
            classes={WALLET_CLASSES}
            onSuccess={(result) => onResult?.(result)}
            onError={(error) => onError?.(error)}
            onPanelLoadError={() => {
              // A panel chunk failing after the runtime resolved is terminal
              // too: remove the whole slot rather than half of it.
              console.error("Wallet panel unavailable; wallet sign-in is disabled");
              setWalletRuntime({ status: "failed" });
            }}
            evmSignLabel={(name) => (name ? `sign in with ${name}` : "sign in with EVM wallet")}
            solanaSignLabel={(name) =>
              name ? `sign in with ${name}` : "sign in with solana wallet"
            }
          />
        </fieldset>
      </Mounted.SolanaWalletProvider>
    </Mounted.EVMWalletProvider>
  );
}
