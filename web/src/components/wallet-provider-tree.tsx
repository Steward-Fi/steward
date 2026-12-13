"use client";

import { type ReactNode, useEffect, useState } from "react";

interface WalletRuntime {
  EVMWalletProvider: React.ComponentType<{ config: unknown; children: ReactNode }>;
  SolanaWalletProvider: React.ComponentType<{ endpoint: string; children: ReactNode }>;
  config: unknown;
  rpc: string;
}

type WalletRuntimeState =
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
        config: wagmi.getWagmiConfig(),
        rpc: wagmi.SOLANA_RPC_URL,
      },
    };
  } catch {
    // Wallet sign-in is optional. A chunk/config failure must not leave the
    // route permanently blocked; it renders without wallet buttons instead.
    return { status: "failed" };
  } finally {
    if (timeout) clearTimeout(timeout);
  }
}

/**
 * Client-only wallet provider tree for the routes that use wallets.
 *
 * Mount this in the layout of a wallet route only. Routes outside such a
 * layout never sit under wallet providers and never load the wallet chunks.
 *
 * The wallet runtime (wagmi, RainbowKit, @solana/*, and the
 * `@stwd/react/wallet` side effect that registers the login wallet panels)
 * is imported in an effect so it is never evaluated during Next prerender.
 *
 * `children` are NOT rendered until the runtime settles. Rendering them
 * early and wrapping them in providers later would give React a new element
 * tree and remount every descendant, wiping form input and in-flight request
 * state. Instead the route shows `fallback` (also the server and hydration
 * render) until the runtime is ready or has failed, then mounts `children`
 * exactly once, with or without providers. The settled state never changes
 * afterwards, so the tree shape is fixed from the first `children` render.
 */
export function WalletProviderTree({
  children,
  fallback = null,
  loadRuntime = resolveWalletRuntime,
}: {
  children: React.ReactNode;
  fallback?: React.ReactNode;
  loadRuntime?: () => Promise<WalletRuntimeState>;
}) {
  const [walletRuntime, setWalletRuntime] = useState<WalletRuntimeState>({ status: "loading" });

  useEffect(() => {
    let cancelled = false;
    void loadRuntime().then((runtime) => {
      if (cancelled) return;
      if (runtime.status === "failed") {
        console.error("Wallet runtime unavailable; wallet features are disabled");
      }
      setWalletRuntime(runtime);
    });
    return () => {
      cancelled = true;
    };
  }, [loadRuntime]);

  if (walletRuntime.status === "loading") return <>{fallback}</>;
  if (walletRuntime.status === "failed") return <>{children}</>;

  const Mounted = walletRuntime.runtime;

  return (
    <Mounted.EVMWalletProvider config={Mounted.config}>
      <Mounted.SolanaWalletProvider endpoint={Mounted.rpc}>{children}</Mounted.SolanaWalletProvider>
    </Mounted.EVMWalletProvider>
  );
}
