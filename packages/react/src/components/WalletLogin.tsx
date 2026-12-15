import type { StewardAuthResult, StewardMfaRequiredResult } from "@stwd/sdk";
import React, { useEffect, useMemo, useState } from "react";

export type WalletChains = "evm" | "solana" | "both";

export interface WalletLoginClassOverrides {
  /** Outer container (controls layout / two-column). */
  root?: string;
  /** Per-chain column wrapper. */
  column?: string;
  /** Column heading (EVM / Solana label). */
  heading?: string;
  /** Status line under the connector (address, chain name). */
  status?: string;
  /** The sign action button. */
  signButton?: string;
  /** Inline error row. */
  error?: string;
  /** Muted hint text ("connect a wallet"). */
  hint?: string;
}

export interface WalletLoginProps {
  /** Which chain family(ies) to render. Defaults to "both". */
  chains?: WalletChains;
  /** Fires after a successful SIWE / SIWS exchange. */
  onSuccess?: (
    result: StewardAuthResult | StewardMfaRequiredResult,
    kind: "evm" | "solana",
  ) => void;
  /** Fires on any wallet, signing, or server error. */
  onError?: (error: Error, kind: "evm" | "solana") => void;
  /** Extra className appended to the root element. */
  className?: string;
  /** Fine-grained className overrides for internal slots. */
  classes?: WalletLoginClassOverrides;
  /** Label for the EVM column. Default: "ethereum". */
  evmLabel?: string;
  /** Label for the Solana column. Default: "solana". */
  solanaLabel?: string;
  /** Override the EVM sign button label. Default: "sign in with {wallet}". */
  evmSignLabel?: (walletName: string | undefined) => string;
  /** Override the Solana sign button label. Default: "sign in with {wallet}". */
  solanaSignLabel?: (walletName: string | undefined) => string;
  /**
   * Fires when a panel chunk fails to load. The failed column is removed
   * instead of leaving its loading placeholder up.
   */
  onPanelLoadError?: (error: Error, kind: "evm" | "solana") => void;
}

export interface WalletLoginPanelProps {
  classes?: WalletLoginClassOverrides;
  onSuccess?: WalletLoginProps["onSuccess"];
  onError?: WalletLoginProps["onError"];
  label: string;
  signLabel?: (walletName: string | undefined) => string;
}

export function cx(...parts: Array<string | undefined | false>): string {
  return parts.filter(Boolean).join(" ");
}

// Dynamic imports so @solana/* is never resolved when chains="evm" (and vice
// versa). We avoid React.lazy here because renderToString does not support
// Suspense; this pattern renders a fallback during load and works on both
// client and server.
type PanelComponent = React.ComponentType<WalletLoginPanelProps>;

type PanelState = PanelComponent | null | "failed";

function useDynamicPanel(
  enabled: boolean,
  loader: () => Promise<{ default: PanelComponent }>,
  onError: (error: Error) => void,
): PanelState {
  const [Panel, setPanel] = useState<PanelState>(null);
  const onErrorRef = React.useRef(onError);
  onErrorRef.current = onError;
  useEffect(() => {
    if (!enabled) return;
    let cancelled = false;
    loader().then(
      (mod) => {
        if (!cancelled) setPanel(() => mod.default);
      },
      (err: unknown) => {
        if (cancelled) return;
        setPanel("failed");
        onErrorRef.current(err instanceof Error ? err : new Error(String(err)));
      },
    );
    return () => {
      cancelled = true;
    };
  }, [enabled, loader]);
  return Panel;
}

const loadEvmPanel = () => import("./WalletLogin.EVM.js") as Promise<{ default: PanelComponent }>;
const loadSolanaPanel = () =>
  import("./WalletLogin.Solana.js") as Promise<{ default: PanelComponent }>;

/**
 * WalletLogin: first-class Steward wallet sign-in.
 *
 * Supports EVM (wagmi + RainbowKit) and Solana (@solana/wallet-adapter-react).
 * Must live inside a `<StewardProvider auth={...}>` and, for each enabled chain,
 * the matching wallet provider (see `EVMWalletProvider`, `SolanaWalletProvider`).
 *
 * @example
 * <WalletLogin
 *   chains="both"
 *   onSuccess={(res, kind) => console.log("signed in via", kind)}
 * />
 */
export function WalletLogin({
  chains = "both",
  onSuccess,
  onError,
  className,
  classes,
  evmLabel = "ethereum",
  solanaLabel = "solana",
  evmSignLabel,
  solanaSignLabel,
  onPanelLoadError,
}: WalletLoginProps) {
  const layoutClass = useMemo(() => {
    if (chains === "both") return "stwd-wallet-root stwd-wallet-root-two";
    return "stwd-wallet-root stwd-wallet-root-one";
  }, [chains]);

  const wantEvm = chains === "evm" || chains === "both";
  const wantSolana = chains === "solana" || chains === "both";

  const EVMPanel = useDynamicPanel(wantEvm, loadEvmPanel, (err) => onPanelLoadError?.(err, "evm"));
  const SolanaPanel = useDynamicPanel(wantSolana, loadSolanaPanel, (err) =>
    onPanelLoadError?.(err, "solana"),
  );

  return (
    <div className={cx(layoutClass, classes?.root, className)}>
      {wantEvm &&
        EVMPanel !== "failed" &&
        (EVMPanel ? (
          <EVMPanel
            classes={classes}
            onSuccess={onSuccess}
            onError={onError}
            label={evmLabel}
            signLabel={evmSignLabel}
          />
        ) : (
          <div className="stwd-wallet-loading" data-testid="wallet-loading-evm">
            {evmLabel}
          </div>
        ))}
      {wantSolana &&
        SolanaPanel !== "failed" &&
        (SolanaPanel ? (
          <SolanaPanel
            classes={classes}
            onSuccess={onSuccess}
            onError={onError}
            label={solanaLabel}
            signLabel={solanaSignLabel}
          />
        ) : (
          <div className="stwd-wallet-loading" data-testid="wallet-loading-solana">
            {solanaLabel}
          </div>
        ))}
    </div>
  );
}
