import type { ReactNode } from "react";
import { WalletProviderTree } from "@/components/wallet-provider-tree";

function WalletRuntimeLoading() {
  return (
    <div className="min-h-screen bg-bg flex items-center justify-center">
      <div className="w-5 h-5 border border-text-tertiary border-t-accent animate-spin" />
    </div>
  );
}

// `/login` is the only route that uses wallets (`<StewardLogin showWallets>`).
// Wallet providers live here instead of the root layout so no other route
// ever sits under them or remounts when the wallet runtime loads late.
export default function LoginLayout({ children }: { children: ReactNode }) {
  return <WalletProviderTree fallback={<WalletRuntimeLoading />}>{children}</WalletProviderTree>;
}
