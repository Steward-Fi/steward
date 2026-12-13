// ─── Provider ───

export { ApprovalQueue } from "./components/ApprovalQueue.js";
export { PasskeyEnrollmentPrompt } from "./components/PasskeyEnrollmentPrompt.js";
export { PolicyControls } from "./components/PolicyControls.js";
export { SpendDashboard } from "./components/SpendDashboard.js";
export { StewardAuthGuard } from "./components/StewardAuthGuard.js";
export { StewardEmailCallback } from "./components/StewardEmailCallback.js";
export { StewardGlobalWalletConsent } from "./components/StewardGlobalWalletConsent.js";
export { StewardLinkedAccounts } from "./components/StewardLinkedAccounts.js";
// ─── Components ───
export { PASSKEY_ENROLL_PROMPT_KEY, StewardLogin } from "./components/StewardLogin.js";
export { StewardMfaChallenge } from "./components/StewardMfaChallenge.js";
export { StewardMfaSettings } from "./components/StewardMfaSettings.js";
export { StewardOAuthCallback } from "./components/StewardOAuthCallback.js";
export { StewardTenantPicker } from "./components/StewardTenantPicker.js";
export { StewardUserButton } from "./components/StewardUserButton.js";
export type { StewardUserWalletKeyImportProps } from "./components/StewardUserWalletKeyImport.js";
export { StewardUserWalletKeyImport } from "./components/StewardUserWalletKeyImport.js";
export { TransactionHistory } from "./components/TransactionHistory.js";
export { WalletOverview } from "./components/WalletOverview.js";
// <WalletLogin /> and EVM/Solana provider wrappers live at the
// `@stwd/react/wallet` subpath to keep their optional peer-dep imports
// (wagmi, @rainbow-me/rainbowkit, @solana/*) off the root entry point.
// Importing `@stwd/react` alone will NOT resolve those modules.
export { useApprovals } from "./hooks/useApprovals.js";
// ─── Hooks ───
export { useAuth } from "./hooks/useAuth.js";
export type {
  UseEncryptedUserWalletKeyImportResult,
  UserWalletImportChain,
  UserWalletKeyImportInput,
} from "./hooks/useEncryptedUserWalletKeyImport.js";
export { useEncryptedUserWalletKeyImport } from "./hooks/useEncryptedUserWalletKeyImport.js";
// ─── Types ───
export type {
  MfaStepUpState,
  UseMfaStepUpResult,
} from "./hooks/useMfaStepUp.js";
export { useMfaStepUp } from "./hooks/useMfaStepUp.js";
export { usePolicies } from "./hooks/usePolicies.js";
export { useSpend } from "./hooks/useSpend.js";
export { useSteward } from "./hooks/useSteward.js";
export { useTransactions } from "./hooks/useTransactions.js";
export { useWallet } from "./hooks/useWallet.js";
// ─── Icons ───
export {
  DiscordIcon,
  EmailIcon,
  EthereumIcon,
  GoogleIcon,
  PasskeyIcon,
} from "./icons/index.js";
export { StewardAuthContext, StewardProvider } from "./provider.js";
export type {
  AgentBalance,
  // Component data
  AgentDashboardResponse,
  AgentIdentity,
  ApprovalConfig,
  ApprovalQueueEntry,
  ApprovalQueueProps,
  ApproverConfig,
  ChainFamily,
  CustomizableField,
  EnforcedPolicyOverride,
  PaginatedTransactionsResponse,
  PolicyControlsProps,
  PolicyExposure,
  PolicyExposureConfig,
  PolicyResult,
  PolicyRule,
  PolicyTemplate,
  PolicyType,
  SecretRoutePreset,
  SpendDashboardProps,
  SpendStats,
  StewardAuthContextValue,
  StewardAuthGuardProps,
  // Re-exported SDK types
  StewardClient,
  StewardContextValue,
  StewardEmailCallbackProps,
  StewardGlobalWalletConsentProps,
  StewardLinkedAccountsProps,
  StewardLoginProps,
  StewardMfaChallengeProps,
  StewardMfaSettingsProps,
  StewardOAuthCallbackProps,
  // Component props
  StewardProviderProps,
  StewardTenantMembership,
  StewardTenantPickerProps,
  StewardUserButtonProps,
  // Tenant config
  TenantControlPlaneConfig,
  TenantFeatureFlags,
  TenantTheme,
  TransactionHistoryProps,
  TxRecord,
  TxStatus,
  WalletOverviewProps,
} from "./types.js";
// ─── Utilities ───
export {
  calcPercent,
  copyToClipboard,
  formatBalance,
  formatRelativeTime,
  formatTimestamp,
  formatWei,
  getExplorerAddressUrl,
  getExplorerTxUrl,
  getStatusColor,
  truncateAddress,
} from "./utils/format.js";
export { DEFAULT_THEME, mergeTheme, themeToCSS } from "./utils/theme.js";
