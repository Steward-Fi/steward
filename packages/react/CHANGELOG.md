# Changelog

All notable changes to `@stwd/react` are documented here.

## Unreleased

## 0.11.0 - 2026-12-15

### Internal
- Type-check test files in CI through a test-only `tsconfig.test.json`. No runtime or published API change.
- Type the remaining react component test fixtures, mocks and DOM globals so they pass the test-only typecheck. Test files only, no runtime or published API change.

### Added
- Type the optional API error `code` in login, MFA challenge and MFA settings `onError` callbacks.

### Fixed
- `StewardLogin` clears its own loading state when a first factor returns a second-factor challenge, so the form is usable again if the host abandons the challenge. The challenge is still forwarded to `onSuccess` unchanged.
- `WalletLogin` now catches a failed wallet panel chunk load: it removes that chain's panel instead of leaving a permanent loading placeholder or an unhandled rejection, and reports the failure through the new optional `onPanelLoadError(error, kind)` prop. The change is additive.
- Back-merge synchronization keeps the linked-account and passkey autofill fixes together with their rendered-boundary test coverage.
- `StewardLogin` no longer emits the `webauthn` autocomplete token on the email input, so browser passkey conditional-mediation autofill cannot hijack a brand-new-email signup. Explicit passkey button flow is unchanged.

### Changed
- Approval confirmations now keep failed mutations actionable while preventing a delayed result from closing or contaminating a newer confirmation.
- Approval hooks now use stable cursor pagination and pass their agent scope to the server, avoiding offset shifts and client-only filtering of tenant-wide queue pages.
- Route approval, transaction-history, and spend-stat requests through the credentialed `StewardClient`; remove unauthenticated raw-fetch paths and derive pagination and spend aggregates from authenticated history (SEC-195).

### Added
- Export `StewardAuthContext` and the `StewardAuthContextValue` type so hosts can wrap the auth context for composed sign-in surfaces (for example, to serialize first-factor attempts across a form and a wallet slot).
- `StewardAuthConfig.authProxyUrl` on `StewardProvider`: forwarded to the SDK so the long-lived refresh token can be held by a same-origin HttpOnly-cookie proxy instead of JS-readable storage (SEC-018). Optional; previous behavior is unchanged when unset.

### Docs
- Point example `baseUrl` values in JSDoc (`StewardProvider`, `StewardLogin`) and the README at a self-hosted instance (`http://localhost:3200`) instead of a hosted `api.steward.fi` URL. Steward is self-host-first today; there is no shared hosted API. Docs/comment only, no source behavior change.
- Describe the Solana provider's per-mount adapter isolation as a current runtime invariant instead of retaining review-history terminology. Comment only; no runtime or API change.

### Tests
- Added test coverage for utilities (format, theme, walletPanelRegistry), context hooks (useAuth, useSteward), data hooks (useWallet, useTransactions, useApprovals, usePolicies, useSpend), and SSR branch coverage for the component surface (auth guard, user button, tenant picker, spend dashboard, approval queue, wallet overview, policy controls, email/OAuth callbacks, passkey enrollment). Suite goes from 56 to 195 passing. No source changes.
- Fold the passkey-autofill invariant into the rendered StewardLogin boundary suite and remove the redundant standalone happy-dom fixture; comment/test-only cleanup with no runtime behavior change.
- Mount linked-account interaction coverage through the real Steward and auth contexts so its test doubles cannot leak into OAuth callback suites; test-harness only, with no runtime behavior change.
- State the StewardLogin hook-order regression as a current invariant instead of change-history narration. Test comment only; no runtime or API change.

## 0.9.1

- Security audit hardening release.
- StewardLogin scrubs the magic-link token and email from the URL via history.replaceState after capture, so credentials no longer land in browser history or the Referer header.
