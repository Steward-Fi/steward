---
title: "ADR-0005: Email trust and passkey-native sign-in"
status: Proposed
date: 2026-12-12
---

# ADR-0005: Email trust and passkey-native sign-in

**Status:** Proposed
**Last reviewed:** 2026-12-12, against `develop` at `9172115c`

## Context

### Facts from the code

1. **One production email integration.** `packages/auth/src/email-provider.ts` defines `ResendProvider`, `ConsoleProvider` (development only, refused in production by `packages/auth/src/email.ts`), and `MockEmailProvider` (refused in production by `isMockEmailEnabled` in `packages/api/src/routes/auth.ts`). The global configuration is `RESEND_API_KEY`. A tenant can store its own key, but the stored provider type only allows `"resend"` (`packages/db/src/schema.ts`).

2. **Anyone can trigger a sign-in email for any address.** `POST /auth/email/send` and `POST /auth/email/otp/send` take an email address and send a message. They are rate limited (5 per address per 10 minutes) and can require a captcha. They do not require any prior relationship with the address.

3. **The email carries everything needed to sign in.** The sign-in email contains a magic link and a six-digit code for the same challenge (`packages/auth/src/email-templates/default.ts`). `POST /auth/email/verify`, `GET /auth/callback/email`, and `POST /auth/email/code/verify` each accept one of them and call `completeEmailAuth`, which finds or creates the user, marks the email verified, joins the tenant, and issues a session.

4. **Email alone is a full sign-in unless the user has TOTP or SMS.** `buildAuthOrMfaResponse` adds a second step only when the user has TOTP or SMS MFA enrolled. A user whose only other credential is a passkey gets a full session from email alone.

5. **A verified email code also opens first passkey enrollment.** `POST /auth/email/otp/verify` returns an email grant. With that grant, `POST /auth/passkey/register/options` can register the first passkey on a new or bare account (no other credentials, email not yet verified). Accounts with existing credentials are refused.

6. **Tenants can already disable email.** `loginMethods.email = false` in the tenant auth policy (`packages/api/src/services/auth-abuse.ts`) is checked by every email sign-in route. It is off by default.

### The problem

Whoever delivers sign-in email, today Resend and anyone with access to its systems, logs, or the sending account, can:

- request a sign-in email for any address,
- read the link or code from the message they are delivering,
- complete the sign-in and get a full session for any account that email alone can enter, which by default is every account without TOTP or SMS,
- create new accounts for addresses they do not own, and register the first passkey on bare accounts.

The same holds for anyone who can read the user's mailbox, which is the usual email trust assumption. The difference here is that the delivery provider sees every message for every user of every tenant on the deployment.

Binding the link to the browser that requested it does not fix this. Device binding defends against a link being opened in the wrong place. Here the attacker is the one requesting the sign-in, from their own browser, so the binding would match.

For a product whose pitch is "self-hosted and vendor neutral, for institutional money", a required third party that can sign in as any user is not acceptable as a default.

## Options considered

### A. Vendor-neutral delivery (SMTP)

Add an SMTP provider so operators can send through their own relay (Postfix, an internal mail gateway, or any provider they choose).

- Removes the mandatory third party. The operator chooses who sees sign-in mail.
- Does not change the fact that whoever delivers or stores the mail can sign in. It moves the trust; it does not remove it.
- Low cost. The `EmailProvider` interface already exists.

### B. Passkey-native sign-in

Make the passkey the primary authenticator. Email becomes a contact and notification channel, used for bootstrap (first enrollment) and alerts, not for routine sign-in.

- Passkeys are phishing resistant and bound to the relying party. A mail provider cannot use one.
- Needs an answer for first enrollment and for lost devices. That is options C and D.

### C. Email is never the sole factor once a stronger factor exists

Once an account has a passkey or TOTP, an email sign-in can at most start a challenge that the stronger factor must finish. Tenants get a policy to disable email sign-in entirely, and that policy is the institutional default.

- Closes the account takeover path for every account that has enrolled a real factor.
- Leaves email-only accounts exposed, which is a tenant choice made visible instead of a hidden default.

### D. Recovery that does not route through email alone

Recovery paths, in order of preference: a second passkey, single-use recovery codes, and for accounts with none of those, an admin or quorum-approved recovery with a time delay and notification to every enrolled factor and contact channel, with the right to cancel.

- Without this, C pushes users into a support process that becomes the new weak point.
- Recovery codes and second passkeys already exist. The delayed, approved recovery does not.

### E. OIDC or SAML for institutions

Institutions sign in through their own identity provider. Steward trusts the IdP the institution already controls and audits.

- Already supported per tenant.
- Needs two fixes to be the recommended institutional path: SAML first sign-in currently links to an existing account by email address, and Steward does not read the IdP's authentication strength.

## Decision

Adopt all five, with B as the target model, C as the enforcement rule, and A, D, and E as the supporting pieces. Specifically:

1. **Passkeys are the primary authenticator.** Product surfaces, SDK defaults, and docs lead with passkeys. Email is for contact, notification, and first-enrollment bootstrap.
2. **Email is never the sole factor once a passkey, TOTP, or recovery code set exists.** An email sign-in for such an account returns a challenge that only the stronger factor can complete. Email must not be accepted as the second step for itself.
3. **A tenant setting controls whether email can sign in at all.** Values: `disabled`, `bootstrap_only` (email can start first enrollment and nothing else), `with_factor` (rule 2), and `legacy` (current behavior). New tenants created through the platform API and the institutional profile default to `bootstrap_only` or `disabled`. Existing tenants keep `legacy` until they opt in, with a visible warning in `steward doctor` and the tenant security checklist.
4. **No delivery vendor is required.** Steward ships an SMTP provider. Resend becomes one option among several. Production refuses to start email features with no configured provider, as it does today.
5. **Recovery never depends on email alone.** Recovery uses a second passkey or a recovery code. Accounts without either use an approved recovery: requested, held for a tenant-configured delay, approved by a tenant admin or quorum, announced to every enrolled channel, cancellable by any of them, and recorded in the audit chain.
6. **Institutions sign in through their own IdP.** OIDC and SAML are the recommended institutional path. SAML first sign-in must stop linking to an existing account by email address without an explicit verified link. IdP authentication strength becomes an input to step-up.

What this ADR decides and what it does not: it decides the target model and the rules above. The engineering issues below implement them. Each must land with its Quint model updated first, in line with the formal verification playbook.

## Consequences

- Institutional tenants lose magic-link convenience. That is the intended trade.
- Users who only have email must enroll a passkey or recovery codes before they get more than bootstrap access under the new defaults. Sign-up flows need a passkey step, which the existing email grant flow already supports.
- Support load moves from "I did not get the email" to "I lost my device". The delayed, approved recovery is the answer, and its delay is a feature: it gives the real owner time to cancel.
- Operators who run their own SMTP relay take on deliverability. That is their choice to make.
- The auth model in `packages/invariants/quint/auth_session_tenant_switch.qnt` already has drifted from the code. It must be redone before these changes, not after.

## Migration path

1. **Now, no code change.** Document and recommend `loginMethods.email = false` for institutional tenants that use SSO or passkeys. Set `EMAIL_AUTH_REDIRECT_BASE_URL` explicitly. Done in this change through the docs.
2. **Ship SMTP delivery** (issue 1). Operators can remove the third party immediately.
3. **Redo the auth model** (issue 7), then **enforce rule 2** for accounts with a passkey, TOTP, or recovery codes (issue 2). This is the change that closes takeover for enrolled users.
4. **Add the tenant email mode** (issue 3) with `legacy` for existing tenants and safer defaults for new ones. Surface `legacy` in `doctor` and the security checklist.
5. **Approved recovery** (issue 4) and **SAML linking and IdP strength** (issues 5 and 6).
6. **Flip the default** for all new tenants to `bootstrap_only` after one release with the warning in place.

## Engineering issues

Each issue lists acceptance criteria and the Quint model that should cover it. "Model first" means the model change and its witnesses land before or with the code.

### 1. SMTP email provider

- Add `SmtpProvider` implementing `EmailProvider` in `packages/auth/src/email-provider.ts`, selected by `EMAIL_PROVIDER=smtp` with `SMTP_URL` (or host, port, user, password), and allowed as a tenant provider type.
- TLS required except to loopback, with an explicit acknowledgement for internal relays (same pattern as `STEWARD_ALLOW_INSECURE_DB`).
- `send` resolves only after the relay accepts the message, and errors never include recipient, token, code, or relay response text.
- Production startup or first send fails closed when email is enabled and no provider is configured, as today.
- Model: none needed; delivery is outside the auth state machine. Covered by unit tests and a relay integration test.

### 2. Email is never the sole factor once a stronger factor exists

- In `completeEmailAuth` and every route that calls it, if the user has a passkey, TOTP, or unused recovery codes, return an MFA challenge that only a passkey assertion, TOTP code, or recovery code can complete. No session or refresh token is issued from email alone.
- The email grant from `/auth/email/otp/verify` cannot register a passkey on an account that has any factor (already true) and cannot be exchanged for a session on such an account.
- Session claims record the factor that completed sign-in, so step-up checks can tell email-only sessions apart.
- Tests: email-only sign-in for a passkey-only account yields a challenge, not a session; each completion factor works; email cannot complete its own challenge.
- Model: `auth_session_tenant_switch.qnt` (or a split-out `auth_signin_factors.qnt`). Invariant: no session exists for a user with an enrolled strong factor unless a strong factor was presented in that sign-in. Witnesses: passkey-only user, email attempt rejected; TOTP user, email plus TOTP accepted.

### 3. Tenant email sign-in mode with safer defaults

- Add `emailSignIn: "disabled" | "bootstrap_only" | "with_factor" | "legacy"` to the tenant auth policy, validated in `packages/api/src/services/auth-abuse.ts`, enforced on every email route, the email grant, guest upgrade, and test-account paths.
- `bootstrap_only`: email can create an account and grant first passkey enrollment, and nothing else.
- Default `legacy` for existing tenants, `bootstrap_only` for new ones once step 6 of the migration lands. `steward doctor` and `/tenants/:id/security-checklist` flag `legacy`.
- Changing the mode needs an owner or admin with recent MFA and is audited.
- Model: same auth model as issue 2. Invariant: in `disabled` no email route issues anything; in `bootstrap_only` the only reachable outcome of an email sign-in is first enrollment on a bare account.

### 4. Approved account recovery with delay and notification

- New recovery request for an account that has lost its factors: creates a pending request, notifies every enrolled channel and the tenant admins, and waits for a tenant-configured delay (minimum enforced by Steward).
- Completion needs the delay to pass, no cancellation, and approval by a tenant admin or an M-of-N admin quorum (requester cannot approve their own). Completion allows enrolling one new passkey and revokes all existing sessions and refresh tokens.
- Any enrolled factor or a tenant admin can cancel during the delay. Every step is in the audit chain.
- Recovery codes and second passkeys remain the preferred self-service path and skip the delay.
- Model: new `auth_account_recovery.qnt`. Invariants: no recovery completes before the delay; no completion after a cancellation; requester is never an approver; completion revokes all prior sessions. Witnesses: happy path, cancellation, self-approval rejected.

### 5. SAML first sign-in must not link by email alone

- In `provisionSamlUser`, when no SAML account link exists and a user with the same email exists, do not attach automatically. Either refuse with a clear error, or require the domain to be a verified SSO domain for this tenant and the existing user to hold no other strong factor, or require the existing user to confirm the link from a signed-in session.
- Audit every link.
- Model: auth model, new transition for federated linking. Invariant: a federated identity is linked to an existing account only through an explicit verified path.

### 6. Read IdP authentication strength

- Record OIDC `amr` and `acr` and the SAML authentication context in session claims.
- Tenant setting to require a phishing-resistant method from the IdP for sign-in or for step-up, and to let a fresh IdP assertion with that strength satisfy step-up.
- Model: auth model step-up transition. Invariant: step-up is satisfied only by a factor or assertion whose recorded strength meets the tenant requirement.

### 7. Redo the auth model before any of the above

- `auth_session_tenant_switch.qnt` is flagged as drifted in `packages/invariants/DRIFT.md`. Remodel it with separate admission evidence and destination claims, add a replay adapter against real auth code, and add mutants (for example "email completes its own challenge", "recovery before delay").
- The formal gate must be green for this model before issues 2 to 6 merge.

### 8. Remove external defaults from email callbacks

- `EMAIL_AUTH_REDIRECT_BASE_URL` defaults to an outside origin (`getEmailAuthRedirectBaseUrl` in `packages/api/src/routes/auth.ts`), and `APP_URL`, `PASSKEY_RP_ID`, and `EMAIL_FROM` fall back to the project domain. In production, missing values must fail startup or fail the request, not fall back.
- Model: none; configuration validation with tests and a `doctor` check.

## Related

- [Trust model](../security/TRUST-MODEL.md)
- [Threat model](../security/threat-model.mdx)
- [Thesis](../THESIS.md)
- [Formal verification playbook](../playbooks/formal-verification.md)
