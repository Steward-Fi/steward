# Self-hosting Steward

Status: checked against `develop` at `9172115c` on 2026-12-12.

The goal is that anyone can run Steward with a few settings. This page gives the shortest path that works today, the configuration you actually need, and a list of places where the code makes self-hosting harder than it should be. The gap list is deliberate. We would rather you hit it here than in production.

For the institutional profile (forced row-level security, read-only containers, RS256 identity tokens, encrypted backups), use the [institutional self-hosting runbook](runbooks/institutional-self-hosting.md) after reading this page.

## Pick a profile

| Profile | Files | Use it for | State |
|---|---|---|---|
| Embedded | `bun run start:local` | Local evaluation, CLI agents, desktop apps | Works with the settings below. Verified end to end. |
| Enterprise reference | `deploy/enterprise-reference/docker-compose.yml` | A single host with TLS (Caddy), Postgres, Redis, proxy, backups | `steward init` output passes `docker compose config`. This is the recommended Docker path. |
| Root compose | `docker-compose.yml` | Building blocks, CI | Does not accept `steward init` output as is. See gap 2. |
| Institutional | `deploy/institutional/docker-compose.institutional.yml` | Regulated operators | Separate runbook and template (`deploy/institutional/.env.institutional.example`). |

## Embedded: five minutes, one machine

Requirements: [Bun](https://bun.sh) and `openssl`.

```bash
git clone https://github.com/Steward-Fi/steward.git && cd steward
bun install

export NODE_ENV=development
export STEWARD_AUDIT_HMAC_KEY="$(openssl rand -hex 32)"
export STEWARD_PLATFORM_KEYS="$(openssl rand -hex 24)"
export STEWARD_PLATFORM_KEY_SCOPES="{\"$STEWARD_PLATFORM_KEYS\":[\"platform:*\"]}"

bun run start:local
```

What each setting does here:

- `NODE_ENV=development` lets the global rate limiter use process memory. With `NODE_ENV` unset the limiter requires Redis, so every request except `/health` and `/ready` returns `429` and `/ready` returns `503`.
- `STEWARD_AUDIT_HMAC_KEY` keys the tamper-evident audit chain. Without it, any route that writes an audit event (tenant creation, for example) fails with `500`.
- `STEWARD_PLATFORM_KEYS` and `STEWARD_PLATFORM_KEY_SCOPES` give you an operator key for `/platform/*`. A key without a scope mapping authenticates but is authorized for nothing.

Embedded mode generates and persists a master password in the data directory (`~/.steward/data/` by default, or `STEWARD_PGLITE_PATH`) if you do not set `STEWARD_MASTER_PASSWORD`. It derives the session signing key from that password. Both are acceptable only for local use.

Create a tenant. Do not use the id `default`; it is reserved and the request is rejected.

```bash
curl -s -X POST http://127.0.0.1:3200/platform/tenants \
  -H "Content-Type: application/json" \
  -H "X-Steward-Platform-Key: $STEWARD_PLATFORM_KEYS" \
  -d '{"id":"acme","name":"Acme"}'
```

The response contains the tenant API key once. Continue with the [quickstart](quickstart.mdx).

## Enterprise reference: one host with Docker

Requirements: Bun, Docker Compose 2.33.1 or newer, a DNS name pointing at the host, and ports 80 and 443.

```bash
git clone https://github.com/Steward-Fi/steward.git && cd steward
bun install

# Generates every root secret, four distinct database credentials,
# and a scoped platform key into a mode 0600 file.
bun run packages/cli/src/index.ts init --env deploy/enterprise-reference/.env
```

Then edit `deploy/enterprise-reference/.env`. These are the decisions `init` leaves to you on purpose:

| Setting | Why you must decide |
|---|---|
| Custody posture | `init` writes `# STEWARD_ACK_LOCAL_CUSTODY=true` as a comment. In production the vault refuses to start in local custody mode unless you uncomment it, or set `STEWARD_KMS_PROVIDER=aws` or `pkcs11` with its settings. See [custody posture](security/custody-posture.md). |
| `STEWARD_DOMAIN`, `APP_URL`, `PASSKEY_RP_ID`, `PASSKEY_ORIGIN` | Default to `steward.localhost`. Passkeys only work when the relying party id and origin match the domain users visit. |
| `RPC_URL`, `CHAIN_ID` | Default to a public Base endpoint. Use your own node or an authenticated provider. Set `STEWARD_REQUIRE_EXPLICIT_RPC_CHAIN_IDS` so listed chains never fall back to a public endpoint. |

Start it:

```bash
docker compose --env-file deploy/enterprise-reference/.env \
  -f deploy/enterprise-reference/docker-compose.yml \
  --profile enterprise-reference up -d

bun run packages/cli/src/index.ts doctor --env deploy/enterprise-reference/.env
```

The compose file builds the image from source. It does not pull the published image (gap 4).

`steward doctor --strict` also checks the audit chain and needs an owner or admin session with recent MFA. Getting that first human session is gap 7.

## Configuration inventory

The server packages read about 200 distinct environment variables, and more than 40 distinct `STEWARD_ALLOW_*` flags appear in their source. You need very few of them. This inventory comes from the code and the compose files, not from memory. When it disagrees with the code, the code wins.

### Required in production

| Variable | Purpose | Notes |
|---|---|---|
| `NODE_ENV=production` | Turns on every fail-closed production guard. | The compose files set it. |
| `DATABASE_URL` | Restricted application role (`steward_app`). | Never a superuser, owner, or `BYPASSRLS` login. |
| `STEWARD_PLATFORM_DATABASE_URL` | Restricted platform role. | Separate login from `DATABASE_URL`. |
| `STEWARD_ADMIN_DATABASE_URL`, `MIGRATION_DATABASE_URL` | One-shot migration and role bootstrap jobs. | Must never reach the running API. |
| `POSTGRES_PASSWORD`, `STEWARD_DB_APP_PASSWORD`, `STEWARD_DB_MIGRATION_PASSWORD`, `STEWARD_DB_PLATFORM_PASSWORD` | Bundled Postgres and role passwords. | At least 24 characters for role passwords. |
| `STEWARD_MASTER_PASSWORD` | Wraps locally encrypted keys and secrets. | No recovery if lost. Back it up with the matching salt. |
| `STEWARD_KDF_SALT` | Per-deployment salt for the master key derivation. | Hex, at least 16 bytes. |
| `STEWARD_JWT_SECRET` | Signs sessions and agent tokens. | At least 32 characters, server-side only, separate from the master password. |
| `STEWARD_EMAIL_CODE_SECRET` | Keys email sign-in codes and polling secrets. | At least 32 characters. Required by the root compose file even if you never send email. |
| `STEWARD_EXECUTION_AUTH_SECRET` | Execution authorization for governed provider actions. | `keyId:secret` list, first entry signs. |
| `STEWARD_AUDIT_HMAC_KEY` | Audit chain integrity. | Keep it in a different trust boundary from the database. |
| `STEWARD_PROXY_REQUEST_SIGNING_SECRET` or `STEWARD_PROXY_REQUEST_SIGNING_SECRETS` | API to proxy request signing. | The two compose files use different names (gap 2). |
| `REDIS_URL` | Rate limits, spend state, token stores. | Or `STEWARD_ACKNOWLEDGE_SINGLE_INSTANCE_GLOBAL_RATE_LIMIT=true` for a guaranteed single instance. |
| Custody choice | `STEWARD_ACK_LOCAL_CUSTODY=true`, or `STEWARD_KMS_PROVIDER` plus its settings. | Production refuses to start without one of them. |

### Usually needed

| Variable | Purpose |
|---|---|
| `STEWARD_PLATFORM_KEYS`, `STEWARD_PLATFORM_KEY_SCOPES` | Operator access to `/platform/*`. Scopes are deny by default. |
| `APP_URL`, `PASSKEY_RP_ID`, `PASSKEY_ORIGIN`, `PASSKEY_RP_NAME` | Public origin for passkeys and links. Code fallbacks point at `steward.fi`, so set them. |
| `STEWARD_AUDIT_SIGNING_KEY` | Ed25519 key for signed checkpoints, evidence bundles, and receipts. Required by the enterprise reference profile. |
| `RPC_URL`, `CHAIN_ID`, `STEWARD_EVM_RPC_URL_<chainId>`, `STEWARD_REQUIRE_EXPLICIT_RPC_CHAIN_IDS` | Chain access you control. |
| `STEWARD_TRUSTED_PROXY_HOPS` | Exact number of reverse proxies that append to `X-Forwarded-For`. Overcounting lets clients spoof their IP for rate limits. |
| `STEWARD_ALLOW_INSECURE_DB`, `STEWARD_ALLOW_INSECURE_REDIS` | Acknowledge cleartext connections on an internal-only Docker network. Remove them for managed services and use TLS. |

### Optional, only if you use the feature

| Feature | Variables |
|---|---|
| Email sign-in | `RESEND_API_KEY`, `EMAIL_FROM`, `EMAIL_AUTH_REDIRECT_BASE_URL`, `EMAIL_MAGIC_LINK_BASE_URL`, `EMAIL_MAGIC_LINK_CALLBACK_PATH`, `EMAIL_BRAND_NAME`. Read gaps 5 and 6 first. |
| SMS or WhatsApp codes | `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, then `TWILIO_VERIFY_SERVICE_SID` and `TWILIO_VERIFY_TOKEN_TTL_SECONDS`, or `TWILIO_FROM`. |
| Social sign-in | `GOOGLE_*`, `DISCORD_*`, `GITHUB_*`, `TWITTER_*`, `APPLE_*` client id and secret pairs. |
| Sign-In With Ethereum | `SIWE_ALLOWED_DOMAINS`, and `SIWE_RPC_<chainId>` for smart contract wallets. |
| Enterprise SSO | Configured per tenant through the tenant config API (OIDC providers, SAML, verified SSO domains), not through environment variables. |
| Identity tokens for relying parties | `STEWARD_IDENTITY_JWT_ALG`, `STEWARD_IDENTITY_JWT_PRIVATE_KEY`, `STEWARD_IDENTITY_JWT_KID`, `STEWARD_IDENTITY_JWT_ISSUER`, `STEWARD_IDENTITY_JWT_AUDIENCE`. |
| Stronger custody | `STEWARD_KMS_PROVIDER` (`aws` or `pkcs11`) and its key settings, or `STEWARD_EXTERNAL_CUSTODY_PROVIDER=aws-kms` with the three fee ceilings. |
| External time anchoring | `STEWARD_AUDIT_CHECKPOINT_ANCHOR_MODE` and the `STEWARD_AUDIT_RFC3161_*` settings. |
| Provider accounts | `X_CLIENT_ID`, `X_CLIENT_SECRET`, `GOOGLE_PROVIDER_CLIENT_ID`, `GOOGLE_PROVIDER_CLIENT_SECRET`. |
| Plugins | `STEWARD_PLUGINS` (for example `trading`, `wxmr`) and their settings. |
| Monero | `COMPOSE_PROFILES=monero` and the `MONERO_*` and `STEWARD_MONERO_*` settings. |
| Attestation | `STEWARD_ATTESTATION_PROVIDER`, `STEWARD_DSTACK_VERIFIER_URL`. See `docs/ATTESTATION.md`. |

### Leave unset in anything real

Every `STEWARD_ALLOW_*` flag, `STEWARD_ALLOW_DEV_SECRETS`, `STEWARD_PROXY_DEV_MODE`, `STEWARD_ALLOW_MEMORY_AUTH_STORES`, `STEWARD_ENABLE_PROD_TEST_ACCOUNT_TOKEN`, `EMAIL_PROVIDER=mock`, and `SMS_PROVIDER=mock`. Each one widens authority or weakens a guard. Some are refused in production; the rest are trusted to you. Exceptions are the two `STEWARD_ALLOW_INSECURE_*` acknowledgements above, used only for the bundled internal network.

## Self-host gaps

Each item is a concrete place where the code or the shipped files make self-hosting harder or depend on someone else. They are tracked for engineering, not hidden here.

1. **`.env.example` does not match the root compose file.** `docker-compose.yml` requires `STEWARD_ADMIN_DATABASE_URL`, `MIGRATION_DATABASE_URL`, and `STEWARD_KDF_SALT`, none of which appear in `.env.example` (it lists a commented `STEWARD_MIGRATION_DATABASE_URL`, a different name). It also omits the role passwords and `STEWARD_BOOTSTRAP_SET_ROLE_PASSWORDS`. `cp .env.example .env` followed by `docker compose up` does not work.
2. **`steward init` output does not satisfy the root compose file.** `init` writes `STEWARD_PROXY_REQUEST_SIGNING_SECRETS` (plural). `docker-compose.yml` requires `STEWARD_PROXY_REQUEST_SIGNING_SECRET` (singular), so `docker compose config` fails. The enterprise reference file accepts the plural form.
3. **Embedded mode needs undocumented settings.** Without `NODE_ENV=development` every request returns `429`. Without `STEWARD_AUDIT_HMAC_KEY` tenant creation returns `500`. The existing guides say embedded mode needs no configuration.
4. **The compose files do not use the published image.** `.github/workflows/docker.yml` publishes `ghcr.io/steward-fi/steward` on pushes to `develop` and `main` and on version tags, and the image can be pulled without credentials. The root and enterprise reference compose files do not reference it. They build a local `steward:<tag>` image, so every Docker path except the institutional profile builds from source. The workflow attaches build provenance and an SBOM but does not sign the image.
5. **Email sign-in has one delivery vendor.** The only production email integration is Resend (`packages/auth/src/email-provider.ts`). There is no SMTP option, so a self-hoster who wants email sign-in must send every sign-in link through a third party that can use those links. See [ADR-0005](adrs/0005-email-trust-and-passkey-native-auth.md).
6. **The email callback redirects to a third-party origin by default.** When a magic link is opened through Steward's built-in callback, the browser is redirected with a one-time exchange code to `EMAIL_AUTH_REDIRECT_BASE_URL`, which defaults to `https://www.elizacloud.ai` (`packages/api/src/routes/auth.ts`). The variable is not in `.env.example` or any compose file. Set it, or configure tenant-hosted callbacks, before enabling email sign-in.
7. **No documented path to the first human owner with MFA.** Signing, signer creation, policy replacement, agent token minting, and `doctor --strict` need an owner or admin session with recent MFA. A tenant API key cannot do these unless you set `STEWARD_ALLOW_API_KEY_ADMIN_MUTATIONS=true`, which makes the key fully root. The pieces exist (`POST /platform/tenants/:id/members` adds a member by email, then that person signs in and enrolls a passkey or TOTP), but the first sign-in needs email delivery, SIWE, or an SSO provider, and no guide walks through it.
8. **The USD price source is hard-coded.** USD-denominated policies price assets through the public DexScreener API (`packages/shared/src/price-oracle.ts`). There is no setting to use your own source. When it is unreachable, USD rules fail closed.
9. **Code fallbacks point at the project's own domain.** If unset, `APP_URL` falls back to `https://steward.fi`, `PASSKEY_RP_ID` to `steward.fi`, and `EMAIL_FROM` to `login@steward.fi`. A deployment should fail to start in production instead of silently using someone else's origin.
10. **The web dashboard has no self-hosted deployment.** `web/` ships only a Cloudflare Workers workflow. None of the compose files run it.
11. **Two docs instruct a reserved tenant id.** `docs/deployment.md` and `deploy/README.md` created a tenant with id `default`, which the API rejects as reserved. Fixed in this change; noted here because older copies of the instructions exist.
12. **Embedded mode is not a production posture.** PGLite has no row-level security roles, auth state falls back to process memory, and protected signing fails closed there. This is intended, but it means there is no small-footprint production option between embedded and a full Postgres and Redis stack.
13. **The development compose override does not start as documented.** `deploy/README.md` says `STEWARD_MASTER_PASSWORD` is the only variable needed for `docker compose -f docker-compose.yml -f docker-compose.dev.yml up`. The override swaps PostgreSQL for PGLite, but the migration services in the base file still require `STEWARD_ADMIN_DATABASE_URL` and `MIGRATION_DATABASE_URL`, so `docker compose config` fails before anything starts. Use the embedded path above for local work.

## Related

- [Thesis](THESIS.md)
- [Trust model](security/TRUST-MODEL.md)
- [Deployment guide](deployment.md), with the full environment variable reference
- [Backup, restore, and disaster recovery](runbooks/backup-restore.md)
- [Key rotation](runbooks/key-rotation.md)
