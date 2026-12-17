# Deployment Guide

This guide describes what the current code does. It does not assume a hosted control plane or private runbook.

## Prerequisites

- Bun 1.3+ for local and bare-metal runs. This repo currently pins `bun@1.3.9` in `package.json`.
- Docker Compose v2 for the included Compose deployment.
- PostgreSQL 16 for persistent server deployments, or the embedded PGLite backend for development/local mode.
- A stable `STEWARD_MASTER_PASSWORD` before storing any wallet or secret data.

## Quickstart: Docker Compose

The root `docker-compose.yml` starts four services:

- `steward-api` on `127.0.0.1:3200`
- `steward-proxy` on `127.0.0.1:8080`
- PostgreSQL 16 on the internal Compose network
- Redis 7 on the internal Compose network

```bash
cp .env.example .env
$EDITOR .env
```

Set at least these values in `.env`:

```bash
STEWARD_MASTER_PASSWORD=$(openssl rand -hex 32)
POSTGRES_PASSWORD=$(openssl rand -hex 24)
STEWARD_PLATFORM_KEYS=$(openssl rand -hex 32)

# Canonical JWT signing/verification secret. Used by API, proxy, auth, and
# agent-scoped tokens. Must be ≥32 chars in production. STEWARD_SESSION_SECRET
# remains a deprecated compatibility fallback for legacy deployments.
STEWARD_JWT_SECRET=$(openssl rand -hex 32)
```

Then start the stack:

```bash
docker compose up -d
docker compose logs -f steward-api
```

Health checks:

```bash
curl http://127.0.0.1:3200/health
curl http://127.0.0.1:3200/ready
curl http://127.0.0.1:8080/health
```

`/health` is a liveness check. `/ready` verifies migrations have completed, the database is reachable, and `STEWARD_MASTER_PASSWORD` is set. When the capabilities plugin is enabled it also verifies the capability rate-limit backend: healthy configured Redis, or an actual tenant-bound, forced-RLS PostgreSQL DML exercise (including the bucket writer trigger, tenant-deletion lock function, and parent-agent lookup) when Redis is absent. The exercise rolls back inside a PL/pgSQL exception subtransaction and leaves no readiness row. Process memory is reported as ready only for explicit `NODE_ENV=development|test`; configured-but-unavailable Redis and a missing, inaccessible, or incorrectly protected production bucket are not ready. Unauthenticated `/ready` responses contain only the status code and per-check `ok` flags; set `STEWARD_READY_PROBE_TOKEN` and send it as the `X-Steward-Probe-Token` header to receive the full diagnostic detail (migration tags, backend identity, clock skew).

Create a platform key by generating a random value and putting it in `STEWARD_PLATFORM_KEYS` before startup. Multiple platform keys can be configured as a comma-separated list.

Create the first tenant:

```bash
PLATFORM_KEY="$(grep '^STEWARD_PLATFORM_KEYS=' .env | cut -d= -f2 | cut -d, -f1)"

curl -sS -X POST http://127.0.0.1:3200/platform/tenants \
  -H "Content-Type: application/json" \
  -H "X-Steward-Platform-Key: $PLATFORM_KEY" \
  -d '{"id":"default","name":"Default Tenant"}'
```

The response includes the tenant API key once. Store it; the raw key is not retrievable later.

## Embedded / local dev mode

For local development without Docker, run:

```bash
bun install
bun run start:local
```

`start:local` builds the packages needed by the embedded entry point, then runs `packages/api/src/embedded.ts`. Embedded mode:

- forces `STEWARD_DB_MODE=pglite`
- uses PGLite instead of external PostgreSQL
- persists data under `~/.steward/data` by default
- runs PGLite SQL migrations before importing the API server
- auto-generates `STEWARD_MASTER_PASSWORD` if it is missing

Persistence controls:

```bash
# Custom persistent directory
STEWARD_PGLITE_PATH=/var/lib/steward bun run start:local

# In-memory only; data is lost on restart
STEWARD_PGLITE_MEMORY=true bun run start:local
```

Warning: if local mode auto-generates `STEWARD_MASTER_PASSWORD`, vault data encrypted in that process is tied to that generated value. Set a fixed `STEWARD_MASTER_PASSWORD` if you need encrypted wallet/secret data to survive restarts predictably.

## Bare-metal / systemd deployment

A bare-metal deployment runs the same API and proxy processes without Docker:

1. Install Bun 1.3+ and PostgreSQL 16.
2. Create a dedicated database/user and set `DATABASE_URL`.
3. Set required secrets in a systemd `EnvironmentFile` or a secrets manager exposed to the service.
4. Run the API command from the repo root, for example `bun run packages/api/src/index.ts`.
5. Run the proxy as a separate service, for example `bun run packages/proxy/src/index.ts`.
6. Put Caddy, nginx, or another TLS reverse proxy in front of the API and proxy if they are exposed outside localhost.

Do not rotate `STEWARD_MASTER_PASSWORD` after encrypted keys exist unless you have a migration procedure that decrypts and re-encrypts every stored value.

## Railway deployment

Railway deployment is a Docker-managed deploy of the application image plus managed Postgres and Redis services.

Use the project image convention when pulling a published image:

```text
ghcr.io/0xsolace/steward:<tag>
```

Configure the Railway service with the normal production environment plus Railway-provided connection URLs:

- `DATABASE_URL` from Railway Postgres
- `REDIS_URL` from Railway Redis
- `STEWARD_MASTER_PASSWORD`
- `STEWARD_PLATFORM_KEYS`
- `STEWARD_JWT_SECRET` (canonical; `STEWARD_SESSION_SECRET` accepted as deprecated fallback)
- public URL related settings such as `APP_URL`, `PASSKEY_RP_ID`, and `PASSKEY_ORIGIN`

Run the proxy as a separate Railway service/process using the same image and command `bun run packages/proxy/src/index.ts`, with `STEWARD_PROXY_PORT` set to the port Railway expects for that service.

Steward is self-hosted. Run your own instance with the Docker and Compose steps above, then point clients at that deployment URL.

### Automated Railway deploys via GitHub Actions (optional)

The repo ships reference deploy workflows (`deploy-staging.yml`, `deploy-railway.yml`)
but **bakes no deployment target into source** — Steward is sovereign and
self-hostable, so every instance points the workflows at its **own** Railway via
repo configuration. To use them on your own fork/instance, set these GitHub repo
**variables** (Settings → Secrets and variables → Actions → Variables) and the
`RAILWAY_TOKEN` **secret**:

| name | kind | meaning |
| --- | --- | --- |
| `RAILWAY_TOKEN` | secret | Railway API token for your project |
| `STAGING_RAILWAY_SERVICE_ID` / `_ENV_ID` / `_HEALTH_URL` | vars | your staging service/env and public HTTPS root origin (no path/query/userinfo) |
| `PRODUCTION_RAILWAY_SERVICE_ID` / `_ENV_ID` / `_HEALTH_URL` | vars | your production service/env and public HTTPS root origin (no path/query/userinfo) |

Branch model the workflows assume: `develop` auto-deploys to **staging** (after a
green Docker build); `main` is promoted to **production** manually via the gated
`Deploy Railway (Production)` workflow (bind a protected `Production` GitHub
environment with required reviewers). If the variables are unset, the deploy
script fails closed rather than shipping to a default target.

Downstream consumers (e.g. an eliza-cloud deployment) run their **own** instance
this way with their own Railway + variables; they do not deploy from or depend on
any other operator's instance.

## Backup and disaster recovery

Before storing production credentials or enabling governed provider actions,
configure and test the [backup, restore, and disaster-recovery runbook](runbooks/backup-restore.md).
A database dump without its matching root-secret escrow is not a recoverable
Steward backup.

## Environment variable reference

| Variable | Purpose | Default | Validation / production rule |
| --- | --- | --- | --- |
| `PORT` | API listen port | `3200` | Must parse as a positive integer. |
| `STEWARD_BIND_HOST` | API bind address | `127.0.0.1` | Use `0.0.0.0` only behind a firewall/reverse proxy. Compose sets this to `0.0.0.0` inside the container. |
| `DATABASE_URL` | Restricted application PostgreSQL connection | none; PGLite selected when absent/forced in embedded paths | Production requires the non-owner `steward_app` login; never use a migrator, operator, superuser, or `BYPASSRLS` login. |
| `STEWARD_APP_DATABASE_ROLE` | Exact application database role | none | Required in production and verified at startup. |
| `STEWARD_PLATFORM_DATABASE_URL` | Restricted platform-authority connection | none | Required for destructive global platform operations; never reuse `DATABASE_URL`. |
| `STEWARD_PLATFORM_DATABASE_ROLE` | Exact platform database role | `steward_platform` | Must match the login on `STEWARD_PLATFORM_DATABASE_URL`. |
| `STEWARD_MIGRATION_DATABASE_URL` | Release-job migration connection | none | Keep out of the API environment; applies core/plugin migrations and activates RLS. |
| `STEWARD_MIGRATION_CONNECT_TIMEOUT_SECONDS` | Migrator connection deadline | `15` | Positive integer; applies to core and plugin migration clients. |
| `STEWARD_MIGRATION_LOCK_TIMEOUT_MS` | Migrator advisory-lock deadline | `60000` | Positive integer no greater than the overall deadline. |
| `STEWARD_MIGRATION_STATEMENT_TIMEOUT_MS` | Per-statement migration deadline | `300000` | Positive integer no greater than the overall deadline. |
| `STEWARD_MIGRATION_OVERALL_TIMEOUT_MS` | Complete core or plugin migration deadline | `600000` | Positive integer; timed-out clients are terminated instead of serving indefinitely. |
| `STEWARD_OPERATOR_DATABASE_URL` | Bootstrap operator connection | none | Keep out of the API environment; requires provider-superuser-equivalent authority. |
| `STEWARD_DB_MODE` | Force database backend | auto | Set to `pglite` to force PGLite. |
| `STEWARD_PGLITE_PATH` | PGLite persistence directory | `~/.steward/data` | Used only by PGLite. |
| `STEWARD_PGLITE_MEMORY` | Use in-memory PGLite | `false` | Set exactly `true`; data is discarded on restart. |
| `STEWARD_MASTER_PASSWORD` | Root secret for vault encryption and JWT fallback | none | Required by normal API startup; production throws without it. Use a long random value and keep it stable. |
| `STEWARD_KDF_SALT` | Deployment salt for scrypt master-key derivation | legacy built-in salt outside production | Required in production; must be valid hex encoding at least 16 bytes (32 hex characters). Back it up with the encrypted vault data. |
| `STEWARD_JWT_SECRET` | Canonical JWT signing/verification secret used by API, proxy, auth routes, user sessions, agent-scoped tokens | falls back to `STEWARD_SESSION_SECRET` (deprecated) then `STEWARD_MASTER_PASSWORD` in embedded/dev mode | Required in production; must be ≥32 characters. Set separately from master password. |
| `STEWARD_SESSION_SECRET` | Deprecated. Backward-compatibility fallback for `STEWARD_JWT_SECRET` | none | Deployments should rename to `STEWARD_JWT_SECRET`. Will be removed in a future release. |
| `AGENT_TOKEN_EXPIRY` | Expiry for agent-scoped JWTs | API context: `30d`; `.env.example`/Compose set `24h` | Must be accepted by `jose` `setExpirationTime`, e.g. `24h`, `7d`. |
| `STEWARD_PLATFORM_KEYS` | Comma-separated platform operator keys for `/platform/*` | none | Required to use platform routes. Each request sends one key in `X-Steward-Platform-Key`. |
| `STEWARD_DEFAULT_TENANT_KEY` | API key hash/plain value field for the default tenant bootstrap path | empty string | Only useful for single/default tenant setups. Platform-created tenants return generated API keys. |
| `STEWARD_DEFAULT_TENANT_ID` | Tenant used by auth routes when a request supplies neither `X-Steward-Tenant` nor a body `tenantId` | `default` | The tenant must already exist. Workers resolve this from the active request binding, so configure it per deployment/environment. |
| `RPC_URL` | Default EVM RPC URL | `https://sepolia.base.org` in API/vault code; Compose sets Base mainnet | Must be reachable for balance/broadcast operations. |
| `STEWARD_EVM_RPC_URL_<chainId>` | Explicit EVM RPC endpoint for one chain id | none | Wins over the built-in public default and `RPC_URL` for that chain. Must be `https://` for chains in `STEWARD_REQUIRE_EXPLICIT_RPC_CHAIN_IDS`. Values usually carry a provider key: never logged and redacted from API errors. |
| `STEWARD_REQUIRE_EXPLICIT_RPC_CHAIN_IDS` | Comma list of EVM chain ids (or `*`) that require an explicit endpoint | empty | Listed chains never fall back to a public endpoint or `RPC_URL`. Sign, approve and RPC passthrough fail closed with 503 before any key is decrypted or approval claimed. A malformed value is treated as `*`. Recommended in production. |
| `STEWARD_USER_WALLET_MAX_TX_PER_HOUR` | Default user-wallet rate limit per hour | `10` | Positive integer; invalid values fall back to the default with a warning. Applies to newly provisioned wallets; re-apply to existing wallets with `bun packages/vault/scripts/reapply-user-wallet-ratelimit.ts --tenants <id>[,<id>] [--apply]` (dry-run by default). |
| `STEWARD_USER_WALLET_MAX_TX_PER_DAY` | Default user-wallet rate limit per day | `50` | Same rules as `STEWARD_USER_WALLET_MAX_TX_PER_HOUR`. |
| `CHAIN_ID` | Default EVM chain id | `84532` in auth/platform context, `8453` in some vault routes; Compose sets `8453` | Must parse as an integer. Prefer setting explicitly. |
| `STEWARD_NATIVE_PRICE_FALLBACK_USD` | Conservative USD price per native EVM token when the price oracle is unavailable during spend recording | `10000` | Must be a positive finite number. Workers resolve it from the active request binding. |
| `STEWARD_PLUGINS` | Comma-separated optional API plugins | none | Add `wxmr` to enable the Monero-on-Solana bridge provider, for example `wxmr` or `trading,wxmr`. Unknown names fail startup. |
| `WXMR_SOLANA_RPC_URL` | Solana mainnet RPC used to verify the wxmr bridge's global and connected-wallet withdrawal fees | `SOLANA_RPC_URL`, then Solana's public mainnet endpoint | Optional; use a reliable operator-controlled HTTPS RPC in production. Plain HTTP is accepted only on loopback. Only used when the `wxmr` plugin is enabled. |
| `REDIS_URL` | Redis for the production global limiter, token/challenge stores, proxy and adapter spend tracking/cache | none | Required for production global request limiting unless a guaranteed single-instance Bun deployment uses the explicit acknowledgement below. Production adapter daily-cap checks deny without available Redis. API auth stores may use Postgres; the production proxy has its own fail-closed/soft-fail contract. |
| `STEWARD_ACKNOWLEDGE_SINGLE_INSTANCE_GLOBAL_RATE_LIMIT` | Explicit single-instance acknowledgement for restart-resetting global request limits | none | Exact `true` permits production Bun to use bounded process memory when Redis is absent. Never enable for multi-replica deployments; Workers ignore it. |
| `STEWARD_ADAPTER_PER_OP_CAP_USD` | Per-operation USD cap for unsigned adapter swap/earn/bridge intents | `10000` | Must be a positive finite number. |
| `STEWARD_ADAPTER_DAILY_CAP_USD` | Rolling daily potential-spend cap for unsigned adapter swap/earn/bridge issuance | `50000` | Production atomically reserves each canonical request by `Idempotency-Key` in durable Redis before returning an artifact and denies when Redis is absent or down; explicit development/test posture remains permissive without Redis. |
| `STEWARD_ALLOW_MEMORY_AUTH_STORES` | Explicit single-instance acknowledgement for restart-unsafe auth state | none | Never recommended for multi-instance production. Exact `true` is required before production/Workers may use memory-backed challenge, token, nonce, MFA, or import-session state. |
| `STEWARD_ALLOW_MEMORY_TRADING_IDEMPOTENCY` | Explicit single-instance acknowledgement for restart-unsafe trading idempotency | none | Never enable for multi-instance production. Exact `true` is required when production has no Redis-backed atomic claims. |
| `STEWARD_ALLOW_MEMORY_TRADING_RATE_LIMITS` | Explicit single-instance acknowledgement for process-local trading order and operator-transfer limits | none | Never enable for multi-instance production. Without Redis, production trading submissions and operator transfers fail closed unless exact `true` is set. |
| `RESEND_API_KEY` | Email magic-link delivery | none | If absent, email auth logs/dev-returns tokens instead of sending mail. |
| `EMAIL_FROM` | Magic-link sender | `login@localhost` in `.env.example`/Compose; no hosted fallback | Required in production when `RESEND_API_KEY` is set (startup fails without it). Must be accepted by your mail provider. Development defaults to `login@localhost`. |
| `APP_URL` | Public base URL for auth links/callbacks, SAML SP URLs, and the default SIWE domain | `http://localhost:3200` in `.env.example`/Compose; development derives `http://localhost:<PORT>` | Required in production: an `https` URL (plain `http` only for loopback). Startup fails when it is missing or invalid; there is no hosted-domain fallback. |
| `EMAIL_AUTH_REDIRECT_BASE_URL` | Origin that `GET /auth/callback/email` redirects to (`<origin>/login#code=...`) | the `APP_URL` origin | Optional. The one-time exchange code stays on your own origin unless you set this to another origin you control. Must be a bare origin; `https` in production. |
| `PASSKEY_RP_NAME` | WebAuthn relying-party display name | `Steward` | Browser-visible string. |
| `PASSKEY_RP_ID` | WebAuthn relying-party domain | `localhost` in `.env.example`/Compose; development derives the `APP_URL` host | Required in production. Must equal the `PASSKEY_ORIGIN` host or a parent domain of it; startup fails otherwise. |
| `PASSKEY_ORIGIN` | Expected WebAuthn origin | `http://localhost:3200` in `.env.example`/Compose; development derives the `APP_URL` origin | Required in production. Must be a bare origin matching the browser origin. |
| `PASSKEY_ALLOWED_ORIGINS` | Additional comma-separated passkey origins | falls back to `PASSKEY_ORIGIN` | Must contain exact origins. |
| `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` | Google OAuth | none | Required only for Google OAuth. |
| `DISCORD_CLIENT_ID` / `DISCORD_CLIENT_SECRET` | Discord OAuth | none | Required only for Discord OAuth. |
| `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET` | GitHub OAuth | none | Present in `.env.example`; only useful where corresponding routes are enabled. |
| `TWITTER_CLIENT_ID` / `TWITTER_CLIENT_SECRET` | Twitter/X OAuth | none | Required only for Twitter/X OAuth. |
| `X_CLIENT_ID` / `X_CLIENT_SECRET` | Provider-account X OAuth connect and lifecycle recovery | none | Required together on the API when governed X accounts are enabled. These are distinct from the human sign-in credentials above. |
| `SIWE_ALLOWED_DOMAINS` | Optional SIWE domain allowlist | none | Comma-separated domains; when set, SIWE messages must match. |
| `STEWARD_PROXY_PORT` | Proxy listen port | `8080` | Must parse as an integer. Compose exposes `127.0.0.1:8080` by default. |
| `NEXT_PUBLIC_STEWARD_API_URL` | Browser-facing API URL for the Next.js web app | `http://localhost:3200` | Used by `web/`, not the API process. |
| `NEXT_PUBLIC_WC_PROJECT_ID` | WalletConnect project id for the web app | none | Used by `web/`. |
| `STEWARD_PROXY_URL` | Proxy URL used by API invoke paths and web/server-side app code | `http://steward-proxy:8080` in root Compose (`http://localhost:8080` for host-side clients) | Use the compose-internal URL inside containers and the published URL outside containers. |
| `STEWARD_PROXY_REQUEST_SIGNING_SECRET` / `_SECRETS` | HMAC root used by API invoke paths/clients to sign proxy requests and by the proxy to verify them | none | Required for the full API+proxy Compose stack; generate a value distinct from JWT/audit/master secrets. Use plural `_SECRETS` for rotation where supported. |
| `STEWARD_AGENT_TOKEN` | Agent token for web/server-side routes | none | Required only by app paths that call Steward as an agent. |
| `SKIP_MIGRATIONS` | Disable API startup migrations | false | Required as `true` or `1` for production Postgres after the release gate completes. |
| `STEWARD_MONERO_WALLET_RPC_URL` | monero-wallet-rpc sidecar endpoint | none | Empty disables Monero: every Monero endpoint fails closed with 503. In Compose use `http://monero-wallet-rpc:18083/json_rpc`. |
| `MONERO_WALLET_RPC_PASSWORD` | Password for the sidecar's `--rpc-login` (username `steward`) | none | Required when the `monero` Compose profile is enabled; Compose mounts it into the sidecar as a secret and derives `STEWARD_MONERO_WALLET_RPC_LOGIN` from it. |
| `STEWARD_MONERO_DAEMON_URL` | Explicit Monero daemon URL used for chain height at wallet creation | — (required when Monero is enabled) | Use HTTPS for remote daemons. Prefer a daemon you operate; a third-party node can correlate your IP with wallet activity. |
| `MONERO_DAEMON_ADDRESS` | Explicit daemon `host:port` the sidecar syncs wallets against | — (required when Monero is enabled) | Keep consistent with `STEWARD_MONERO_DAEMON_URL`. Prefer a daemon you operate or an appropriately protected private-network endpoint. |
| `STEWARD_MONERO_NETWORK` | Monero network of the sidecar | `mainnet` | `mainnet` or `stagenet`; must match the sidecar's flags (add `--stagenet` there for stagenet). |
| `STEWARD_MAX_MONERO_FEE_PICONERO` | Fee ceiling for Monero transfers | `100000000000` (0.1 XMR) | Transfers whose network fee exceeds this are rejected before relay. |

### Monero support (optional)

Monero runs as an opt-in Compose profile: the official `monero-wallet-rpc`
(wallet2) container connects to an explicitly configured daemon with
`--untrusted-daemon`, so there is no local `monerod` and no blockchain
storage. The vault generates keys in-process, stores them AAD-encrypted in
Postgres (canonical), and rehydrates sidecar wallet files on demand — new
wallets record the chain height as their restore height, so wallet scanning
stays incremental. USD-denominated policy rules fail closed for Monero (no
XMR price source); use piconero-denominated limits. Enable with:

```bash
# .env: set MONERO_WALLET_RPC_PASSWORD,
#        STEWARD_MONERO_WALLET_RPC_URL=http://monero-wallet-rpc:18083/json_rpc,
#        MONERO_DAEMON_ADDRESS=<trusted-tls-daemon-host>:18089, and
#        STEWARD_MONERO_DAEMON_URL=https://<trusted-tls-daemon-host>:18089
COMPOSE_PROFILES=monero docker compose up -d
```

Monero is unavailable on the Cloudflare Workers deployment target (no
sidecar there); the API fails closed with 503 for Monero endpoints.

## Migration behavior

Production PostgreSQL API processes set `SKIP_MIGRATIONS=true`. Before rollout,
a separate job with the same plugin selection runs:

```bash
DATABASE_URL="$STEWARD_MIGRATION_DATABASE_URL" bun run --cwd packages/api migrate
```

It applies the core journal and all enabled-plugin journals. The
provider-superuser-equivalent operator then runs `rls-bootstrap.sql`, followed
by `rls-activate.sql` through the direct migration login. Neither privileged URL
may be present in the API environment. The `STEWARD_MIGRATION_*_TIMEOUT_*`
settings bound connection establishment, advisory-lock acquisition, individual
statements, and each complete migration attempt.

- Development PostgreSQL may retain startup migrations with a suitably privileged local login.
- PGLite mode does not run the Postgres migrator in `index.ts`. Instead, `packages/db/src/pglite.ts` replays `.sql` files from `packages/db/drizzle` in lexicographic order and tracks applied files in `__steward_migrations`.
- If a PostgreSQL migration fails at startup, the API exits instead of serving with a partially migrated schema.

## Upgrades

For Compose deployments:

```bash
docker compose pull
docker compose up -d
curl http://127.0.0.1:3200/ready
```

If you build locally instead of pulling an image:

```bash
git pull
docker compose build
docker compose up -d
```

Back up Postgres, complete the migration/bootstrap/activation release gate, and
only then roll out the production API. Do not rely on production API startup to migrate.
