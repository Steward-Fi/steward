# Institutional self-hosting

This runbook is for organizations that run Steward inside their own trust
boundary and integrate it with their own server-side applications: a
regulated platform, an internal treasury tool, or any service that must accept
Steward-issued identity tokens without delegating authorization decisions to a
third party.

The deployment pack lives in `deploy/institutional/`:

- `docker-compose.institutional.yml`: PostgreSQL 16 with forced row-level
  security, ACL-protected Redis, the full out-of-band migration and RLS
  activation chain, and the Steward API in a non-root, read-only,
  capability-free container.
- `.env.institutional.example`: every variable the stack needs, with no
  default secrets.

It builds on, and does not replace, these runbooks:

- [`backup-restore.md`](./backup-restore.md): full recovery set, restore order,
  in-flight reconciliation.
- [`key-rotation.md`](./key-rotation.md): capability matrix for every root
  secret.
- [`immutable-releases.md`](./immutable-releases.md): pinning image digests.
- [`../security/database-rls-rollout.mdx`](../security/database-rls-rollout.mdx):
  the RLS design and its activation gates.
- [`../security/custody-posture.md`](../security/custody-posture.md): local
  versus KMS/HSM custody.

## 1. Invariants

An institutional deployment holds all of these at all times. `steward doctor
--institutional` checks the configuration-level ones and exits non-zero on
any violation.

| Invariant | Doctor check |
| --- | --- |
| `NODE_ENV=production`, no dev/embedded overrides | `institutional:node-env`, `institutional:no-dev-overrides` |
| Postgres only, never PGlite or in-memory auth/trading stores | `institutional:postgres`, `institutional:no-pglite`, `institutional:no-memory-stores` |
| Master key is long, high-entropy, not a placeholder, not reused | `institutional:master-key-strength`, `institutional:master-key-distinct` |
| JWT secret is strong | `institutional:jwt-secret-strength` |
| Browser origins are explicit https origins, never `*` | `institutional:explicit-origins` |
| Exact JWT issuer, single audience, pinned `HS256` or `RS256` | `institutional:jwt-issuer`, `institutional:jwt-audience`, `institutional:jwt-algorithm` |
| Declared replica count; Redis-backed limits when more than one replica | `institutional:replica-count`, `institutional:distributed-rate-limit` |
| Shared token revocation store (Redis or Upstash) at every replica count; the single-instance acknowledgement covers rate limiting only | `institutional:token-revocation-store` |
| Explicit https chain RPC endpoints, no public shared fallback | `institutional:explicit-rpc`, `institutional:private-rpc` |
| Postgres transport is verified TLS or isolated and acknowledged | `institutional:database-tls` (warning) |

Doctor never prints secret values. Secret checks report presence, byte length,
and which rule failed.

Two invariants are operational and cannot be checked from configuration alone:
forced RLS must actually be active (section 3.3) and backups must be encrypted
and restorable (section 6).

## 2. Pre-flight

```bash
bun install --frozen-lockfile
install -m 0600 deploy/institutional/.env.institutional.example deploy/institutional/.env
$EDITOR deploy/institutional/.env     # fill from your secret manager

# Static gate: no network, safe to run in CI before any deploy.
bun run packages/cli/src/index.ts doctor --institutional --env deploy/institutional/.env
bun run packages/cli/src/index.ts doctor --institutional --json --env deploy/institutional/.env \
  > preflight.json   # attach to the change record
```

Rules for filling the env file:

- Generate every secret with a CSPRNG (`openssl rand -hex 32` or
  `openssl rand -base64 48`). Use hex for database and Redis passwords because
  they are embedded in URLs.
- Never reuse a value across two variables, two environments, or two
  deployments.
- `STEWARD_IMAGE` must be an immutable digest (`registry/steward@sha256:...`).
- Set `STEWARD_REPLICA_COUNT` to the number of API replicas you will actually
  run. Doctor treats an undeclared count as multi-replica.
- Set `STEWARD_INSTITUTIONAL_REJECT_PUBLIC_RPC=true` (the template default) so
  a public shared RPC is a hard failure instead of a warning.

Then start the stack and run the live gate:

```bash
docker compose --env-file deploy/institutional/.env \
  -f deploy/institutional/docker-compose.institutional.yml up -d
docker compose --env-file deploy/institutional/.env \
  -f deploy/institutional/docker-compose.institutional.yml ps

# Static + live probes (/health, /ready, migrations, Redis, clocks, audit).
# --strict needs an owner/admin bearer session with recent MFA.
STEWARD_API_URL=https://steward.example.internal \
  bun run packages/cli/src/index.ts doctor --institutional --strict \
  --env deploy/institutional/.env --token "$OWNER_SESSION_TOKEN"
```

Do not open ingress until both gates pass.

## 3. PostgreSQL with forced RLS

### 3.1 Role model

The compose chain creates four roles. Each URL in the env file uses exactly one
of them:

| Role | Used by | Purpose |
| --- | --- | --- |
| `steward` (cluster superuser) | `STEWARD_ADMIN_DATABASE_URL` | Initial core migrations through 0112 and role bootstrap only |
| `steward_migrator` | `MIGRATION_DATABASE_URL` | All later schema changes and RLS activation |
| `steward_app` | `DATABASE_URL` | The running API. RLS subject, no `BYPASSRLS`, owns nothing |
| `steward_platform` | `STEWARD_PLATFORM_DATABASE_URL` | Fixed-shape cross-tenant bootstrap functions |

The admin and migrator URLs must never be given to the running API. The
compose file only passes them to one-shot jobs.

### 3.2 Activation order

The compose chain runs, in order and each only after the previous one exits 0:

1. `steward-core-migrate`: core migrations through 0112 as admin.
2. `steward-rls-bootstrap`: `scripts/postgres/rls-compose-bootstrap.sql`
   creates the roles and sets their passwords.
3. `steward-rls-prepare-0113`, `steward-core-migrate-0113`,
   `steward-rls-upgrade-pre`: the personal-lifecycle transition.
4. `steward-core-migrate-final`, `steward-plugin-migrate`: remaining core and
   plugin migrations as the restricted migrator.
5. `steward-rls-bootstrap-final`, `steward-rls-upgrade-final`: re-apply
   ownership and grants over any newly created objects.
6. `steward-rls-activate`: `scripts/postgres/rls-activate.sql` runs
   `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY` on every tenant
   table in one transaction.

The API starts with `SKIP_MIGRATIONS=true`. Production with RLS refuses inline
migrations, so a misconfigured API cannot migrate the schema itself.

For a managed Postgres instead of the bundled container, run the same SQL files
in the same order through your provider's superuser-equivalent operator role,
append `?sslmode=verify-full` to every URL, and remove
`STEWARD_ALLOW_INSECURE_DB`.

### 3.3 Verify RLS is forced

Run as the migrator after activation, and again after every restore:

```sql
-- Every tenant table must report both flags true. Any row here is a failure.
SELECT c.relname
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public'
  AND c.relkind = 'r'
  AND EXISTS (
    SELECT 1 FROM information_schema.columns col
    WHERE col.table_schema = 'public'
      AND col.table_name = c.relname
      AND col.column_name = 'tenant_id'
  )
  AND NOT (c.relrowsecurity AND c.relforcerowsecurity);

-- The runtime role must not bypass RLS or own tables.
SELECT rolname, rolsuper, rolbypassrls FROM pg_roles WHERE rolname = 'steward_app';
SELECT tablename FROM pg_tables WHERE schemaname = 'public' AND tableowner = 'steward_app';
```

Expected: the first query returns zero rows, `steward_app` has
`rolsuper = false` and `rolbypassrls = false`, and the last query returns zero
rows. `scripts/postgres/rls-policy-inventory.sql` produces the full policy
inventory for audit evidence.

Rollback (`scripts/postgres/rls-rollback.sql`) is an incident action only. It
returns enforcement to application predicates alone. Follow
`database-rls-rollout.mdx` and record the decision.

## 4. Server-side JWT verification with `@stwd/sdk`

Relying-party services should verify Steward tokens locally with the
fail-closed verifier in `@stwd/sdk`, not by decoding claims or calling an
introspection endpoint on every request.

### 4.1 Contract

`createStewardJwtVerifier` enforces:

- **One pinned algorithm.** `HS256` or `RS256`, fixed at construction. The token
  header `alg` must equal it exactly. `none`, algorithm confusion (an HS256
  token presented to an RS256 verifier), and every other algorithm are
  rejected with `unsupported_alg` before any key is used.
- **No header-supplied keys.** Tokens carrying `jwk`, `jku`, `x5u`, `x5c`, or
  `crit` are rejected.
- **Exact `iss` and `aud`.** String equality. A multi-valued `aud` is rejected
  unless `allowAudienceArray` is set.
- **`exp` required**, `nbf` and `iat` honored, clock skew bounded (default
  30 s, maximum 300 s).
- **Tenant required.** `tenant_id` (or Steward's native `tenantId`) must be
  present and non-empty; if both are present they must agree; if the verifier
  is pinned to a `tenantId` the claim must match it.
- **Fail-closed configuration.** Missing issuer, audience, or key material, an
  HS256 secret shorter than 32 bytes, or an insecure JWKS URL throws
  `config_invalid` at construction, so a misconfigured service fails at boot
  rather than accepting tokens.
- **Fail-closed JWKS.** A fetch error, non-2xx status, malformed document,
  private key material in the set, or an unknown `kid` rejects the token.
  Expired cache entries are never used as a fallback.

### 4.2 RS256 (recommended)

Steward publishes per-tenant discovery at
`<issuer>/tenants/<tenantId>/.well-known/openid-configuration` and keys at
`<issuer>/tenants/<tenantId>/.well-known/jwks.json`. Tenant identity tokens use
the issuer `<STEWARD_IDENTITY_JWT_ISSUER>/tenants/<tenantId>`.

```ts
import {
  createStewardJwtVerifier,
  extractBearerToken,
  StewardTokenVerificationError,
} from "@stwd/sdk";

const TENANT = process.env.STEWARD_TENANT_ID!;
const ISSUER = `${process.env.STEWARD_ISSUER_BASE}/tenants/${TENANT}`;

// Build once at boot. Throws config_invalid if anything is missing.
const verifier = createStewardJwtVerifier({
  algorithm: "RS256",
  issuer: ISSUER,
  audience: process.env.STEWARD_AUDIENCE!,
  tenantId: TENANT,
  jwksUrl: `${ISSUER}/.well-known/jwks.json`,
  clockSkewSeconds: 30,
});

export async function authenticate(req: Request) {
  const token = extractBearerToken(req.headers.get("authorization"));
  if (!token) return new Response("unauthorized", { status: 401 });
  try {
    const { tenantId, subject, claims } = await verifier.verify(token);
    return { tenantId, subject, claims };
  } catch (error) {
    if (error instanceof StewardTokenVerificationError) {
      // Log error.code (never the token). Every code means "deny".
      return new Response("unauthorized", { status: 401 });
    }
    throw error;
  }
}
```

`verifyResult(token)` returns `{ ok: false, code, message }` instead of
throwing, for frameworks that prefer result values.

### 4.3 HS256

Use HS256 only when the relying party is operated by the same team that holds
`STEWARD_JWT_SECRET`, since every holder of the secret can mint tokens.

```ts
const verifier = createStewardJwtVerifier({
  algorithm: "HS256",
  secret: process.env.STEWARD_JWT_SECRET!,  // >= 32 bytes, from your secret manager
  issuer: "steward",
  audience: "steward-api",
  tenantId: process.env.STEWARD_TENANT_ID!,
});
```

### 4.4 Rejection codes

Every code is a denial. Map all of them to `401` and log only the code.

`config_invalid`, `malformed_token`, `unsupported_alg`, `unsupported_header`,
`unknown_kid`, `jwks_unavailable`, `invalid_signature`, `invalid_issuer`,
`invalid_audience`, `token_expired`, `token_not_yet_valid`, `missing_claim`,
`invalid_claim`, `tenant_mismatch`.

## 5. Identity key rotation with overlapping JWKS

Steward signs identity tokens with one private key
(`STEWARD_IDENTITY_JWT_PRIVATE_KEY`, identified by `STEWARD_IDENTITY_JWT_KID`)
and publishes that key's public half. To rotate without rejecting valid
tokens, relying parties trust both the outgoing and incoming keys for one full
token lifetime. The verifier supports this by combining `jwksUrl` (the key
Steward currently publishes) with a pinned static `jwks` (the other key in the
overlap window). A `kid` that appears in both sets with different key material
fails closed.

Let `T` be the maximum identity token lifetime plus the configured clock skew.

1. **Generate the new key** in your secret manager:
   `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072`. Assign a new,
   unique `kid` (for example `2026-q2`). Derive its public JWK.
2. **Pre-publish to relying parties.** Add the new public JWK to every relying
   party's pinned `jwks` alongside the `jwksUrl`. Deploy them. They now accept
   both keys.
3. **Cut over Steward.** Replace `STEWARD_IDENTITY_JWT_PRIVATE_KEY` and
   `STEWARD_IDENTITY_JWT_KID` atomically on every replica and restart. Run
   `steward doctor --institutional`. New tokens carry the new `kid`; the JWKS
   endpoint now serves the new key.
4. **Swap the pin.** In each relying party, replace the pinned new key with the
   pinned old key, so tokens minted before the cutover keep verifying. Deploy.
5. **Wait `T`.** Every token signed by the old key has expired.
6. **Retire.** Remove the pinned old key from every relying party. Destroy the
   old private key according to your key-destruction policy and record it.

Relying parties that only use `jwksUrl` (no pinned keys) see a hard cutover at
step 3. During steps 3 to 5 they will reject still-valid old tokens, which is
safe (fail closed) but forces re-authentication. Use the pinned overlap above
for zero-downtime rotation.

Emergency rotation after a key compromise skips steps 2, 4, and 5: cut over,
remove the compromised key everywhere immediately, revoke refresh sessions,
and accept that every outstanding token is invalidated.

HS256 deployments have no keyring. Rotating `STEWARD_JWT_SECRET` is a
maintenance-window operation described in `key-rotation.md`
("JWT and session roots").

## 6. Encrypted backup and restore

`backup-restore.md` is the authoritative procedure. Institutional deployments
add these requirements:

1. **The recovery set is three things that move together:** the Postgres dump,
   a matched Redis snapshot (or a documented cold-start hold), and the root
   secret set identifier (master key, KDF salt, audit keys, execution-auth
   list, JWT secret, identity private key). Never restore one without the
   matching others.
2. **Dumps are plaintext.** They contain tenant data, audit events, and
   encrypted key blobs. Encrypt before the file leaves the host:

   ```bash
   compose="docker compose --env-file deploy/institutional/.env \
     -f deploy/institutional/docker-compose.institutional.yml"
   set_id="$(date -u +%Y%m%dT%H%M%SZ)"
   umask 077
   $compose stop steward-api
   $compose exec -T postgres pg_dump -U steward -d steward \
     --format=custom --compress=9 --no-owner \
     | age -r "$BACKUP_RECIPIENT_PUBLIC_KEY" \
     > "/secure/steward-backups/steward-$set_id.dump.age"
   # redis-cli >= 7 streams the RDB to stdout with `--rdb -`.
   $compose exec -T redis sh -c \
     'REDISCLI_AUTH="$REDIS_STEWARD_PASSWORD" redis-cli --user steward --rdb -' \
     | age -r "$BACKUP_RECIPIENT_PUBLIC_KEY" \
     > "/secure/steward-backups/redis-$set_id.rdb.age"
   $compose start steward-api
   sha256sum /secure/steward-backups/*-"$set_id".* \
     > "/secure/steward-backups/$set_id.sha256"
   ```

   Any authenticated encryption tool with an offline private key works (`age`,
   `gpg`, or your KMS envelope encryption). The decryption key must not live on
   the Steward host.
3. **Back up root secrets separately**, in your secret manager, tagged with the
   same `set_id`. Never put root secrets in the same archive as the dump.
4. **Restore** follows `backup-restore.md` "Restore order", decrypting into a
   0700 directory on the restore host. After `pg_restore`, re-run the RLS
   bootstrap and activation jobs (section 3.2, steps 5 and 6), then the
   verification queries in section 3.3, then `steward doctor --institutional
   --strict` before reopening ingress.
5. **Drill quarterly.** Restore into an isolated environment, verify audit
   chain integrity (`steward doctor --strict`), decrypt one disposable secret,
   sign with one test wallet, and record achieved RPO/RTO.

## 7. Master key rotation notes

`STEWARD_MASTER_PASSWORD` and `STEWARD_KDF_SALT` wrap every locally encrypted
key and credential. Rotation is an offline, all-or-nothing re-encryption
(`scripts/rotate-master-password.ts`), documented step by step in
`key-rotation.md` ("Master password and KDF rotation"). Institutional
deployments should also:

- Take and verify an encrypted backup (section 6) immediately before rotation,
  and tag it with the old secret set.
- Keep the old master/KDF pair, sealed, for as long as any backup encrypted
  under it is retained. A backup is useless without its matching pair.
- Run `steward doctor --institutional` after cutover. The master key check
  confirms the new value is long, high-entropy, and not reused as another
  secret.
- Prefer moving custody to an external KMS/HSM (`STEWARD_KMS_PROVIDER`) over
  repeated local-root rotation. KMS-held keys are not re-encrypted by the
  rotation script; follow the provider's rotation procedure.

## 8. Container hardening reference

The API and migration containers in the institutional compose file run with:

- `user: 1000:1000` (non-root), `read_only: true` root filesystem
- `cap_drop: [ALL]`, `no-new-privileges`
- a small `noexec,nosuid,nodev` tmpfs at `/tmp` for runtime scratch space
- `init: true`, memory and PID limits, rotated JSON logs
- the API published only on `127.0.0.1`; terminate TLS in your own reverse
  proxy or load balancer and set `STEWARD_TRUSTED_PROXY_HOPS` to match it

Postgres and Redis sit on an internal-only Docker network with no published
ports and no egress. Redis disables its default user and authenticates the API
as a dedicated ACL user with administrative commands removed.
