# Session revocation design

Steward uses a hybrid session invalidation model:

- **User sessions:** access tokens are short-lived (15 minutes) and refresh tokens keep the existing 30-day rotation flow. Logout also records the current access token JTI in a revocation store until its natural expiry, but the short TTL is the primary risk reducer for ordinary user sessions.
- **Agent tokens:** agent tokens are higher-value and keep their existing default 30-day TTL for compatibility. They therefore use server-side revocation for true invalidation: each JWT carries a unique `jti`, and platform operators can set an agent-wide revocation line so all tokens issued before it fail verification.

Production API and proxy processes require reachable shared Redis at startup, even on a single instance. Configure `REDIS_URL` (TLS outside local development) or `REDIS_DRIVER=upstash` with `KV_REST_API_URL` and `KV_REST_API_TOKEN`. Workers always use the current request's durable Redis binding. The global limiter acknowledgement and proxy soft-fail flags do not waive this requirement. Use the same authoritative dataset across replicas, enable persistence and prevent eviction of live markers. Application restarts do not recover markers lost by Redis itself.

Checks and revokes fail closed with HTTP 503 (`REVOCATION_UNAVAILABLE`) on store errors. In-memory revocation is only available without a configured backend in `NODE_ENV=test` or `development`, or local embedded PGlite with `NODE_ENV` unset. It does not survive restart. Unknown environments require Redis. Database-authoritative deletions remain committed; tenant deletion jobs only record completion after every marker succeeds and retry outstanding work on subsequent sweeps.

Redis keys:

- `revoked:<jti>` — set until the revoked token's `exp`.
- `revoked-agent:<agentId>:<issuedBefore>` — marker for an agent token revocation event.
- `revoked-agent:<agentId>:issued-before` — latest cutoff used during verification.

- `revoked-user:<userId>:issued-before` and `revoked-user:<userId>:<issuedBefore>` store the equivalent user cutoff and event.
