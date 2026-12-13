import { createHash, randomUUID } from "node:crypto";
import { and, eq, waitUntilRequestDatabaseTask, webhookConfigs, webhookDeliveries } from "@stwd/db";
import { redactedThrownDiagnostics, type WebhookEvent } from "@stwd/shared";
import {
  currentWebhookRuntimeAuthority,
  decryptWebhookSecret,
  encryptWebhookSecret,
  isEncryptedWebhookSecret,
  resolveWebhookSecretAuthority,
  WebhookDispatcher,
  type WebhookRuntimeAuthority,
} from "@stwd/webhooks";
import { db } from "./context";
import {
  acceptsConfiguredWebhookEvent,
  type ConfiguredWebhookEventType,
  type DispatchableWebhookEventType,
  toConfiguredWebhookEventType,
  webhookEventRegistry,
} from "./webhook-events";
import { redactWebhookSecrets } from "./webhook-redaction";
import { validateWebhookUrlResolved } from "./webhook-url";

const INLINE_DELIVERY_VISIBILITY_TIMEOUT_MS = 5 * 60 * 1000;

export { redactWebhookSecrets } from "./webhook-redaction";

export function dispatchWebhook(
  tenantId: string,
  agentId: string,
  type: DispatchableWebhookEventType,
  data: Record<string, unknown>,
): void {
  const webhookAuthority = currentWebhookRuntimeAuthority();
  const configuredType = toConfiguredWebhookEventType(type);
  // A plugin-declared event is not a core configured/alias type but is present
  // in the runtime
  // WebhookEventRegistry (core ∪ plugin-declared) because the plugin host merged
  // it in. We thread the raw plugin event name into the configured fan-out so a
  // tenant can subscribe to a plugin event specifically (events: ["plugin.evt"]).
  // The configured fan-out only ever matches a plugin event when it is
  // registry-valid AND a config explicitly lists it, so an arbitrary
  // unregistered string can never masquerade as a configured event.
  const isPluginEvent = configuredType === null && webhookEventRegistry.has(type);
  const redactedData = redactWebhookSecrets(data) as Record<string, unknown>;
  // `type` has passed the emission gate above (it is a configured/aliasable core
  // event OR a plugin event registered in the runtime registry). The widened
  // DispatchableWebhookEventType carries the `(string & {})` arm for plugin
  // events; cast to the WebhookEvent field type now that the name is validated.
  const eventType = (configuredType ?? type) as WebhookEvent["type"];
  const event: WebhookEvent = {
    type: eventType,
    tenantId,
    agentId,
    data: redactedData,
    timestamp: new Date(),
  };
  // Route callers intentionally do not await webhook delivery. In a Worker,
  // register that detached promise with the request-owned database lease so
  // its reads/writes finish before the WebSocket pool is closed. Bun keeps its
  // existing process-owned fire-and-forget behavior when no request lease is
  // active.
  void waitUntilRequestDatabaseTask(() =>
    dispatchConfiguredWebhooks(
      event,
      configuredType,
      isPluginEvent ? type : null,
      undefined,
      webhookAuthority,
    ).catch((error) => {
      console.error(
        "[webhooks] Failed to dispatch configured webhooks",
        redactedThrownDiagnostics(error),
      );
    }),
  );

  // SEC-101: the unverifiable tenant-route webhookUrl field is retired. The
  // former second fan-out through a bare URL both duplicate-delivered each
  // event and could only sign with a process-wide key. Persisted /webhooks
  // endpoints with receiver-known per-endpoint secrets are now the sole path.
}

/** Await durable delivery creation for recovery paths before acknowledging replay success. */
export async function dispatchWebhookDurably(
  tenantId: string,
  agentId: string,
  type: DispatchableWebhookEventType,
  data: Record<string, unknown>,
  idempotencyKey: string,
): Promise<void> {
  const webhookAuthority = currentWebhookRuntimeAuthority();
  const configuredType = toConfiguredWebhookEventType(type);
  const isPluginEvent = configuredType === null && webhookEventRegistry.has(type);
  await dispatchConfiguredWebhooks(
    {
      type: (configuredType ?? type) as WebhookEvent["type"],
      tenantId,
      agentId,
      data: redactWebhookSecrets(data) as Record<string, unknown>,
      timestamp: new Date(),
    },
    configuredType,
    isPluginEvent ? type : null,
    idempotencyKey,
    webhookAuthority,
  );
}

/**
 * Persist deterministic webhook deliveries through a caller-owned transaction
 * without performing network I/O. The persistent retry worker is the sole
 * sender for these rows, so an enclosing transaction rollback cannot emit an
 * externally visible event and a crash after commit remains recoverable.
 */
export async function enqueueWebhookDurablyWithinTx(
  tx: typeof db,
  tenantId: string,
  agentId: string,
  type: DispatchableWebhookEventType,
  data: Record<string, unknown>,
  idempotencyKey: string,
  options?: {
    predecessor?: { type: DispatchableWebhookEventType; idempotencyKey: string };
    /** Replay-tolerant outbox: a delivery whose deterministic id already
     * exists is left as it is instead of failing the caller's transaction. */
    idempotent?: boolean;
    /** When set, a config whose stored secret is permanently unusable (see
     * UnusableWebhookConfigError) is reported here and skipped, so one broken
     * endpoint cannot block another or the caller's own state change. The
     * check runs before any SQL for that config. Every other failure,
     * including every database error, still propagates and rolls back the
     * caller's transaction. */
    onConfigFailure?: (configId: string, error: UnusableWebhookConfigError) => void;
    /** Defaults to true: a legacy plaintext config secret is re-encrypted in
     * place with a compare-and-set on the config row. Pass false on a path
     * that must take no config row lock beyond the delivery FK key share; the
     * delivery snapshot is sealed either way. */
    upgradeLegacySecret?: boolean;
  },
): Promise<void> {
  const configuredType = toConfiguredWebhookEventType(type);
  const isPluginEvent = configuredType === null && webhookEventRegistry.has(type);
  const configs = await tx
    .select()
    .from(webhookConfigs)
    .where(and(eq(webhookConfigs.tenantId, tenantId), eq(webhookConfigs.enabled, true)));
  const timestamp = new Date();

  for (const config of configs) {
    if (!configMatches(config)) continue;
    let encryptedSecret: string;
    try {
      encryptedSecret = sealedDeliverySecret(config.secret);
    } catch (error) {
      if (!options?.onConfigFailure || !(error instanceof UnusableWebhookConfigError)) throw error;
      options.onConfigFailure(config.id, error);
      continue;
    }
    await persistConfiguredDelivery(tx, config, encryptedSecret);
  }

  function configMatches(config: typeof webhookConfigs.$inferSelect): boolean {
    return isPluginEvent
      ? config.events.length === 0 || config.events.includes(type)
      : configuredType
        ? acceptsConfiguredWebhookEvent(config.events, configuredType)
        : config.events.length === 0;
  }

  async function persistConfiguredDelivery(
    tx: typeof db,
    config: typeof webhookConfigs.$inferSelect,
    encryptedSecret: string,
  ): Promise<void> {
    if (encryptedSecret !== config.secret && options?.upgradeLegacySecret !== false) {
      await tx
        .update(webhookConfigs)
        .set({ secret: encryptedSecret, updatedAt: new Date() })
        .where(and(eq(webhookConfigs.id, config.id), eq(webhookConfigs.secret, config.secret)));
    }

    const eventType = (configuredType ?? type) as WebhookEvent["type"];
    const deliveryId = deterministicDeliveryId(config.id, eventType, idempotencyKey);
    const predecessorConfiguredType = options?.predecessor
      ? toConfiguredWebhookEventType(options.predecessor.type)
      : null;
    const predecessorType = options?.predecessor
      ? (predecessorConfiguredType ?? options.predecessor.type)
      : null;
    const configReceivesPredecessor = options?.predecessor
      ? predecessorConfiguredType
        ? acceptsConfiguredWebhookEvent(config.events, predecessorConfiguredType)
        : config.events.length === 0 || config.events.includes(options.predecessor.type)
      : false;
    const predecessorDeliveryId =
      options?.predecessor && configReceivesPredecessor
        ? deterministicDeliveryId(
            config.id,
            predecessorType as string,
            options.predecessor.idempotencyKey,
          )
        : null;
    const signedAt = Math.floor(timestamp.getTime() / 1000);
    const event = {
      type: eventType,
      tenantId,
      agentId,
      data: redactWebhookSecrets(data) as Record<string, unknown>,
      timestamp,
      deliveryId,
      webhookConfigId: config.id,
      signedAt,
    };
    const insert = tx.insert(webhookDeliveries).values({
      id: deliveryId,
      tenantId,
      webhookConfigId: config.id,
      agentId,
      eventType,
      predecessorDeliveryId,
      payload: event as unknown as Record<string, unknown>,
      url: config.url,
      secret: encryptedSecret,
      events: config.events,
      status: "pending",
      attempts: 0,
      maxAttempts: config.maxRetries + 1,
      nextRetryAt: new Date(),
    });
    // The deterministic id is the primary key, so a replayed intent conflicts
    // on it and keeps the first row (and its delivery state) unchanged.
    if (options?.idempotent) {
      await insert.onConflictDoNothing({ target: webhookDeliveries.id });
    } else {
      await insert;
    }
  }
}

/**
 * A webhook config that can never produce a delivery as stored: its sealed
 * secret envelope is malformed or fails authenticated decryption under the
 * resolved webhook key. This is the ONLY failure an outbox caller may skip.
 * A missing or invalid encryption key (an operator fault that affects every
 * config) and every database error are not this error and must propagate.
 */
export class UnusableWebhookConfigError extends Error {
  constructor(cause: unknown) {
    super("Webhook config secret is malformed or undecryptable", { cause });
    this.name = "UnusableWebhookConfigError";
  }
}

/** The sealed secret a delivery snapshot stores, computed without SQL. */
function sealedDeliverySecret(secret: string): string {
  // Resolve the key first and outside the classification below: a missing or
  // invalid key is a deployment fault, never a per-config skip.
  resolveWebhookSecretAuthority();
  if (!isEncryptedWebhookSecret(secret)) return encryptWebhookSecret(secret);
  try {
    decryptWebhookSecret(secret);
  } catch (error) {
    throw new UnusableWebhookConfigError(error);
  }
  return secret;
}

export async function dispatchTestWebhook(config: {
  id: string;
  tenantId: string;
  url: string;
  secret: string;
  events: string[];
  actorId?: string | null;
}): Promise<typeof webhookDeliveries.$inferSelect> {
  const webhookAuthority = currentWebhookRuntimeAuthority();
  const event: WebhookEvent = {
    type: "webhook.test",
    tenantId: config.tenantId,
    agentId: "dashboard",
    data: {
      test: true,
      webhookConfigId: config.id,
      actorId: config.actorId ?? null,
    },
    timestamp: new Date(),
  };

  return dispatchConfiguredWebhook(
    event,
    {
      ...config,
      maxRetries: 0,
      retryBackoffMs: 0,
      visibilityTimeoutMs: 0,
    },
    webhookAuthority,
  );
}

export async function dispatchReplayWebhook(config: {
  id: string;
  tenantId: string;
  url: string;
  secret: string;
  events: string[];
  maxRetries: number;
  retryBackoffMs: number;
  replayedFromDeliveryId: string;
  originalPayload: Record<string, unknown>;
  originalEventType: string;
  originalAgentId?: string | null;
  originalCreatedAt: Date | string;
}): Promise<typeof webhookDeliveries.$inferSelect> {
  const webhookAuthority = currentWebhookRuntimeAuthority();
  const originalTimestamp =
    typeof config.originalPayload.timestamp === "string" ||
    config.originalPayload.timestamp instanceof Date
      ? new Date(config.originalPayload.timestamp)
      : new Date(config.originalCreatedAt);
  const event: WebhookEvent = {
    type: config.originalEventType as WebhookEvent["type"],
    tenantId: config.tenantId,
    agentId:
      typeof config.originalPayload.agentId === "string"
        ? config.originalPayload.agentId
        : (config.originalAgentId ?? undefined),
    data:
      config.originalPayload.data && typeof config.originalPayload.data === "object"
        ? (redactWebhookSecrets(config.originalPayload.data) as Record<string, unknown>)
        : {},
    timestamp: Number.isNaN(originalTimestamp.getTime())
      ? new Date(config.originalCreatedAt)
      : originalTimestamp,
  };

  return dispatchConfiguredWebhook(
    event,
    {
      ...config,
      replayedFromDeliveryId: config.replayedFromDeliveryId,
    },
    webhookAuthority,
  );
}

async function dispatchConfiguredWebhooks(
  event: WebhookEvent,
  configuredType: ConfiguredWebhookEventType | null,
  pluginEventType: string | null = null,
  idempotencyKey?: string,
  webhookAuthority: WebhookRuntimeAuthority = currentWebhookRuntimeAuthority(),
): Promise<void> {
  const configs = await db
    .select()
    .from(webhookConfigs)
    .where(and(eq(webhookConfigs.tenantId, event.tenantId), eq(webhookConfigs.enabled, true)));

  await Promise.all(
    configs
      .filter((config) => {
        // Plugin-declared event (registry-valid, not a core configured type): a
        // config matches when it explicitly lists the event OR is a catch-all
        // (no events filter). It can never match by being a core configured type.
        if (pluginEventType) {
          return config.events.length === 0 || config.events.includes(pluginEventType);
        }
        return configuredType
          ? acceptsConfiguredWebhookEvent(config.events, configuredType)
          : config.events.length === 0;
      })
      .map((config) =>
        dispatchConfiguredWebhook(
          event,
          {
            id: config.id,
            url: config.url,
            secret: config.secret,
            events: config.events,
            maxRetries: config.maxRetries,
            retryBackoffMs: config.retryBackoffMs,
            idempotencyKey,
          },
          webhookAuthority,
        ),
      ),
  );
}

async function dispatchConfiguredWebhook(
  event: WebhookEvent,
  config: {
    id: string;
    url: string;
    secret: string;
    events: string[];
    maxRetries: number;
    retryBackoffMs: number;
    visibilityTimeoutMs?: number;
    replayedFromDeliveryId?: string | null;
    idempotencyKey?: string;
  },
  webhookAuthority: WebhookRuntimeAuthority = currentWebhookRuntimeAuthority(),
): Promise<typeof webhookDeliveries.$inferSelect> {
  const signingSecret = decryptWebhookSecret(config.secret);
  // Plaintext compatibility rows are upgraded lazily with a compare-and-set.
  // This avoids requiring the encryption key during migrations or racing
  // concurrently booting replicas; delivery rows snapshot only ciphertext.
  // A dormant compatibility row remains plaintext until delivery or rotation.
  const encryptedSecret = isEncryptedWebhookSecret(config.secret)
    ? config.secret
    : encryptWebhookSecret(signingSecret);
  if (encryptedSecret !== config.secret) {
    await db
      .update(webhookConfigs)
      .set({ secret: encryptedSecret, updatedAt: new Date() })
      .where(and(eq(webhookConfigs.id, config.id), eq(webhookConfigs.secret, config.secret)));
  }
  const deliveryId = config.idempotencyKey
    ? deterministicDeliveryId(config.id, event.type, config.idempotencyKey)
    : randomUUID();
  const claimToken = randomUUID();
  const signedAt = Math.floor(Date.now() / 1000);
  const eventWithDelivery: WebhookEvent & {
    deliveryId: string;
    webhookConfigId: string;
    signedAt: number;
  } = {
    ...event,
    deliveryId,
    webhookConfigId: config.id,
    signedAt,
    ...(config.replayedFromDeliveryId
      ? { replayedFromDeliveryId: config.replayedFromDeliveryId }
      : {}),
  };
  const deliveryInsert = db.insert(webhookDeliveries).values({
    id: deliveryId,
    tenantId: event.tenantId,
    webhookConfigId: config.id,
    agentId: event.agentId,
    eventType: event.type,
    replayedFromDeliveryId: config.replayedFromDeliveryId ?? null,
    payload: eventWithDelivery as unknown as Record<string, unknown>,
    url: config.url,
    secret: encryptedSecret,
    events: config.events,
    status: "processing",
    claimToken,
    attempts: 0,
    maxAttempts: config.maxRetries + 1,
    nextRetryAt:
      config.visibilityTimeoutMs === 0
        ? null
        : new Date(
            Date.now() + (config.visibilityTimeoutMs ?? INLINE_DELIVERY_VISIBILITY_TIMEOUT_MS),
          ),
  });
  const [delivery] = config.idempotencyKey
    ? await deliveryInsert.onConflictDoNothing().returning()
    : await deliveryInsert.returning();

  if (!delivery) {
    const [existing] = await db
      .select()
      .from(webhookDeliveries)
      .where(eq(webhookDeliveries.id, deliveryId))
      .limit(1);
    if (existing) return existing;
    throw new Error("Failed to create webhook delivery record");
  }

  // SEC-017: re-validate the destination at delivery time with FRESH DNS
  // answers — registration-time validation cannot see DNS rebinding (public A
  // record at config time, private at fetch time). Fail closed: no fetch.
  const deliveryUrlError = await validateWebhookUrlResolved(
    config.url,
    undefined,
    webhookAuthority,
  );
  if (deliveryUrlError) {
    const [rejected] = await db
      .update(webhookDeliveries)
      .set({
        status: "failed",
        attempts: 0,
        lastError: `delivery blocked: ${deliveryUrlError}`,
        payload: eventWithDelivery as unknown as Record<string, unknown>,
        claimToken: null,
      })
      .where(
        and(
          eq(webhookDeliveries.id, delivery.id),
          eq(webhookDeliveries.status, "processing"),
          eq(webhookDeliveries.claimToken, claimToken),
        ),
      )
      .returning();
    if (rejected) return rejected;
    const [current] = await db
      .select()
      .from(webhookDeliveries)
      .where(eq(webhookDeliveries.id, delivery.id))
      .limit(1);
    return current ?? delivery;
  }

  const dispatcher = new WebhookDispatcher({
    maxRetries: 0,
    retryDelayMs: 0,
    allowPrivateNetwork: webhookAuthority.allowPrivateNetwork,
    allowInsecureHttp: webhookAuthority.allowInsecureHttp,
  });
  const result = await dispatcher.dispatch(eventWithDelivery, { ...config, secret: signingSecret });
  const retryable = !result.success && config.maxRetries > 0;

  const [updated] = await db
    .update(webhookDeliveries)
    .set({
      status: result.success ? "delivered" : retryable ? "pending" : "failed",
      attempts: result.attempts,
      deliveredAt: result.deliveredAt ?? null,
      lastError: result.error ?? null,
      nextRetryAt: retryable ? new Date(Date.now() + config.retryBackoffMs) : null,
      payload: eventWithDelivery as unknown as Record<string, unknown>,
      claimToken: null,
    })
    .where(
      and(
        eq(webhookDeliveries.id, delivery.id),
        eq(webhookDeliveries.status, "processing"),
        eq(webhookDeliveries.claimToken, claimToken),
      ),
    )
    .returning();

  if (updated) return updated;
  const [current] = await db
    .select()
    .from(webhookDeliveries)
    .where(eq(webhookDeliveries.id, delivery.id))
    .limit(1);
  return current ?? delivery;
}

function deterministicDeliveryId(configId: string, eventType: string, key: string): string {
  const hex = createHash("sha256").update(`${configId}\0${eventType}\0${key}`).digest("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-4${hex.slice(13, 16)}-8${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
}
