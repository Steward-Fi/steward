import { createHash, randomUUID } from "node:crypto";
import {
  and,
  currentTenantTransactionScope,
  deferUntilTenantTransactionsEnd,
  eq,
  inArray,
  isNotNull,
  sql,
  waitUntilRequestDatabaseTask,
  webhookConfigs,
  webhookDeliveries,
} from "@stwd/db";
import { redactedThrownDiagnostics, type WebhookEvent } from "@stwd/shared";
import {
  currentWebhookRuntimeAuthority,
  decryptWebhookSecret,
  encryptWebhookSecret,
  isEncryptedWebhookSecret,
  resolveWebhookSecretAuthority,
  WebhookDispatcher,
  type WebhookRuntimeAuthority,
  WebhookSecretAuthenticationError,
  WebhookSecretFormatError,
} from "@stwd/webhooks";
import { db } from "./context";
import { runInternalJobForTenant } from "./tenant-job";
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
/** Least lease left on a renewed claim before a deferred send may start. */
const RENEWAL_MARGIN_MS = 30 * 1000;

export { redactWebhookSecrets } from "./webhook-redaction";

type WebhookDispatchSeam = (
  /** authorized-send: a test or replay send, after its authorization audit
   * and before its delivery row. fan-out: an event's deferred fan-out, before
   * it reads the configs. fan-out-recorded: one deferred delivery row has
   * committed (`deliveryId` set). fan-out-send: a deferred send has renewed
   * its claim or found it lost (`deliveryId` and `renewed` set), before any
   * network I/O. outbox-event: one outbox event's rows are written. */
  phase: "authorized-send" | "fan-out" | "fan-out-recorded" | "fan-out-send" | "outbox-event",
  detail: { tenantId: string; eventType: string; deliveryId?: string; renewed?: boolean },
) => Promise<void>;
let webhookDispatchSeamForTests: WebhookDispatchSeam | null = null;

/** Test-only barrier at the lock boundaries of this module. Refused outside
 * an explicit test runtime. */
export function __setWebhookDispatchSeamForTests(seam: WebhookDispatchSeam | null): void {
  if (seam !== null && process.env.NODE_ENV !== "test") {
    throw new Error("Test barriers can only be installed when NODE_ENV is test");
  }
  webhookDispatchSeamForTests = seam;
}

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
  const pluginEventType = isPluginEvent ? type : null;
  const reportFailure = (error: unknown) => {
    console.error(
      "[webhooks] Failed to dispatch configured webhooks",
      redactedThrownDiagnostics(error),
    );
  };
  // Inside a tenant transaction the caller has usually appended audit evidence
  // already and so holds the tenant audit chain (lock class 10). Taking a
  // webhook config lock (class 9, the delivery's foreign key share) there
  // would invert the canonical order. The fan-out therefore runs only after
  // that transaction has committed, in fresh tenant units that hold no chain
  // lock: the configs are read again, each delivery row is committed before
  // any network I/O, and a rolled-back request emits nothing.
  const deferred = deferUntilTenantTransactionsEnd(() =>
    dispatchConfiguredWebhooksAfterCommit(
      event,
      configuredType,
      pluginEventType,
      webhookAuthority,
    ).catch(reportFailure),
  );
  if (deferred) return;
  // Route callers intentionally do not await webhook delivery. In a Worker,
  // register that detached promise with the request-owned database lease so
  // its reads/writes finish before the WebSocket pool is closed. Bun keeps its
  // existing process-owned fire-and-forget behavior when no request lease is
  // active.
  void waitUntilRequestDatabaseTask(() =>
    dispatchConfiguredWebhooks(
      event,
      configuredType,
      pluginEventType,
      undefined,
      webhookAuthority,
    ).catch(reportFailure),
  );

  // SEC-101: the unverifiable tenant-route webhookUrl field is retired. The
  // former second fan-out through a bare URL both duplicate-delivered each
  // event and could only sign with a process-wide key. Persisted /webhooks
  // endpoints with receiver-known per-endpoint secrets are now the sole path.
}

/**
 * Await durable delivery creation for recovery paths before acknowledging
 * replay success. Inside a tenant transaction the delivery rows join that
 * transaction; a matching config that another transaction is deleting or
 * re-keying at that moment raises WebhookConfigBusyError instead of waiting
 * (the caller may hold the audit chain), so the recovery stays pending.
 */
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
 *
 * Lock footprint (class 9): the foreign key share on each matching config row
 * and, where a predecessor is named, on the caller's own predecessor delivery.
 * It never writes a config row. A legacy plaintext config secret is sealed in
 * the delivery snapshot only, so two callers that reach the same configs in
 * opposite orders hold nothing but mutually compatible key shares. The caller
 * must take the audit chain (class 10) after this, never before.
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
  },
): Promise<void> {
  const configuredType = toConfiguredWebhookEventType(type);
  const isPluginEvent = configuredType === null && webhookEventRegistry.has(type);
  const configs = await tx
    .select()
    .from(webhookConfigs)
    .where(and(eq(webhookConfigs.tenantId, tenantId), eq(webhookConfigs.enabled, true)))
    .orderBy(webhookConfigs.id);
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
  await webhookDispatchSeamForTests?.("outbox-event", {
    tenantId,
    eventType: configuredType ?? type,
  });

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
 * A webhook config that cannot produce a delivery as stored: its sealed
 * secret envelope is malformed (WebhookSecretFormatError) or fails
 * authenticated decryption under the resolved webhook key and salt
 * (WebhookSecretAuthenticationError). This is the ONLY failure an outbox
 * caller may skip, and it wraps ONLY those two typed codec errors. A missing
 * key or salt, a malformed configured salt, a key-derivation or runtime fault
 * and every database error are not this error and must propagate.
 */
export class UnusableWebhookConfigError extends Error {
  constructor(cause: unknown) {
    super("Webhook config secret is malformed or undecryptable", { cause });
    this.name = "UnusableWebhookConfigError";
  }
}

/**
 * A matching webhook config is exclusively locked by another transaction (it
 * is being deleted or its URL is being changed) while the caller may hold the
 * audit chain. The caller must not wait for it; it retries later.
 */
export class WebhookConfigBusyError extends Error {
  constructor() {
    super("A matching webhook config is being modified; retry the delivery later");
    this.name = "WebhookConfigBusyError";
  }
}

/**
 * The sealed secret a delivery snapshot stores, computed without SQL.
 * `decrypt` is injectable so a test can prove the classification boundary.
 */
export function sealedDeliverySecret(
  secret: string,
  decrypt: (secret: string) => string = decryptWebhookSecret,
): string {
  // Resolve the key first and outside the classification below: a missing or
  // invalid key is a deployment fault, never a per-config skip.
  resolveWebhookSecretAuthority();
  if (!isEncryptedWebhookSecret(secret)) return encryptWebhookSecret(secret);
  try {
    decrypt(secret);
  } catch (error) {
    if (
      error instanceof WebhookSecretFormatError ||
      error instanceof WebhookSecretAuthenticationError
    ) {
      throw new UnusableWebhookConfigError(error);
    }
    throw error;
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

  await webhookDispatchSeamForTests?.("authorized-send", {
    tenantId: config.tenantId,
    eventType: event.type,
  });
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

  await webhookDispatchSeamForTests?.("authorized-send", {
    tenantId: config.tenantId,
    eventType: event.type,
  });
  return dispatchConfiguredWebhook(
    event,
    {
      ...config,
      replayedFromDeliveryId: config.replayedFromDeliveryId,
    },
    webhookAuthority,
  );
}

type ConfiguredWebhookTarget = {
  id: string;
  url: string;
  secret: string;
  events: string[];
  maxRetries: number;
  retryBackoffMs: number;
  visibilityTimeoutMs?: number;
  replayedFromDeliveryId?: string | null;
  idempotencyKey?: string;
};

/** Runs one group of statements. Identity on the ambient handle, or one fresh
 * tenant transaction per group after the authorizing transaction ended. */
type DeliveryUnit = <T>(statements: () => Promise<T>) => Promise<T>;
const ambientUnit: DeliveryUnit = (statements) => statements();

function configReceivesEvent(
  events: string[],
  configuredType: ConfiguredWebhookEventType | null,
  pluginEventType: string | null,
): boolean {
  // Plugin-declared event (registry-valid, not a core configured type): a
  // config matches when it explicitly lists the event OR is a catch-all
  // (no events filter). It can never match by being a core configured type.
  if (pluginEventType) return events.length === 0 || events.includes(pluginEventType);
  return configuredType
    ? acceptsConfiguredWebhookEvent(events, configuredType)
    : events.length === 0;
}

function targetOf(
  config: typeof webhookConfigs.$inferSelect,
  idempotencyKey?: string,
): ConfiguredWebhookTarget {
  return {
    id: config.id,
    url: config.url,
    secret: config.secret,
    events: config.events,
    maxRetries: config.maxRetries,
    retryBackoffMs: config.retryBackoffMs,
    idempotencyKey,
  };
}

/**
 * Inline fan-out on the ambient handle. Two callers reach this:
 *
 * - No tenant transaction is active: every statement commits on its own, so
 *   no statement runs while this path holds another lock.
 * - `dispatchWebhookDurably` inside a tenant transaction, which may already
 *   hold the audit chain (class 10). Such a holder must never WAIT for a
 *   config row (class 9). The matching configs are therefore key-share locked
 *   with SKIP LOCKED first; if one is exclusively locked the call refuses
 *   with WebhookConfigBusyError before writing anything. The later delivery
 *   inserts re-take a key share this transaction already holds and cannot
 *   wait.
 */
async function dispatchConfiguredWebhooks(
  event: WebhookEvent,
  configuredType: ConfiguredWebhookEventType | null,
  pluginEventType: string | null = null,
  idempotencyKey?: string,
  webhookAuthority: WebhookRuntimeAuthority = currentWebhookRuntimeAuthority(),
): Promise<void> {
  const configs = (
    await db
      .select()
      .from(webhookConfigs)
      .where(and(eq(webhookConfigs.tenantId, event.tenantId), eq(webhookConfigs.enabled, true)))
  ).filter((config) => configReceivesEvent(config.events, configuredType, pluginEventType));

  let targets = configs;
  if (currentTenantTransactionScope() && configs.length > 0) {
    const wanted = configs.map((config) => config.id).sort();
    const locked = await db
      .select()
      .from(webhookConfigs)
      .where(
        and(
          eq(webhookConfigs.tenantId, event.tenantId),
          eq(webhookConfigs.enabled, true),
          inArray(webhookConfigs.id, wanted),
        ),
      )
      .orderBy(webhookConfigs.id)
      .for("key share", { skipLocked: true });
    const lockedIds = new Set(locked.map((config) => config.id));
    if (wanted.some((id) => !lockedIds.has(id))) {
      // Either exclusively locked right now, or disabled or deleted since the
      // read above. Decide which without waiting.
      const current = await db
        .select({ id: webhookConfigs.id })
        .from(webhookConfigs)
        .where(
          and(
            eq(webhookConfigs.tenantId, event.tenantId),
            eq(webhookConfigs.enabled, true),
            inArray(webhookConfigs.id, wanted),
          ),
        );
      if (current.some((config) => !lockedIds.has(config.id))) throw new WebhookConfigBusyError();
    }
    // The locked rows are authoritative: they cannot be deleted or re-keyed
    // before this transaction ends.
    targets = locked.filter((config) =>
      configReceivesEvent(config.events, configuredType, pluginEventType),
    );
  }

  await Promise.all(
    targets.map((config) =>
      dispatchConfiguredWebhook(event, targetOf(config, idempotencyKey), webhookAuthority),
    ),
  );
}

/**
 * Fan-out for an event raised inside a tenant transaction, run after that
 * transaction ended (see dispatchWebhook). Each statement group is its own
 * short tenant transaction that holds no audit chain lock:
 *
 * 1. read the enabled configs again (plain read, no lock);
 * 2. per matching config, in id order: insert the processing delivery row
 *    (one config foreign key share, class 9) and commit it;
 * 3. after every row is committed, per row: renew the processing claim (one
 *    delivery row lock, class 9), then send, then settle the row by claim
 *    token (the same delivery row lock);
 * 4. a legacy plaintext config secret is sealed in place by a single
 *    compare-and-set statement in a unit of its own.
 *
 * Recording a later row can wait on its config for longer than an earlier
 * row's lease. Meanwhile the retry worker may claim that expired row (a new
 * token), then deliver it or terminalize it after its config was deleted.
 * The renewal in step 3 is the ownership check before the external effect:
 * it matches the exact id, the exact claim token, `processing`, an unexpired
 * lease and a still attached config. If it changes no row the send is
 * skipped and the row is left to its current owner.
 *
 * No unit holds one lock while requesting another, so none can be part of a
 * lock cycle. The transaction owner awaits steps 1 and 2 only; the sends are
 * detached like every inline webhook.
 */
async function dispatchConfiguredWebhooksAfterCommit(
  event: WebhookEvent,
  configuredType: ConfiguredWebhookEventType | null,
  pluginEventType: string | null,
  webhookAuthority: WebhookRuntimeAuthority,
): Promise<void> {
  const unit: DeliveryUnit = (statements) =>
    runInternalJobForTenant(event.tenantId, "webhook-dispatch", statements);
  await webhookDispatchSeamForTests?.("fan-out", {
    tenantId: event.tenantId,
    eventType: event.type,
  });
  const configs = await unit(() =>
    db
      .select()
      .from(webhookConfigs)
      .where(and(eq(webhookConfigs.tenantId, event.tenantId), eq(webhookConfigs.enabled, true)))
      .orderBy(webhookConfigs.id),
  );
  const recorded: RecordedDelivery[] = [];
  for (const config of configs) {
    if (!configReceivesEvent(config.events, configuredType, pluginEventType)) continue;
    try {
      const delivery = await recordConfiguredDelivery(
        event,
        targetOf(config),
        webhookAuthority,
        unit,
        true,
        { renewClaimBeforeSend: true },
      );
      recorded.push(delivery);
      await webhookDispatchSeamForTests?.("fan-out-recorded", {
        tenantId: event.tenantId,
        eventType: event.type,
        deliveryId: delivery.deliveryId,
      });
    } catch (error) {
      // One endpoint (an unusable secret, a config deleted in the meantime)
      // must not block the others.
      console.error(
        `[webhooks] Failed to record a delivery for webhook ${config.id}`,
        redactedThrownDiagnostics(error),
      );
    }
  }
  if (recorded.length === 0) return;
  void waitUntilRequestDatabaseTask(() =>
    Promise.all(
      recorded.map((delivery) =>
        delivery.send().catch((error) => {
          console.error(
            "[webhooks] Failed to dispatch configured webhooks",
            redactedThrownDiagnostics(error),
          );
        }),
      ),
    ),
  );
}

async function dispatchConfiguredWebhook(
  event: WebhookEvent,
  config: ConfiguredWebhookTarget,
  webhookAuthority: WebhookRuntimeAuthority = currentWebhookRuntimeAuthority(),
): Promise<typeof webhookDeliveries.$inferSelect> {
  // A legacy plaintext config secret is sealed in place only when no tenant
  // transaction is active, where the compare-and-set is a statement of its
  // own. Inside a transaction the delivery snapshot alone is sealed.
  const recorded = await recordConfiguredDelivery(
    event,
    config,
    webhookAuthority,
    ambientUnit,
    currentTenantTransactionScope() === undefined,
  );
  return recorded.send();
}

interface RecordedDelivery {
  deliveryId: string;
  /** Validate the destination, send, and settle the row by claim token. */
  send(): Promise<typeof webhookDeliveries.$inferSelect>;
}

interface RecordOptions {
  /**
   * Renew the processing claim in a unit of its own before any network I/O,
   * and skip the send when the claim is no longer this sender's. Required
   * whenever the send can start after the lease the row was written with.
   */
  renewClaimBeforeSend?: boolean;
}

async function recordConfiguredDelivery(
  event: WebhookEvent,
  config: ConfiguredWebhookTarget,
  webhookAuthority: WebhookRuntimeAuthority,
  unit: DeliveryUnit,
  upgradeLegacySecret: boolean,
  options: RecordOptions = {},
): Promise<RecordedDelivery> {
  const signingSecret = decryptWebhookSecret(config.secret);
  // Delivery rows snapshot only ciphertext. A plaintext compatibility row is
  // upgraded lazily with a single compare-and-set statement that runs while
  // this path holds no other lock; otherwise it stays plaintext until the
  // rotation script re-encrypts it.
  const encryptedSecret = isEncryptedWebhookSecret(config.secret)
    ? config.secret
    : encryptWebhookSecret(signingSecret);
  if (encryptedSecret !== config.secret && upgradeLegacySecret) {
    await unit(() =>
      db
        .update(webhookConfigs)
        .set({ secret: encryptedSecret, updatedAt: new Date() })
        .where(and(eq(webhookConfigs.id, config.id), eq(webhookConfigs.secret, config.secret))),
    );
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
  const [delivery] = await unit(() => {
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
    return config.idempotencyKey
      ? deliveryInsert.onConflictDoNothing().returning()
      : deliveryInsert.returning();
  });

  if (!delivery) {
    const [existing] = await unit(() =>
      db.select().from(webhookDeliveries).where(eq(webhookDeliveries.id, deliveryId)).limit(1),
    );
    if (existing) return { deliveryId, send: async () => existing };
    throw new Error("Failed to create webhook delivery record");
  }

  const currentDelivery = async () => {
    const [current] = await unit(() =>
      db.select().from(webhookDeliveries).where(eq(webhookDeliveries.id, delivery.id)).limit(1),
    );
    return current ?? delivery;
  };
  const settle = async (values: Partial<typeof webhookDeliveries.$inferInsert>) => {
    const [settled] = await unit(() =>
      db
        .update(webhookDeliveries)
        .set({
          ...values,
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
        .returning(),
    );
    return settled ?? (await currentDelivery());
  };

  const visibilityMs = config.visibilityTimeoutMs ?? INLINE_DELIVERY_VISIBILITY_TIMEOUT_MS;
  /**
   * One short unit on the delivery row only (class 9; no config, transaction
   * or audit lock). A worker that claimed the expired row has rotated the
   * token; one that terminalized it has left `processing`; a deleted config
   * has detached it. In each case no row matches and the sender must not
   * start the external effect.
   *
   * Time is read only after the row lock is held. The first statement locks
   * D (it holds nothing else while it waits). The second evaluates expiry and
   * writes the new deadline from `clock_timestamp()`, which is read at that
   * statement and not at entry to the unit. A single UPDATE would not do:
   * after waiting behind a holder that only locked the row, PostgreSQL does
   * not re-evaluate the WHERE clause, so expiry would be judged at scan time.
   * Returns the renewed deadline, or null when the claim is not ours.
   */
  const renewClaim = async (): Promise<Date | null> => {
    const [renewed] = await unit(async () => {
      await db
        .select({ id: webhookDeliveries.id })
        .from(webhookDeliveries)
        .where(eq(webhookDeliveries.id, delivery.id))
        .for("update");
      return db
        .update(webhookDeliveries)
        .set({
          nextRetryAt: sql`clock_timestamp() + ${visibilityMs} * interval '1 millisecond'`,
        })
        .where(
          and(
            eq(webhookDeliveries.id, delivery.id),
            eq(webhookDeliveries.claimToken, claimToken),
            eq(webhookDeliveries.status, "processing"),
            sql`${webhookDeliveries.nextRetryAt} > clock_timestamp()`,
            isNotNull(webhookDeliveries.webhookConfigId),
          ),
        )
        .returning({ nextRetryAt: webhookDeliveries.nextRetryAt });
    });
    return renewed?.nextRetryAt ?? null;
  };

  return {
    deliveryId: delivery.id,
    async send() {
      if (options.renewClaimBeforeSend) {
        const deadline = await renewClaim();
        // The retry worker judges expiry against its host clock, so the
        // renewed lease must still have room on this host's clock after the
        // unit committed. This assumes host and database clocks agree well
        // within the margin, as every lease in this queue already does.
        const renewed =
          deadline !== null &&
          deadline.getTime() > Date.now() + Math.min(RENEWAL_MARGIN_MS, visibilityMs / 2);
        await webhookDispatchSeamForTests?.("fan-out-send", {
          tenantId: event.tenantId,
          eventType: event.type,
          deliveryId: delivery.id,
          renewed,
        });
        if (!renewed) return currentDelivery();
      }
      // SEC-017: re-validate the destination at delivery time with FRESH DNS
      // answers: registration-time validation cannot see DNS rebinding (public A
      // record at config time, private at fetch time). Fail closed: no fetch.
      const deliveryUrlError = await validateWebhookUrlResolved(
        config.url,
        undefined,
        webhookAuthority,
      );
      if (deliveryUrlError) {
        return settle({
          status: "failed",
          attempts: 0,
          lastError: `delivery blocked: ${deliveryUrlError}`,
        });
      }

      const dispatcher = new WebhookDispatcher({
        maxRetries: 0,
        retryDelayMs: 0,
        allowPrivateNetwork: webhookAuthority.allowPrivateNetwork,
        allowInsecureHttp: webhookAuthority.allowInsecureHttp,
      });
      const result = await dispatcher.dispatch(eventWithDelivery, {
        ...config,
        secret: signingSecret,
      });
      const retryable = !result.success && config.maxRetries > 0;
      return settle({
        status: result.success ? "delivered" : retryable ? "pending" : "failed",
        attempts: result.attempts,
        deliveredAt: result.deliveredAt ?? null,
        lastError: result.error ?? null,
        nextRetryAt: retryable ? new Date(Date.now() + config.retryBackoffMs) : null,
      });
    },
  };
}

function deterministicDeliveryId(configId: string, eventType: string, key: string): string {
  const hex = createHash("sha256").update(`${configId}\0${eventType}\0${key}`).digest("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-4${hex.slice(13, 16)}-8${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
}
