import {
  createPolymarketBuilderConfig,
  type ResolvedBuilderConfig,
  resolveBuilderConfig,
} from "./builder";
import {
  DEFAULT_POLYGON_RPC_URL,
  POLY_GNOSIS_SAFE_SIGNATURE_TYPE,
  POLYGON_CHAIN_ID,
  POLYMARKET_CLOB_API_BASE,
} from "./constants";
import {
  assertPolymarketAccount,
  isPolymarketUnauthorized,
  type PolymarketAccount,
  toClobCompatibleSigner,
} from "./credentials";
import { resolveCreateOrderOptions } from "./marketdata";
import {
  type OrderSide,
  openOrderSchema,
  orderRequestSchema,
  type PolymarketCancelResult,
  type PolymarketCreateOrderOptions,
  type PolymarketOpenOrder,
  type PolymarketOrderRequest,
  type PolymarketPostOrderResult,
  postOrderResultSchema,
} from "./types";

// ---------------------------------------------------------------------------
// Execution — sigType-2 order build with tickSize/negRisk resolution, precision
// rounding (BUY 2dp / SELL 5dp), marketable-limit (NOT createMarketOrder),
// postOrder / cancelOrder / getOpenOrders. Lifted from matchr's polymarket.ts.
// ---------------------------------------------------------------------------

export { isPolymarketUnauthorized };

export interface PolymarketAdapterOptions {
  rpcUrl?: string;
  clobUrl?: string;
  builder?: ResolvedBuilderConfig;
  /** Injected fetch for marketdata (tickSize/negRisk resolution) in tests. */
  fetch?: typeof fetch;
  /** Tests only. Clamped to POLYMARKET_POST_ORDER_TIMEOUT_MS; never raises it. */
  postOrderTimeoutMs?: number;
}

/**
 * Upper bound on how long the caller waits for one order POST, including
 * L2/builder header signing. The clob-client issues it through axios with no
 * timeout and no retry, so without this bound a stalled POST could outlive the
 * caller's 30 s submission lease. The bound does NOT cancel the underlying
 * work: signing, the socket and dispatch continue, and the request may still
 * reach the venue and land after the caller has given up. That is why a timeout
 * is thrown as an ambiguous post error: callers hold the reservation and let a
 * lookup decide. 10 s leaves margin inside the lease; it is not derived from a
 * measured latency distribution, so a slow but successful POST can time out.
 */
export const POLYMARKET_POST_ORDER_TIMEOUT_MS = 10_000;

async function withPostOrderTimeout<T>(post: Promise<T>, ms: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error("Polymarket post timed out")), ms);
  });
  try {
    return await Promise.race([post, timeout]);
  } finally {
    clearTimeout(timer);
  }
}

// ---------------------------------------------------------------------------
// Precision rounding — the maker/taker decimal asymmetry.
//   BUY:  amount is USD; size = USD/price, round DOWN to 2 decimals (taker).
//   SELL: amount is shares; size rounded to 5 decimals (maker).
// "Market" orders never use createMarketOrder — caller passes best ask/bid as
// price and we build a properly-rounded limit.
//
// NB the clob-client itself floors `UserOrder.size` to 2 decimals for ALL tick
// sizes (its ROUNDING_CONFIG.size === 2). So a SELL size like 0.005 shares would
// be silently floored to 0.00 by the SDK and produce a zero/rejected order. We
// keep the 5dp SELL rounding (harmless — the SDK re-floors), but guard against
// sizes that the SDK's 2dp floor would zero out (see assertSizeSurvivesSdk).
// ---------------------------------------------------------------------------

// The clob-client floors UserOrder.size to this many decimals when building the
// signed order, regardless of tick size.
export const CLOB_SIZE_DECIMALS = 2;

export function roundOrderSize(side: OrderSide, amount: number, price: number): number {
  if (side === "buy") {
    if (!(price > 0)) throw new Error("buy price must be > 0 to size from USD amount");
    // USD -> shares, round DOWN to 2 decimals.
    return Math.floor((amount / price) * 100) / 100;
  }
  // SELL: amount is already shares; round to 5 decimals.
  return Math.floor(amount * 100000) / 100000;
}

/**
 * The size the clob-client will ACTUALLY sign after its internal 2dp floor.
 * Use this to reject orders that look positive but the SDK would truncate to 0.
 */
export function sdkEffectiveSize(size: number): number {
  const scale = 10 ** CLOB_SIZE_DECIMALS;
  return Math.floor(size * scale) / scale;
}

interface RawPostOrderResult {
  error?: string;
  errorMsg?: string;
  success?: boolean;
  status?: string | number;
  orderID?: string;
  orderId?: string;
  makingAmount?: string;
  takingAmount?: string;
}

/**
 * Did the venue REJECT the order? CLOB returns HTTP 200 with success=false
 * and/or an error message (and no orderID) on rejection. Treat any of those as
 * rejected so we never report a fabricated fill for a non-accepted order.
 */
export function isRejectedPostOrder(raw: RawPostOrderResult): boolean {
  if (raw.success === false) return true;
  if (raw.error || raw.errorMsg) return true;
  const status = typeof raw.status === "string" ? raw.status.toLowerCase() : raw.status;
  if (status === "rejected" || status === "error" || status === "unmatched") return true;
  // No order id AND no fill amounts -> nothing was accepted.
  if (!raw.orderID && !raw.orderId && !raw.makingAmount && !raw.takingAmount) return true;
  return false;
}

function isAmbiguousPostError(raw: RawPostOrderResult): boolean {
  // Some CLOB responses populate more than one status field and may leave the
  // first one empty. Inspect every populated field so an ambiguous transport
  // result cannot be misclassified as a definitive rejection.
  const detail = [raw.error, raw.errorMsg, raw.status]
    .filter((value): value is string | number => value !== undefined && value !== null)
    .map((value) => String(value).toLowerCase())
    .join(" ");
  return /\bsocket\b|timeout|timed out|econn|network|bad gateway|status unknown|unconfirmed/.test(
    detail,
  );
}

/**
 * Derive the actual fill amount/price from a post-order response's
 * making/taking amounts (the protocol's source of truth), mirroring matchr.
 *
 * Official CLOB clients return `makingAmount` and `takingAmount` as decimal
 * human-unit strings (for example 4.999999 USDC and 10.416665 shares). Only the
 * signed order fields `makerAmount` / `takerAmount` use 6-decimal integers.
 * Response values are therefore consumed directly: magnitude-based scaling
 * corrupts legitimate large fills and invents a unit distinction absent from
 * the response contract (SEC-187).
 *
 * Cases:
 *  - amounts MISSING/unparsable -> use fallback (accepted-no-amounts case).
 *  - amounts PRESENT but ZERO   -> actualAmount 0, no price (accepted GTC limit
 *    resting on the book — NOT a fill; never report the requested size here).
 *  - amounts PRESENT and > 0    -> real fill.
 */
export function deriveActualFill(
  side: OrderSide,
  result: { makingAmount?: string; takingAmount?: string },
  fallback: { amount: number; price: number },
): { actualAmount: number; actualPrice?: number } {
  if (result.makingAmount === undefined || result.takingAmount === undefined) {
    return { actualAmount: fallback.amount, actualPrice: fallback.price };
  }
  const makingAmount = Number.parseFloat(result.makingAmount);
  const takingAmount = Number.parseFloat(result.takingAmount);
  if (!Number.isFinite(makingAmount) || !Number.isFinite(takingAmount)) {
    return { actualAmount: fallback.amount, actualPrice: fallback.price };
  }
  // Present but zero -> accepted/resting, not filled. Report 0, no price.
  if (makingAmount === 0 || takingAmount === 0) {
    return { actualAmount: 0, actualPrice: undefined };
  }
  if (side === "buy") {
    // BUY: taking = shares acquired, making = USD spent. price = making/taking.
    return {
      actualAmount: takingAmount,
      actualPrice: makingAmount / takingAmount,
    };
  }
  // SELL: making = shares sold, taking = USD received. price = taking/making.
  // (Zero amounts already handled above as the resting/unfilled case.)
  return {
    actualAmount: makingAmount,
    actualPrice: takingAmount / makingAmount,
  };
}

// ---------------------------------------------------------------------------
// clob-client construction — sigType 2 + funder Safe + builder attribution.
// The clob-client expects the ethers v5 signer surface; the adapter below
// exposes that surface over the injected signer without exporting custody.
// ---------------------------------------------------------------------------

/**
 * Thrown by submitSignedOrder when the failure happened BEFORE any network POST
 * (CLOB client construction / lazy import / builder SDK init). The order never
 * reached the venue, so the caller is safe to release any reserved spend and
 * treat this as a pre-submit failure, not an ambiguous in-flight one.
 */
export class PolymarketPostNotAttemptedError extends Error {
  readonly notAttempted = true as const;
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = "PolymarketPostNotAttemptedError";
  }
}

export function isPolymarketPostNotAttempted(err: unknown): err is PolymarketPostNotAttemptedError {
  return err instanceof PolymarketPostNotAttemptedError;
}

/**
 * The exchange domain each signed order was built for, keyed by the signed
 * object `createOrder` returned. clob-client picks `negRiskExchange` or
 * `exchange` from `getContractConfig(chainId)` using the `negRisk` option it
 * was given, so the identity must be hashed under that same domain; replaying
 * a guess could yield a hash the CLOB never reports.
 */
const signedOrderDomains = new WeakMap<object, { chainId: number; negRisk: boolean }>();

/** Fields of an order-utils `SignedOrder` that enter its EIP-712 message. */
type SignedOrderFields = {
  salt: string;
  maker: string;
  signer: string;
  taker: string;
  tokenId: string;
  makerAmount: string;
  takerAmount: string;
  expiration: string;
  nonce: string;
  feeRateBps: string;
  side: number;
  signatureType: number;
};

export class PolymarketExecutionAdapter {
  readonly venue = "polymarket" as const;
  private readonly clobUrl: string;
  private readonly rpcUrl: string;
  private readonly builderConfig: ResolvedBuilderConfig;
  private readonly injectedFetch?: typeof fetch;
  private readonly postOrderTimeoutMs: number;

  constructor(
    private readonly account: PolymarketAccount,
    options: PolymarketAdapterOptions = {},
  ) {
    assertPolymarketAccount(account);
    this.clobUrl = options.clobUrl ?? POLYMARKET_CLOB_API_BASE;
    this.rpcUrl = options.rpcUrl ?? DEFAULT_POLYGON_RPC_URL;
    this.builderConfig = options.builder ?? resolveBuilderConfig();
    this.injectedFetch = options.fetch;
    const requested = options.postOrderTimeoutMs;
    this.postOrderTimeoutMs =
      typeof requested === "number" && Number.isFinite(requested) && requested > 0
        ? Math.min(requested, POLYMARKET_POST_ORDER_TIMEOUT_MS)
        : POLYMARKET_POST_ORDER_TIMEOUT_MS;
  }

  private signatureType(): number {
    return this.account.signatureType ?? POLY_GNOSIS_SAFE_SIGNATURE_TYPE;
  }

  /**
   * Build a ClobClient bound to the injected delegate signer + funder Safe +
   * (optional) builder config. Lazy imports so nothing network-touches at import.
   */
  private async createClobClient(): Promise<{
    client: ClobClientLike;
    OrderType: ClobOrderTypeEnum;
    Side: ClobSideEnum;
  }> {
    const { ClobClient, OrderType, Side } = await import("@polymarket/clob-client");
    const builder = await createPolymarketBuilderConfig(this.builderConfig);

    const client = new ClobClient(
      this.clobUrl,
      POLYGON_CHAIN_ID,
      // @polymarket/clob-client is typed against ethers v5 Wallet; the injected
      // signer is an ethers-v6-shaped delegate. toClobCompatibleSigner bridges
      // the v6 `signTypedData` to the v5 `_signTypedData` that order-utils calls.
      toClobCompatibleSigner(this.account.signer) as unknown as ConstructorParameters<
        typeof ClobClient
      >[2],
      this.account.apiCredentials,
      this.signatureType(),
      this.account.funderAddress,
      undefined,
      false,
      // builder is null when attribution is disabled (default) — client then
      // constructs without builder attribution. Cast: the SDK's BuilderConfig
      // type isn't in our type graph (lazy import); the runtime object is valid.
      (builder ?? undefined) as unknown as ConstructorParameters<typeof ClobClient>[8],
    );

    return {
      client: client as unknown as ClobClientLike,
      OrderType: OrderType as unknown as ClobOrderTypeEnum,
      Side: Side as unknown as ClobSideEnum,
    };
  }

  /** Resolve { tickSize, negRisk } from the CLOB book unless caller supplied both. */
  async resolveOrderOptions(req: PolymarketOrderRequest): Promise<PolymarketCreateOrderOptions> {
    if (req.tickSize && typeof req.negRisk === "boolean") {
      return { tickSize: req.tickSize, negRisk: req.negRisk };
    }
    // STRICT: when the caller hasn't supplied both, the book MUST yield real
    // tickSize + negRisk. We do NOT guess — a wrong value breaks the order hash.
    const resolved = await resolveCreateOrderOptions(req.tokenId, {
      strict: true,
      ...(this.injectedFetch ? { fetch: this.injectedFetch } : {}),
    });
    return {
      tickSize: req.tickSize ?? resolved.tickSize,
      negRisk: typeof req.negRisk === "boolean" ? req.negRisk : resolved.negRisk,
    };
  }

  /**
   * Build a SIGNED order: resolve tickSize/negRisk, round size per side, and
   * sign with the delegate signer via the clob-client. ALWAYS passes
   * { tickSize, negRisk } to createOrder (omitting = broken hash).
   */
  async buildSignedOrder(input: PolymarketOrderRequest): Promise<unknown> {
    const req = orderRequestSchema.parse(input);
    const amount = Number.parseFloat(String(req.amount));
    const price = Number.parseFloat(String(req.price));
    if (!Number.isFinite(amount) || amount <= 0) throw new Error("invalid order amount");
    if (!Number.isFinite(price) || price <= 0 || price >= 1) {
      throw new Error("invalid order price (must be in (0,1))");
    }

    const size = roundOrderSize(req.side, amount, price);
    if (!(size > 0)) throw new Error("computed order size is not positive after rounding");
    // The clob-client floors size to 2dp internally; reject sizes it would zero out
    // (e.g. a sub-0.01 SELL) so we never sign a doomed/zero order.
    if (!(sdkEffectiveSize(size) > 0)) {
      throw new Error(
        `order size ${size} is below the clob-client's ${CLOB_SIZE_DECIMALS}-decimal minimum (would be floored to 0)`,
      );
    }

    const options = await this.resolveOrderOptions(req);
    const { client, Side } = await this.createClobClient();

    // Only include feeRateBps when the caller explicitly supplied it; otherwise
    // leave it off so the clob-client resolves the market's actual fee (passing
    // 0 on a non-zero-fee market makes the SDK reject the order).
    const order: {
      tokenID: string;
      price: number;
      side: unknown;
      size: number;
      nonce: number;
      feeRateBps?: number;
    } = {
      tokenID: req.tokenId,
      price,
      side: req.side === "buy" ? Side.BUY : Side.SELL,
      size,
      nonce: req.nonce ?? 0,
    };
    if (req.feeRateBps !== undefined) order.feeRateBps = req.feeRateBps;

    const signed = await client.createOrder(order, options);
    if (signed && typeof signed === "object") {
      signedOrderDomains.set(signed, { chainId: POLYGON_CHAIN_ID, negRisk: options.negRisk });
    }
    return signed;
  }

  /**
   * Derive the exact CLOB order hash before POST for durable reconciliation.
   * The CLOB order id is the EIP-712 digest of the signed order under the CTF
   * exchange domain it was signed for (the same digest the exchange contract's
   * `hashOrder` returns). clob-client's own `OrderBuilder` exposes no hash, so
   * this uses order-utils' `ExchangeOrderBuilder` with the exchange address
   * clob-client chose at signing. Orders this adapter did not build fail closed.
   */
  async orderIdentity(signed: unknown): Promise<string> {
    const domain =
      signed && typeof signed === "object" ? signedOrderDomains.get(signed) : undefined;
    if (!domain) throw new Error("Polymarket order identity needs an order built by this adapter");
    const [{ getContractConfig }, { ExchangeOrderBuilder }] = await Promise.all([
      import("@polymarket/clob-client"),
      import("@polymarket/order-utils"),
    ]);
    const contracts = getContractConfig(domain.chainId);
    const exchange = domain.negRisk ? contracts.negRiskExchange : contracts.exchange;
    // Hashing needs no signer; refuse any accidental signing through this builder.
    const noSigner = {
      getAddress: () => Promise.reject(new Error("order identity never signs")),
      _signTypedData: () => Promise.reject(new Error("order identity never signs")),
    };
    const builder = new ExchangeOrderBuilder(
      exchange,
      domain.chainId,
      noSigner as unknown as ConstructorParameters<typeof ExchangeOrderBuilder>[2],
    );
    const typed = builder.buildOrderTypedData(signed as SignedOrderFields);
    return builder.buildOrderHash(typed);
  }

  /**
   * Build + post an order. market/FOK -> FOK (marketable limit at supplied
   * price), otherwise GTC. Returns the venue-neutral result with actual fill.
   *
   * For callers that need to separate the BUILD/sign phase (no network reaches
   * the venue) from the POST phase (the order may land), call buildSignedOrder()
   * then submitSignedOrder() instead — a build failure then never gets confused
   * with a post failure (e.g. for spend-accounting fail-safety).
   */
  async submitOrder(input: PolymarketOrderRequest): Promise<PolymarketPostOrderResult> {
    const req = orderRequestSchema.parse(input);
    const signed = await this.buildSignedOrder(req);
    return this.submitSignedOrder(signed, req);
  }

  /**
   * POST-ONLY phase: post an ALREADY-built signed order to the venue. Splitting
   * this from buildSignedOrder lets a caller attribute failures precisely — a
   * throw from THIS method means the post was attempted (the order may have
   * landed), whereas a throw from buildSignedOrder means nothing was submitted.
   * Does NOT rebuild/re-sign, so it never re-touches CLOB metadata or the signer.
   */
  async submitSignedOrder(
    signed: unknown,
    input: PolymarketOrderRequest,
  ): Promise<PolymarketPostOrderResult> {
    const req = orderRequestSchema.parse(input);
    // Client construction (lazy import + builder SDK) happens BEFORE any network
    // POST. A throw here means NOTHING reached the venue, so wrap it in a
    // distinct error the caller can treat as not-attempted (release spend),
    // rather than the ambiguous post-attempt path below.
    let client: ClobClientLike;
    let OrderType: ClobOrderTypeEnum;
    try {
      ({ client, OrderType } = await this.createClobClient());
    } catch (err) {
      throw new PolymarketPostNotAttemptedError(err instanceof Error ? err.message : String(err), {
        cause: err,
      });
    }

    const isMarketable = req.orderType === "market" || req.orderType === "FOK";
    const raw = (await withPostOrderTimeout(
      client.postOrder(signed, isMarketable ? OrderType.FOK : OrderType.GTC),
      this.postOrderTimeoutMs,
    )) as RawPostOrderResult;
    if (isAmbiguousPostError(raw)) {
      const detail = [raw.error, raw.errorMsg, raw.status].find(
        (value) => value !== undefined && value !== null && String(value).trim() !== "",
      );
      throw new Error(detail === undefined ? "Polymarket post status unknown" : String(detail));
    }

    const reqAmount = Number.parseFloat(String(req.amount));
    const reqPrice = Number.parseFloat(String(req.price));
    // The size the SDK actually signs (shares). roundOrderSize applies the
    // per-side precision (BUY 2dp / SELL 5dp), but the clob-client re-rounds the
    // signed maker amount to sdkEffectiveSize (2dp). Report what is ACTUALLY
    // signed so the no-amounts ACCEPTED fallback matches the on-chain order.
    const signedSize = sdkEffectiveSize(roundOrderSize(req.side, reqAmount, reqPrice));

    let actualAmount: number | undefined;
    let actualPrice: number | undefined;
    if (isRejectedPostOrder(raw)) {
      // Venue REJECTED the order: do NOT fabricate a fill. Report 0 filled so
      // downstream accounting doesn't record a phantom position.
      actualAmount = 0;
      actualPrice = undefined;
    } else {
      // Accepted: use protocol amounts when present, else the rounded/signed size
      // (shares) as the fallback — NOT the raw USD/unrounded requested amount.
      const fill = deriveActualFill(req.side, raw, { amount: signedSize, price: reqPrice });
      actualAmount = fill.actualAmount;
      actualPrice = fill.actualPrice;
    }

    return postOrderResultSchema.parse({
      venue: "polymarket",
      orderId: raw.orderID ?? raw.orderId,
      status: typeof raw.status === "string" ? raw.status : undefined,
      success: raw.success,
      errorMsg: raw.error ?? raw.errorMsg,
      makingAmount: raw.makingAmount,
      takingAmount: raw.takingAmount,
      actualAmount,
      actualPrice,
      raw,
    });
  }

  /** List open orders, optionally scoped to a market (condition id). */
  async listOrders(params: { market?: string } = {}): Promise<PolymarketOpenOrder[]> {
    const { client } = await this.createClobClient();
    const raw = (await client.getOpenOrders(
      params.market ? { market: params.market } : undefined,
    )) as unknown[];
    return (Array.isArray(raw) ? raw : []).map((o) => openOrderSchema.parse(o));
  }

  /** Query an exact signed order hash, including filled/canceled orders. */
  async getOrder(orderId: string): Promise<unknown> {
    const { client } = await this.createClobClient();
    return client.getOrder(orderId);
  }

  /** Cancel an order by id. */
  async cancelOrder(params: { orderId: string }): Promise<PolymarketCancelResult> {
    const { client } = await this.createClobClient();
    const raw = await client.cancelOrder({ orderID: params.orderId });
    return { venue: "polymarket", orderId: params.orderId, raw };
  }
}

export function createPolymarketExecutionAdapter(
  account: PolymarketAccount,
  options?: PolymarketAdapterOptions,
): PolymarketExecutionAdapter {
  return new PolymarketExecutionAdapter(account, options);
}

// ---------------------------------------------------------------------------
// Minimal structural types for the clob-client surface we use. We don't import
// the SDK's types at module scope (lazy import only), so these describe the
// shape we depend on without pulling the dependency into the type graph.
// ---------------------------------------------------------------------------

interface ClobClientLike {
  createOrder(
    order: {
      tokenID: string;
      price: number;
      side: unknown;
      size: number;
      feeRateBps?: number;
      nonce: number;
    },
    options: PolymarketCreateOrderOptions,
  ): Promise<unknown>;
  postOrder(signedOrder: unknown, orderType?: unknown): Promise<unknown>;
  getOpenOrders(params?: { market?: string }): Promise<unknown>;
  getOrder(orderID: string): Promise<unknown>;
  cancelOrder(params: { orderID: string }): Promise<unknown>;
}
interface ClobOrderTypeEnum {
  FOK: unknown;
  GTC: unknown;
}
interface ClobSideEnum {
  BUY: unknown;
  SELL: unknown;
}
