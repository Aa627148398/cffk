import type { PaypalConfig } from "@/lib/config-schemas";
import { amountToMinor, convertFromBaseMinor, convertToBaseMinor, currencyDecimals, isCurrencyCode, minorToAmount, type CurrencyCode } from "@/lib/money";
import type { PaymentAdapter, PaymentNotifyResult, PaymentQueryResult } from "./types";

export class PaypalError extends Error {}

// PayPal Orders v2 integration.
//
// Amounts: store orders are denominated in CNY minor units. The buyer is
// charged in the configured settlement currency, converted with the
// configured rate (1 CNY = rate units of settlement currency, the same
// convention as lib/money). Results reported back to the payment pipeline
// (verify/query `amount`/`currency`) are expressed in CNY minor units again,
// because the pipeline reconciles callbacks against the CNY order amount.
//
// Capture timing: an Orders v2 order with intent=CAPTURE moves no money when
// the buyer approves it; the merchant must call capture afterwards. This
// mirrors how the Stripe adapter confirms redirect payments — the result
// page polls PaymentFlowService.query(), so query() captures an APPROVED
// order before reporting PAID. The webhook handler captures as well when it
// receives CHECKOUT.ORDER.APPROVED, so a payment still completes if the
// buyer never returns to the result page; PAYMENT.CAPTURE.COMPLETED is the
// server-to-server confirmation that capture finished.

type PaypalAmount = { currency_code?: string; value?: string };
type PaypalCapture = { id?: string; status?: string; amount?: PaypalAmount };
type PaypalPurchaseUnit = {
  reference_id?: string;
  custom_id?: string;
  amount?: PaypalAmount;
  payments?: { captures?: PaypalCapture[] };
};
type PaypalOrder = {
  id?: string;
  status?: string;
  purchase_units?: PaypalPurchaseUnit[];
  links?: Array<{ href?: string; rel?: string }>;
};

const tokenCache = new Map<string, { token: string; expiresAt: number }>();

function apiBase(config: PaypalConfig) {
  return config.environment === "sandbox" ? "https://api-m.sandbox.paypal.com" : "https://api-m.paypal.com";
}

function settlementCurrency(config: PaypalConfig): CurrencyCode {
  return isCurrencyCode(config.settlementCurrency) ? config.settlementCurrency : "USD";
}

// PayPal (and the Cloudflare edge in front of it) may answer with a non-JSON
// error page, which must not surface as a JSON SyntaxError.
async function readPaypalObject(response: Response) {
  try {
    const value = JSON.parse(await response.text()) as unknown;
    return value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : null;
  } catch { return null; }
}

function paypalErrorDetail(body: Record<string, unknown> | null) {
  const name = body?.name;
  return typeof name === "string" && /^[A-Za-z0-9_]{1,64}$/.test(name) ? `_${name.toUpperCase()}` : "";
}

async function accessToken(config: PaypalConfig) {
  const cacheKey = `${config.environment}:${config.clientId}`;
  const cached = tokenCache.get(cacheKey);
  if (cached && cached.expiresAt > Date.now() + 30_000) return cached.token;
  const response = await fetch(`${apiBase(config)}/v1/oauth2/token`, {
    method: "POST",
    headers: { Authorization: `Basic ${btoa(`${config.clientId}:${config.clientSecret}`)}`, "content-type": "application/x-www-form-urlencoded" },
    body: "grant_type=client_credentials",
  });
  const body = await readPaypalObject(response);
  const token = body?.access_token;
  if (!response.ok || typeof token !== "string" || !token) throw new PaypalError(`PAYPAL_AUTH_HTTP_${response.status}${paypalErrorDetail(body)}`);
  const expiresIn = typeof body?.expires_in === "number" && Number.isFinite(body.expires_in) ? body.expires_in : 3600;
  tokenCache.set(cacheKey, { token, expiresAt: Date.now() + Math.max(60, expiresIn - 60) * 1000 });
  return token;
}

async function paypalFetch(config: PaypalConfig, path: string, init: RequestInit = {}) {
  const token = await accessToken(config);
  return fetch(`${apiBase(config)}${path}`, { ...init, headers: { Authorization: `Bearer ${token}`, "content-type": "application/json", ...(init.headers ?? {}) } });
}

/** Convert a settled PayPal amount back into CNY minor units for pipeline reconciliation. */
function toOrderAmount(config: PaypalConfig, amount: PaypalAmount | undefined) {
  const currency = settlementCurrency(config);
  if (!amount || amount.currency_code !== currency || typeof amount.value !== "string") return undefined;
  const settledMinor = amountToMinor(Number(amount.value), currency);
  if (!Number.isSafeInteger(settledMinor) || settledMinor <= 0) return undefined;
  return convertToBaseMinor(settledMinor, currency, config.exchangeRate);
}

function orderNoOf(unit: PaypalPurchaseUnit | undefined) {
  return unit?.custom_id || unit?.reference_id || undefined;
}

function completedCapture(order: PaypalOrder | undefined) {
  return order?.purchase_units?.[0]?.payments?.captures?.find((capture) => capture.status === "COMPLETED");
}

async function getOrder(config: PaypalConfig, paypalOrderId: string) {
  const response = await paypalFetch(config, `/v2/checkout/orders/${encodeURIComponent(paypalOrderId)}`);
  const body = await readPaypalObject(response);
  if (!response.ok || !body) return null;
  return body as PaypalOrder;
}

async function captureOrder(config: PaypalConfig, paypalOrderId: string) {
  const response = await paypalFetch(config, `/v2/checkout/orders/${encodeURIComponent(paypalOrderId)}/capture`, { method: "POST", headers: { "PayPal-Request-Id": `cffk-capture-${paypalOrderId}` } });
  const body = await readPaypalObject(response);
  if (!body) return null;
  // Capturing an already-captured order is answered with an error body; the
  // caller re-reads the order state, so only transport-level failure is null.
  return body as PaypalOrder;
}

/**
 * Ensure an APPROVED order is captured and return its completed capture.
 * Returns null while the capture is still processing or was declined.
 */
async function captureApprovedOrder(config: PaypalConfig, paypalOrderId: string) {
  const captured = await captureOrder(config, paypalOrderId);
  const capture = completedCapture(captured ?? undefined);
  if (capture) return capture;
  const current = await getOrder(config, paypalOrderId);
  return completedCapture(current ?? undefined) ?? null;
}

function result(values: Partial<PaymentNotifyResult> & Pick<PaymentNotifyResult, "verified" | "status" | "message">): PaymentNotifyResult {
  return { provider: "PAYPAL", ...values };
}

export function createPaypalAdapter(config: PaypalConfig): PaymentAdapter {
  const currency = settlementCurrency(config);
  return {
    create: async (input) => {
      const decimals = currencyDecimals(currency);
      // Convert the CNY order amount into the settlement currency, charging at
      // least the smallest payable unit (0.01 for two-decimal currencies).
      const settledMinor = Math.max(convertFromBaseMinor(input.amount, currency, config.exchangeRate), 1);
      const response = await paypalFetch(config, "/v2/checkout/orders", {
        method: "POST",
        headers: { "PayPal-Request-Id": `cffk-create-${input.orderNo}` },
        body: JSON.stringify({
          intent: "CAPTURE",
          purchase_units: [{
            reference_id: input.orderNo,
            custom_id: input.orderNo,
            description: input.subject.slice(0, 127),
            amount: { currency_code: currency, value: minorToAmount(settledMinor, currency).toFixed(decimals) },
          }],
          application_context: {
            return_url: input.returnUrl,
            cancel_url: input.returnUrl,
            shipping_preference: "NO_SHIPPING",
            user_action: "PAY_NOW",
          },
        }),
      });
      const body = await readPaypalObject(response);
      if (!response.ok) throw new PaypalError(`PAYPAL_CREATE_HTTP_${response.status}${paypalErrorDetail(body)}`);
      const order = body as PaypalOrder | null;
      const approveUrl = order?.links?.find((link) => link.rel === "approve")?.href ?? order?.links?.find((link) => link.rel === "payer-action")?.href;
      if (!order || typeof order.id !== "string" || !order.id || typeof approveUrl !== "string" || !approveUrl) throw new PaypalError("PAYPAL_CREATE_FAILED");
      return { mode: "redirect", url: approveUrl, paymentOrderNo: order.id, payableAmount: settledMinor };
    },
    verify: async ({ rawBody = "", headers }) => {
      let event: { event_type?: unknown; resource?: unknown };
      try { event = JSON.parse(rawBody); } catch { return result({ verified: false, status: "FAILED", message: "PAYPAL_INVALID_JSON" }); }
      const resource = event?.resource && typeof event.resource === "object" && !Array.isArray(event.resource) ? event.resource as Record<string, unknown> : null;
      if (typeof event?.event_type !== "string" || !event.event_type.trim() || !resource) {
        return result({ verified: false, status: "FAILED", message: "PAYPAL_INVALID_EVENT" });
      }
      const transmissionId = headers?.get("paypal-transmission-id") ?? "";
      const transmissionTime = headers?.get("paypal-transmission-time") ?? "";
      const certUrl = headers?.get("paypal-cert-url") ?? "";
      const authAlgo = headers?.get("paypal-auth-algo") ?? "";
      const transmissionSig = headers?.get("paypal-transmission-sig") ?? "";
      if (!transmissionId || !transmissionTime || !certUrl || !authAlgo || !transmissionSig) {
        return result({ verified: false, status: "FAILED", message: "PAYPAL_WEBHOOK_HEADERS_MISSING" });
      }
      const verifyResponse = await paypalFetch(config, "/v1/notifications/verify-webhook-signature", {
        method: "POST",
        body: JSON.stringify({
          transmission_id: transmissionId,
          transmission_time: transmissionTime,
          cert_url: certUrl,
          auth_algo: authAlgo,
          transmission_sig: transmissionSig,
          webhook_id: config.webhookId,
          webhook_event: event,
        }),
      });
      const verifyBody = await readPaypalObject(verifyResponse);
      if (!verifyResponse.ok || verifyBody?.verification_status !== "SUCCESS") {
        return result({ verified: false, status: "FAILED", message: "PAYPAL_WEBHOOK_VERIFY_FAILED" });
      }
      const eventType = event.event_type;
      if (eventType === "PAYMENT.CAPTURE.COMPLETED") {
        const capture = resource as PaypalCapture & { custom_id?: string; supplementary_data?: { related_ids?: { order_id?: string } } };
        const paypalOrderId = capture.supplementary_data?.related_ids?.order_id;
        let orderNo = typeof capture.custom_id === "string" && capture.custom_id ? capture.custom_id : undefined;
        if (!orderNo && paypalOrderId) {
          const order = await getOrder(config, paypalOrderId);
          orderNo = orderNoOf(order?.purchase_units?.[0]);
        }
        return result({ verified: true, orderNo, paymentOrderNo: paypalOrderId, amount: toOrderAmount(config, capture.amount), currency: "CNY", status: capture.status === "COMPLETED" ? "PAID" : "PENDING", message: "PAYPAL_CALLBACK" });
      }
      if (eventType === "CHECKOUT.ORDER.APPROVED") {
        const order = resource as PaypalOrder;
        const orderNo = orderNoOf(order.purchase_units?.[0]);
        if (typeof order.id !== "string" || !order.id) return result({ verified: true, orderNo, status: "PENDING", message: "PAYPAL_ORDER_ID_MISSING" });
        // Capture here as well as in query(): the buyer may never return to
        // the result page, and this webhook is the only other trigger.
        const capture = await captureApprovedOrder(config, order.id);
        if (!capture) return result({ verified: true, orderNo, paymentOrderNo: order.id, status: "PENDING", message: "PAYPAL_CAPTURE_PENDING" });
        return result({ verified: true, orderNo, paymentOrderNo: order.id, amount: toOrderAmount(config, capture.amount), currency: "CNY", status: "PAID", message: "PAYPAL_CALLBACK" });
      }
      if (eventType === "PAYMENT.CAPTURE.DENIED" || eventType === "PAYMENT.CAPTURE.DECLINED") {
        const capture = resource as PaypalCapture & { custom_id?: string; supplementary_data?: { related_ids?: { order_id?: string } } };
        return result({ verified: true, orderNo: typeof capture.custom_id === "string" && capture.custom_id ? capture.custom_id : undefined, paymentOrderNo: capture.supplementary_data?.related_ids?.order_id, status: "FAILED", message: "PAYPAL_CAPTURE_DENIED" });
      }
      return result({ verified: true, status: "PENDING", message: "PAYPAL_EVENT_IGNORED" });
    },
    query: async ({ orderNo, paymentOrderNo }): Promise<PaymentQueryResult> => {
      if (!paymentOrderNo) return result({ verified: false, orderNo, status: "PENDING", message: "PAYPAL_ORDER_ID_MISSING" });
      const order = await getOrder(config, paymentOrderNo);
      if (!order || orderNoOf(order.purchase_units?.[0]) !== orderNo) {
        return result({ verified: false, orderNo, paymentOrderNo, status: "PENDING", message: "PAYPAL_QUERY_FAILED" });
      }
      if (order.status === "COMPLETED") {
        const capture = completedCapture(order);
        if (!capture) return result({ verified: true, orderNo, paymentOrderNo, status: "PENDING", message: "PAYPAL_QUERY" });
        return result({ verified: true, orderNo, paymentOrderNo, amount: toOrderAmount(config, capture.amount), currency: "CNY", status: "PAID", message: "PAYPAL_QUERY" });
      }
      if (order.status === "APPROVED") {
        // The buyer approved on PayPal but capture has not run yet; capture
        // now, following the query-driven confirmation rhythm used for
        // Stripe redirect payments.
        const capture = await captureApprovedOrder(config, paymentOrderNo);
        if (!capture) return result({ verified: true, orderNo, paymentOrderNo, status: "PENDING", message: "PAYPAL_CAPTURE_PENDING" });
        return result({ verified: true, orderNo, paymentOrderNo, amount: toOrderAmount(config, capture.amount), currency: "CNY", status: "PAID", message: "PAYPAL_QUERY" });
      }
      return result({ verified: true, orderNo, paymentOrderNo, status: order.status === "VOIDED" ? "FAILED" : "PENDING", message: "PAYPAL_QUERY" });
    },
  };
}
