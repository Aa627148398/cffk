import { parseWxpayConfig, type WxpayConfig } from "@/lib/config-schemas";
import type { PaymentAdapter, PaymentNotifyResult, PaymentQueryResult } from "./types";

export class WxpayError extends Error {}

const WXPAY_API_BASE = "https://api.mch.weixin.qq.com";
const rsaAlgorithm = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" } as const;

function textEncoder(value: string) {
  return new TextEncoder().encode(value);
}

function fromBase64(value: string) {
  const normalized = value.replace(/\s/g, "").replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(normalized.padEnd(Math.ceil(normalized.length / 4) * 4, "="));
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

function toBase64(bytes: Uint8Array) {
  return btoa(String.fromCharCode(...bytes));
}

function keyBytes(value: string, label: string) {
  const expectedLabel = label.replaceAll(" ", "_");
  const normalized = value.replace(/\\n/g, "\n").trim();
  if (!normalized) throw new WxpayError(`WXPAY_${expectedLabel}_REQUIRED`);
  const pem = normalized.match(new RegExp(`^-----BEGIN ${label}-----([\\s\\S]+?)-----END ${label}-----$`));
  try {
    return fromBase64(pem ? pem[1] : normalized);
  } catch {
    throw new WxpayError(`WXPAY_${expectedLabel}_INVALID`);
  }
}

async function importPrivateKey(config: WxpayConfig) {
  try {
    return await crypto.subtle.importKey("pkcs8", keyBytes(config.privateKey, "PRIVATE KEY"), rsaAlgorithm, false, ["sign"]);
  } catch (error) {
    if (error instanceof WxpayError) throw error;
    throw new WxpayError("WXPAY_PRIVATE_KEY_INVALID");
  }
}

function readDerElement(bytes: Uint8Array, offset: number) {
  if (offset >= bytes.length) throw new WxpayError("WXPAY_PLATFORM_CERT_INVALID");
  const tag = bytes[offset]!;
  let cursor = offset + 1;
  if (cursor >= bytes.length) throw new WxpayError("WXPAY_PLATFORM_CERT_INVALID");
  const firstLength = bytes[cursor]!;
  cursor += 1;
  let length: number;
  if (firstLength < 0x80) {
    length = firstLength;
  } else {
    const count = firstLength & 0x7f;
    if (count === 0 || count > 4 || cursor + count > bytes.length) throw new WxpayError("WXPAY_PLATFORM_CERT_INVALID");
    length = 0;
    for (let index = 0; index < count; index += 1) {
      length = length * 256 + bytes[cursor]!;
      cursor += 1;
    }
  }
  if (cursor + length > bytes.length) throw new WxpayError("WXPAY_PLATFORM_CERT_INVALID");
  return { tag, contentStart: cursor, totalLength: cursor - offset + length };
}

/**
 * WebCrypto can only import a bare SPKI key, so when the configuration holds a
 * platform certificate the subjectPublicKeyInfo element is lifted out of the
 * X.509 DER structure (Certificate → tbsCertificate → …, subjectPublicKeyInfo).
 */
function extractSpkiFromCertificate(der: Uint8Array) {
  const certificate = readDerElement(der, 0);
  if (certificate.tag !== 0x30) throw new WxpayError("WXPAY_PLATFORM_CERT_INVALID");
  const tbs = readDerElement(der, certificate.contentStart);
  if (tbs.tag !== 0x30) throw new WxpayError("WXPAY_PLATFORM_CERT_INVALID");
  let offset = tbs.contentStart;
  if (readDerElement(der, offset).tag === 0xa0) offset += readDerElement(der, offset).totalLength;
  // Skip serialNumber, signature, issuer, validity and subject.
  for (let index = 0; index < 5; index += 1) offset += readDerElement(der, offset).totalLength;
  const spki = readDerElement(der, offset);
  if (spki.tag !== 0x30) throw new WxpayError("WXPAY_PLATFORM_CERT_INVALID");
  return der.slice(offset, offset + spki.totalLength);
}

async function importPlatformPublicKey(config: WxpayConfig) {
  const normalized = config.platformCert.replace(/\\n/g, "\n").trim();
  try {
    const spki = normalized.includes("-----BEGIN CERTIFICATE-----")
      ? extractSpkiFromCertificate(keyBytes(normalized, "CERTIFICATE"))
      : keyBytes(normalized, "PUBLIC KEY");
    return await crypto.subtle.importKey("spki", spki, rsaAlgorithm, false, ["verify"]);
  } catch (error) {
    if (error instanceof WxpayError) throw error;
    throw new WxpayError("WXPAY_PLATFORM_CERT_INVALID");
  }
}

function randomNonce() {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

async function signText(config: WxpayConfig, text: string) {
  const signature = await crypto.subtle.sign(rsaAlgorithm, await importPrivateKey(config), textEncoder(text));
  return toBase64(new Uint8Array(signature));
}

async function buildAuthorization(config: WxpayConfig, method: string, urlPath: string, body: string) {
  const timestamp = Math.floor(Date.now() / 1000).toString();
  const nonce = randomNonce();
  const signature = await signText(config, `${method}\n${urlPath}\n${timestamp}\n${nonce}\n${body}\n`);
  return `WECHATPAY2-SHA256-RSA2048 mchid="${config.mchId}",nonce_str="${nonce}",signature="${signature}",timestamp="${timestamp}",serial_no="${config.certSerial}"`;
}

async function verifySignature(config: WxpayConfig, timestamp: string, nonce: string, body: string, signature: string) {
  try {
    return await crypto.subtle.verify(rsaAlgorithm, await importPlatformPublicKey(config), fromBase64(signature), textEncoder(`${timestamp}\n${nonce}\n${body}\n`));
  } catch {
    return false;
  }
}

async function verifyResponseSignature(config: WxpayConfig, headers: Headers, body: string) {
  const timestamp = headers.get("Wechatpay-Timestamp");
  const nonce = headers.get("Wechatpay-Nonce");
  const signature = headers.get("Wechatpay-Signature");
  const serial = headers.get("Wechatpay-Serial");
  if (!timestamp || !nonce || !signature) return false;
  if (config.platformSerial && serial && serial !== config.platformSerial) return false;
  return verifySignature(config, timestamp, nonce, body, signature);
}

async function wxpayRequest(config: WxpayConfig, method: "GET" | "POST", path: string, body?: Record<string, unknown>) {
  const bodyText = body === undefined ? "" : JSON.stringify(body);
  const authorization = await buildAuthorization(config, method, path, bodyText);
  const response = await fetch(`${WXPAY_API_BASE}${path}`, {
    method,
    headers: { Accept: "application/json", "Content-Type": "application/json", Authorization: authorization },
    ...(body === undefined ? {} : { body: bodyText }),
  });
  const responseText = await response.text();
  // WeChat signs every API response; an unverifiable response is never trusted.
  if (!await verifyResponseSignature(config, response.headers, responseText)) throw new WxpayError("WXPAY_RESPONSE_VERIFY_FAILED");
  let parsed: Record<string, unknown> | null = null;
  if (responseText) {
    try {
      const value: unknown = JSON.parse(responseText);
      if (value && typeof value === "object" && !Array.isArray(value)) parsed = value as Record<string, unknown>;
    } catch {
      parsed = null;
    }
  }
  return { status: response.status, ok: response.ok, body: parsed };
}

function requireNotifyUrl(config: WxpayConfig, notifyUrl: string | undefined) {
  const resolved = notifyUrl?.trim() || config.notifyUrl?.trim();
  if (!resolved) throw new WxpayError("WXPAY_NOTIFY_URL_REQUIRED");
  return resolved;
}

function requireAmount(amount: number) {
  if (!Number.isInteger(amount) || amount <= 0) throw new WxpayError("WXPAY_AMOUNT_INVALID");
  return amount;
}

/**
 * 微信支付 out_trade_no 上限 32 字符，而 CFFK 订单号（generateOrderNo）是
 * "ORD" + 32 位十六进制 = 35 字符，直接提交会被微信以 PARAM_ERROR 拒绝；
 * 且微信的错误响应不带签名，在 wxpayRequest 里会先被误报成验签失败。
 * 映射规则：ORD 前缀订单号去掉前缀（恰好 32 字符），回调/查询时再补回；
 * 其它不超过 32 字符的订单号原样使用；更长的异常格式取末 32 字符兜底
 * （现行订单号只有 generateOrderNo 一种格式，此分支不会实际触发）。
 */
function toWxOutTradeNo(orderNo: string) {
  if (/^ORD[0-9a-f]{32}$/.test(orderNo)) return orderNo.slice(3);
  if (orderNo.length <= 32) return orderNo;
  return orderNo.slice(-32);
}

function fromWxOutTradeNo(wxOutTradeNo: string) {
  return /^[0-9a-f]{32}$/.test(wxOutTradeNo) ? `ORD${wxOutTradeNo}` : wxOutTradeNo;
}

function tradeStateStatus(tradeState: unknown) {
  if (tradeState === "SUCCESS") return "PAID" as const;
  if (tradeState === "CLOSED" || tradeState === "REVOKED" || tradeState === "PAYERROR") return "FAILED" as const;
  return "PENDING" as const;
}

function errorCode(body: Record<string, unknown> | null, status: number) {
  return typeof body?.code === "string" ? body.code : String(status);
}

export async function createWxpayPayment(input: {
  configJson: string;
  orderNo: string;
  amount: number;
  subject: string;
  notifyUrl?: string;
}) {
  const config = parseWxpayConfig(input.configJson);
  const notifyUrl = requireNotifyUrl(config, input.notifyUrl);
  const amount = requireAmount(input.amount);
  const { status, ok, body } = await wxpayRequest(config, "POST", "/v3/pay/transactions/native", {
    appid: config.appId,
    mchid: config.mchId,
    description: input.subject.slice(0, 127),
    out_trade_no: toWxOutTradeNo(input.orderNo),
    notify_url: notifyUrl,
    amount: { total: amount, currency: "CNY" },
  });
  const codeUrl = typeof body?.code_url === "string" ? body.code_url : "";
  if (!ok || !codeUrl) throw new WxpayError(`WXPAY_CREATE_FAILED:${errorCode(body, status)}`);
  return { mode: "qr" as const, qrCode: codeUrl, paymentOrderNo: input.orderNo };
}

/**
 * JSAPI 下单（未接入 PaymentAdapter.create）。
 *
 * 前置条件：JSAPI 下单必须带买家 openid，而 PaymentAdapter.create 的合同
 * 入参没有 openid。checkout 侧需先引导买家在已绑定公众号内打开收银台、
 * 走公众号 OAuth（snsapi_base）拿到 openid，再把 openid 传入本函数。
 * 本函数完成 JSAPI 下单并按微信要求组装前端调起参数（含 paySign 签名），
 * 不负责 OAuth 跳转本身。
 */
export async function createWxpayJsapiPayment(input: {
  configJson: string;
  orderNo: string;
  amount: number;
  subject: string;
  notifyUrl?: string;
  openid: string;
}) {
  const config = parseWxpayConfig(input.configJson);
  const notifyUrl = requireNotifyUrl(config, input.notifyUrl);
  const amount = requireAmount(input.amount);
  if (!input.openid?.trim()) throw new WxpayError("WXPAY_OPENID_REQUIRED");
  const { status, ok, body } = await wxpayRequest(config, "POST", "/v3/pay/transactions/jsapi", {
    appid: config.appId,
    mchid: config.mchId,
    description: input.subject.slice(0, 127),
    out_trade_no: toWxOutTradeNo(input.orderNo),
    notify_url: notifyUrl,
    amount: { total: amount, currency: "CNY" },
    payer: { openid: input.openid },
  });
  const prepayId = typeof body?.prepay_id === "string" ? body.prepay_id : "";
  if (!ok || !prepayId) throw new WxpayError(`WXPAY_JSAPI_CREATE_FAILED:${errorCode(body, status)}`);
  const timeStamp = Math.floor(Date.now() / 1000).toString();
  const nonceStr = randomNonce();
  const packageValue = `prepay_id=${prepayId}`;
  const paySign = await signText(config, `${config.appId}\n${timeStamp}\n${nonceStr}\n${packageValue}\n`);
  return {
    prepayId,
    paymentOrderNo: input.orderNo,
    invoke: { appId: config.appId, timeStamp, nonceStr, package: packageValue, signType: "RSA" as const, paySign },
  };
}

export async function queryWxpayPayment(configJson: string, orderNo: string, _amount: number): Promise<PaymentQueryResult> {
  const config = parseWxpayConfig(configJson);
  const failure = (message: string): PaymentQueryResult => ({ provider: "WXPAY", verified: false, orderNo, status: "PENDING", message });
  try {
    const path = `/v3/pay/transactions/out-trade-no/${encodeURIComponent(toWxOutTradeNo(orderNo))}?mchid=${encodeURIComponent(config.mchId)}`;
    const { status, ok, body } = await wxpayRequest(config, "GET", path);
    if (status === 404 && body?.code === "ORDER_NOT_EXIST") {
      return { provider: "WXPAY", verified: true, orderNo, paymentOrderNo: orderNo, status: "PENDING", message: "WXPAY_TRADE_NOT_EXIST" };
    }
    if (!ok || !body || body.out_trade_no !== toWxOutTradeNo(orderNo)) return failure("WXPAY_QUERY_FAILED");
    const amounts = body.amount as { total?: unknown; currency?: unknown } | undefined;
    return {
      provider: "WXPAY",
      verified: true,
      orderNo,
      paymentOrderNo: typeof body.transaction_id === "string" ? body.transaction_id : orderNo,
      amount: typeof amounts?.total === "number" && Number.isInteger(amounts.total) ? amounts.total : undefined,
      currency: typeof amounts?.currency === "string" ? amounts.currency : undefined,
      status: tradeStateStatus(body.trade_state),
      message: "WXPAY_QUERY",
    };
  } catch {
    return failure("WXPAY_QUERY_FAILED");
  }
}

export async function decryptWxpayResource(apiV3Key: string, resource: { ciphertext: string; nonce: string; associated_data?: string }) {
  const keyRaw = textEncoder(apiV3Key);
  if (keyRaw.length !== 32) throw new WxpayError("WXPAY_API_V3_KEY_INVALID");
  const key = await crypto.subtle.importKey("raw", keyRaw, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: textEncoder(resource.nonce), additionalData: textEncoder(resource.associated_data ?? "") },
    key,
    fromBase64(resource.ciphertext),
  );
  return new TextDecoder().decode(plaintext);
}

function notifyResult(values: Partial<PaymentNotifyResult> & Pick<PaymentNotifyResult, "verified" | "status" | "message">): PaymentNotifyResult {
  return { provider: "WXPAY", ...values };
}

export async function verifyWxpayCallback(configJson: string, input: { rawBody?: string; headers?: Headers }): Promise<PaymentNotifyResult> {
  const config = parseWxpayConfig(configJson);
  const rawBody = input.rawBody ?? "";
  const headers = input.headers;
  const timestamp = headers?.get("Wechatpay-Timestamp");
  const nonce = headers?.get("Wechatpay-Nonce");
  const signature = headers?.get("Wechatpay-Signature");
  const serial = headers?.get("Wechatpay-Serial");
  if (!rawBody || !timestamp || !nonce || !signature || !serial) return notifyResult({ verified: false, status: "FAILED", message: "WXPAY_CALLBACK_INVALID" });
  if (serial !== config.platformSerial) return notifyResult({ verified: false, status: "FAILED", message: "WXPAY_CALLBACK_SERIAL_MISMATCH" });
  if (!/^\d+$/.test(timestamp) || Math.abs(Date.now() / 1000 - Number(timestamp)) > 300) return notifyResult({ verified: false, status: "FAILED", message: "WXPAY_CALLBACK_TIMESTAMP_EXPIRED" });
  if (!await verifySignature(config, timestamp, nonce, rawBody, signature)) return notifyResult({ verified: false, status: "FAILED", message: "WXPAY_CALLBACK_VERIFY_FAILED" });

  let envelope: { resource?: { algorithm?: unknown; ciphertext?: unknown; associated_data?: unknown; nonce?: unknown } };
  try {
    envelope = JSON.parse(rawBody) as typeof envelope;
  } catch {
    return notifyResult({ verified: false, status: "FAILED", message: "WXPAY_CALLBACK_INVALID" });
  }
  const resource = envelope.resource;
  if (!resource || resource.algorithm !== "AEAD_AES_256_GCM" || typeof resource.ciphertext !== "string" || typeof resource.nonce !== "string") {
    return notifyResult({ verified: false, status: "FAILED", message: "WXPAY_CALLBACK_INVALID" });
  }
  let transaction: { mchid?: unknown; appid?: unknown; out_trade_no?: unknown; transaction_id?: unknown; trade_state?: unknown; amount?: { total?: unknown; currency?: unknown } };
  try {
    const plaintext = await decryptWxpayResource(config.apiV3Key, {
      ciphertext: resource.ciphertext,
      nonce: resource.nonce,
      associated_data: typeof resource.associated_data === "string" ? resource.associated_data : undefined,
    });
    transaction = JSON.parse(plaintext) as typeof transaction;
  } catch {
    return notifyResult({ verified: false, status: "FAILED", message: "WXPAY_CALLBACK_DECRYPT_FAILED" });
  }
  const orderNo = typeof transaction.out_trade_no === "string" ? fromWxOutTradeNo(transaction.out_trade_no) : undefined;
  if (!orderNo || transaction.mchid !== config.mchId || transaction.appid !== config.appId) {
    return notifyResult({ verified: false, orderNo, status: "FAILED", message: "WXPAY_CALLBACK_MERCHANT_MISMATCH" });
  }
  const total = transaction.amount?.total;
  return notifyResult({
    verified: true,
    orderNo,
    paymentOrderNo: typeof transaction.transaction_id === "string" ? transaction.transaction_id : undefined,
    amount: typeof total === "number" && Number.isInteger(total) ? total : undefined,
    currency: typeof transaction.amount?.currency === "string" ? transaction.amount.currency : undefined,
    status: tradeStateStatus(transaction.trade_state),
    message: "WXPAY_CALLBACK",
  });
}

/**
 * 退款申请（仅导出，暂未接线）：支付体系目前没有统一的退款调用点
 * （PaymentAdapter 合同不含 refund），需要退款时由后续的退款流程直接
 * 调用本函数，或先给合同加 refund 再统一接线。
 */
export async function refundWxpayPayment(input: {
  configJson: string;
  orderNo: string;
  refundNo: string;
  /** 本次退款金额，单位分，必须小于等于订单总金额。 */
  amount: number;
  /** 订单总金额，单位分。 */
  total: number;
  reason?: string;
  notifyUrl?: string;
}) {
  const config = parseWxpayConfig(input.configJson);
  if (!Number.isInteger(input.amount) || input.amount <= 0 || !Number.isInteger(input.total) || input.total <= 0 || input.amount > input.total) {
    throw new WxpayError("WXPAY_REFUND_AMOUNT_INVALID");
  }
  const notifyUrl = input.notifyUrl?.trim() || config.notifyUrl?.trim();
  const { status, ok, body } = await wxpayRequest(config, "POST", "/v3/refund/domestic/refunds", {
    out_trade_no: toWxOutTradeNo(input.orderNo),
    out_refund_no: input.refundNo,
    ...(input.reason?.trim() ? { reason: input.reason.trim().slice(0, 80) } : {}),
    ...(notifyUrl ? { notify_url: notifyUrl } : {}),
    amount: { refund: input.amount, total: input.total, currency: "CNY" },
  });
  if (!ok || !body || typeof body.refund_id !== "string") throw new WxpayError(`WXPAY_REFUND_FAILED:${errorCode(body, status)}`);
  return {
    refundId: body.refund_id,
    refundNo: typeof body.out_refund_no === "string" ? body.out_refund_no : input.refundNo,
    status: typeof body.status === "string" ? body.status : "",
    raw: body,
  };
}

export function createWxpayAdapter(config: WxpayConfig): PaymentAdapter {
  const configJson = JSON.stringify(config);
  return {
    create: (input) => createWxpayPayment({ configJson, orderNo: input.orderNo, amount: input.amount, subject: input.subject, notifyUrl: input.notifyUrl }),
    verify: ({ payload, rawBody, rawBodyBytes, headers }) => verifyWxpayCallback(configJson, {
      rawBody: rawBody ?? (rawBodyBytes ? new TextDecoder().decode(rawBodyBytes) : payload.__raw_body),
      headers,
    }),
    query: ({ orderNo, amount }) => queryWxpayPayment(configJson, orderNo, amount),
  };
}
