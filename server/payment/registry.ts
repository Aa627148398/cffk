import { createProviderAdapter } from "./providers";
import type { PaymentAdapter } from "./types";
import { validateJsonFormValues, type JsonFormFieldDefinition, type JsonFormValues } from "@/lib/json-form-values";
import type { CurrencyCode } from "@/lib/money";
import {
  parseAlipayConfig,
  parseBepusdtConfig,
  parseEpayConfig,
  parseHashpayConfig,
  parsePaypalConfig,
  parsePerpayConfig,
  parseStripeConfig,
  parseWxpayConfig,
  type PaymentProviderConfig,
} from "@/lib/config-schemas";

export type PaymentProviderKind = "ALIPAY" | "EPAY" | "BEPUSDT" | "STRIPE" | "HASHPAY" | "PERPAY" | "PAYPAL" | "WXPAY";
export type PaymentChannel = "web" | "wap" | "face_to_face" | "alipay" | "wxpay";


export type ProviderDefinition = {
  provider: PaymentProviderKind;
  title: string;
  schemaVersion: 1;
  fields: JsonFormFieldDefinition[];
  defaults: JsonFormValues;
  parseConfig: (json: string) => PaymentProviderConfig;
  getChannels: (config: PaymentProviderConfig) => PaymentChannel[];
  createAdapter: (config: Record<string, unknown>) => PaymentAdapter;

  /** `config` means the provider settles in the currency configured in its own settings. */
  supportedCurrencies: readonly CurrencyCode[] | "config";

  callbackResponse: "text" | "json";
};

const common = {
  notifyUrl: { key: "notifyUrl", label: "回调地址", type: "url" as const, required: true },
  returnUrl: { key: "returnUrl", label: "返回地址", type: "url" as const, required: true },
};

export const paymentProviderDefinitions: Record<PaymentProviderKind, ProviderDefinition> = {
  ALIPAY: {
    provider: "ALIPAY",
    title: "支付宝",
    schemaVersion: 1,
    fields: [
      { key: "modes", label: "支付模式", type: "multi_select", required: true, min: 1, options: [{ label: "网页/H5", value: "web" }, { label: "当面付", value: "face_to_face" }] },
      { key: "baseUrl", label: "网关地址", type: "url", required: true },
      { key: "appId", label: "应用 ID", type: "text", required: true },
      { key: "sellerId", label: "商户 PID / seller_id", type: "text", required: true },
      { key: "privateKey", label: "应用私钥", type: "textarea", required: true, secret: true },
      { key: "alipayPublicKey", label: "支付宝公钥", type: "textarea", required: true, secret: true },
      common.notifyUrl,
      common.returnUrl,
    ],
    defaults: { schemaVersion: 1, modes: ["web"], baseUrl: "https://openapi.alipay.com", appId: "", sellerId: "", notifyUrl: "", returnUrl: "" },
    parseConfig: parseAlipayConfig,
    getChannels: (config) => {
      if (config.schemaVersion !== 1 || !("modes" in config)) return [];
      const channels: PaymentChannel[] = [];
      for (const mode of config.modes) {
        // "web" mode covers both desktop page pay and mobile wap pay; the
        // adapter picks alipay.trade.page.pay vs alipay.trade.wap.pay by channel.
        if (mode === "web") channels.push("web", "wap");
        else channels.push("face_to_face");
      }
      return channels;
    },
    createAdapter: (config) => createProviderAdapter("ALIPAY", config),
    supportedCurrencies: ["CNY"],

    callbackResponse: "text",
  },
  EPAY: {
    provider: "EPAY",
    title: "易支付",
    schemaVersion: 1,
    fields: [
      { key: "baseUrl", label: "网关地址", type: "url", required: true, description: "V1（MD5）请求 {网关}/submit.php；V2（RSA）请求 {网关}/api/pay/create。" },
      { key: "pid", label: "商户 PID", type: "text", required: true },
      { key: "signType", label: "接口版本", type: "select", required: true, options: [{ label: "V1（MD5，旧接口）", value: "MD5" }, { label: "V2（RSA-SHA256，推荐）", value: "RSA" }] },
      { key: "key", label: "商户密钥（MD5）", type: "password", required: true, secret: true, visibleWhen: { key: "signType", in: ["MD5"] } },
      { key: "merchantPrivateKey", label: "商户私钥（RSA）", type: "textarea", required: true, secret: true, visibleWhen: { key: "signType", in: ["RSA"] }, description: "商户后台 API 信息页生成的商户私钥，支持裸 Base64 或 PKCS#8 PEM（不支持 PKCS#1）。" },
      { key: "platformPublicKey", label: "平台公钥（RSA）", type: "textarea", required: true, visibleWhen: { key: "signType", in: ["RSA"] }, description: "用于校验平台响应和异步通知签名；若创建支付报签名失败，请确认商户后台已开通 RSA 并复制最新公钥。" },
      { key: "epayChannels", label: "支付子渠道", type: "multi_select", required: true, min: 1, options: [{ label: "支付宝", value: "alipay" }, { label: "微信", value: "wxpay" }] },
      common.notifyUrl,
      common.returnUrl,
    ],
    defaults: { schemaVersion: 1, baseUrl: "", pid: "", signType: "MD5", epayChannels: ["alipay", "wxpay"], notifyUrl: "", returnUrl: "" },
    parseConfig: parseEpayConfig,
    getChannels: (config) => "epayChannels" in config ? config.epayChannels : [],
    createAdapter: (config) => createProviderAdapter("EPAY", config),
    supportedCurrencies: ["CNY"],
    callbackResponse: "text",
  },
  BEPUSDT: {
    provider: "BEPUSDT",
    title: "BEpusdt",
    schemaVersion: 1,
    fields: [{ key: "baseUrl", label: "网关地址", type: "url", required: true }, { key: "appSecret", label: "应用密钥", type: "password", required: true, secret: true }, common.notifyUrl, common.returnUrl],
    defaults: { schemaVersion: 1, baseUrl: "", appSecret: "", notifyUrl: "", returnUrl: "" },
    parseConfig: parseBepusdtConfig,
    getChannels: () => [],
    createAdapter: (config) => createProviderAdapter("BEPUSDT", config),
    supportedCurrencies: ["CNY"],
    callbackResponse: "text",
  },
  STRIPE: {
    provider: "STRIPE",
    title: "Stripe",
    schemaVersion: 1,
    fields: [{ key: "secretKey", label: "Secret Key", type: "password", required: true, secret: true }, { key: "webhookSecret", label: "Webhook Secret", type: "password", required: true, secret: true }, { key: "currency", label: "币种", type: "select", required: true, options: [{ label: "CNY", value: "cny" }, { label: "USD", value: "usd" }, { label: "TWD", value: "twd" }, { label: "JPY", value: "jpy" }, { label: "EUR", value: "eur" }, { label: "GBP", value: "gbp" }] }, common.notifyUrl, common.returnUrl],
    defaults: { schemaVersion: 1, secretKey: "", webhookSecret: "", currency: "cny", notifyUrl: "", returnUrl: "" },
    parseConfig: parseStripeConfig,
    getChannels: () => [],
    createAdapter: (config) => createProviderAdapter("STRIPE", config),
    supportedCurrencies: "config",
    callbackResponse: "text",
  },
  PAYPAL: {
    provider: "PAYPAL",
    title: "PayPal",
    schemaVersion: 1,
    fields: [
      { key: "clientId", label: "Client ID", type: "text", required: true },
      { key: "clientSecret", label: "Client Secret", type: "password", required: true, secret: true },
      { key: "webhookId", label: "Webhook ID", type: "text", required: true, description: "在 PayPal 开发者后台为下方回调地址创建 Webhook 后得到的 ID，用于校验通知签名。" },
      { key: "environment", label: "环境", type: "select", required: true, options: [{ label: "Live（正式）", value: "live" }, { label: "Sandbox（沙盒）", value: "sandbox" }] },
      { key: "settlementCurrency", label: "结算币种", type: "select", required: true, options: [{ label: "USD", value: "USD" }, { label: "EUR", value: "EUR" }, { label: "GBP", value: "GBP" }, { label: "JPY", value: "JPY" }, { label: "TWD", value: "TWD" }] },
      { key: "exchangeRate", label: "汇率", type: "number", required: true, description: "店内金额为人民币，下单时按此汇率换算为结算币种：1 人民币 = 汇率 × 结算币种（结算 USD 时约填 0.14）。" },
      common.notifyUrl,
      common.returnUrl,
    ],
    defaults: { schemaVersion: 1, clientId: "", clientSecret: "", webhookId: "", environment: "live", settlementCurrency: "USD", exchangeRate: 0.14, notifyUrl: "", returnUrl: "" },
    parseConfig: parsePaypalConfig,
    getChannels: () => ["web"],
    createAdapter: (config) => createProviderAdapter("PAYPAL", config),
    // Orders stay CNY-denominated; the adapter converts to the settlement
    // currency when creating the PayPal order.
    supportedCurrencies: ["CNY"],
    callbackResponse: "text",
  },
  HASHPAY: {
    provider: "HASHPAY",
    title: "HashPay",
    schemaVersion: 1,
    fields: [{ key: "baseUrl", label: "网关地址", type: "url", required: true }, { key: "merchantId", label: "商户 ID", type: "text", required: true }, { key: "privateKey", label: "PKCS#8 私钥", type: "textarea", required: true, secret: true }, { key: "currency", label: "币种", type: "text", required: true }, common.notifyUrl, common.returnUrl],
    defaults: { schemaVersion: 1, baseUrl: "", merchantId: "", privateKey: "", currency: "CNY", notifyUrl: "", returnUrl: "" },
    parseConfig: parseHashpayConfig,
    getChannels: () => [],
    createAdapter: (config) => createProviderAdapter("HASHPAY", config),
    supportedCurrencies: "config",
    callbackResponse: "text",
  },
  PERPAY: {
    provider: "PERPAY", title: "PerPay", schemaVersion: 1,
    fields: [{ key: "baseUrl", label: "PerPay 地址", type: "url", required: true }, { key: "apiSecret", label: "API Secret", type: "password", required: true, secret: true }, { key: "webhookSecret", label: "Webhook Secret", type: "password", required: true, secret: true }, common.notifyUrl, common.returnUrl],
    defaults: { schemaVersion: 1, baseUrl: "", apiSecret: "", webhookSecret: "", notifyUrl: "", returnUrl: "" },
    parseConfig: parsePerpayConfig, getChannels: () => [], createAdapter: (config) => createProviderAdapter("PERPAY", config), callbackResponse: "json",
    supportedCurrencies: ["CNY"],
  },
  WXPAY: {
    provider: "WXPAY",
    title: "微信支付",
    schemaVersion: 1,
    fields: [
      { key: "mchId", label: "商户号", type: "text", required: true },
      { key: "appId", label: "绑定 APPID", type: "text", required: true },
      { key: "certSerial", label: "商户证书序列号", type: "text", required: true },
      { key: "privateKey", label: "商户私钥（PKCS#8 PEM）", type: "textarea", required: true, secret: true },
      { key: "apiV3Key", label: "APIv3 密钥", type: "password", required: true, secret: true, description: "商户平台 API 安全中设置的 32 位 APIv3 密钥，用于解密支付回调。" },
      { key: "platformCert", label: "平台证书 / 微信支付公钥（PEM）", type: "textarea", required: true, secret: true, description: "微信支付平台证书 PEM 或微信支付公钥 PEM，二选一，用于校验微信支付的响应与回调签名。" },
      { key: "platformSerial", label: "平台证书序列号 / 公钥 ID", type: "text", required: true, description: "平台证书序列号，或微信支付公钥模式下的公钥 ID（PUB_KEY_ID_ 开头）。" },
      common.notifyUrl,
      common.returnUrl,
    ],
    defaults: { schemaVersion: 1, mchId: "", appId: "", certSerial: "", privateKey: "", apiV3Key: "", platformCert: "", platformSerial: "", notifyUrl: "", returnUrl: "" },
    parseConfig: parseWxpayConfig,
    getChannels: () => ["wxpay"],
    createAdapter: (config) => createProviderAdapter("WXPAY", config),
    supportedCurrencies: ["CNY"],
    callbackResponse: "text",
  },
};

const paymentNotifyPaths: Partial<Record<PaymentProviderKind, string>> = {
  ALIPAY: "/api/payments/alipay/notify",
  EPAY: "/api/payments/epay/notify",
  BEPUSDT: "/api/payments/bepusdt/notify",
  STRIPE: "/api/payments/stripe/notify",
  HASHPAY: "/api/payments/hashpay/notify",
  PERPAY: "/api/payments/perpay/notify",
  PAYPAL: "/api/payments/paypal/notify",
  WXPAY: "/api/payments/wxpay/notify",
};

export function getProviderDefinition(provider: string) {
  return paymentProviderDefinitions[provider as PaymentProviderKind];
}

export function getPaymentUrlPaths(provider: PaymentProviderKind) {
  return {
    notifyUrl: paymentNotifyPaths[provider] ?? "",
    returnUrl: "/payment-result",
  };
}

export function getPaymentUrlDefaults(provider: PaymentProviderKind, siteUrl: string | null | undefined) {
  if (!siteUrl) return { notifyUrl: "", returnUrl: "" };
  const origin = new URL(siteUrl).origin;
  const paths = getPaymentUrlPaths(provider);
  return {
    notifyUrl: `${origin}${paths.notifyUrl}`,
    returnUrl: `${origin}${paths.returnUrl}`,
  };
}

export function resolvePaymentUrls(provider: PaymentProviderKind, siteUrl: string | null | undefined, values: Record<string, unknown>) {
  if (!siteUrl) return { notifyUrl: "", returnUrl: "" };
  const origin = new URL(siteUrl).origin;
  const paths = getPaymentUrlPaths(provider);
  const rawReturnUrl = typeof values.returnUrl === "string" && values.returnUrl.trim() ? values.returnUrl.trim() : paths.returnUrl;
  let returnPath: string;
  try {
    const url = new URL(rawReturnUrl, `${origin}/`);
    returnPath = `${url.pathname}${url.search}${url.hash}`;
  } catch {
    returnPath = paths.returnUrl;
  }
  return {
    notifyUrl: `${origin}${paths.notifyUrl}`,
    returnUrl: new URL(returnPath, `${origin}/`).toString(),
  };
}

export function getPaymentNotifyPath(provider: PaymentProviderKind) {
  return paymentNotifyPaths[provider] ?? "";
}

export function parseProviderConfig(provider: string, configJson: string) {
  const definition = getProviderDefinition(provider);
  if (!definition) throw new Error("PAYMENT_PROVIDER_NOT_IMPLEMENTED");
  let value: unknown;
  try { value = JSON.parse(configJson); } catch { throw new Error("PAYMENT_CONFIG_INVALID"); }
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("PAYMENT_CONFIG_INVALID");
  const allowed = new Set(["schemaVersion", ...definition.fields.map((field) => field.key)]);
  if (Object.keys(value).some((key) => !allowed.has(key))) throw new Error("PAYMENT_CONFIG_INVALID");
  // Validate against the same defaults the admin form pre-fills so fields added
  // after a configuration was stored do not invalidate it.
  validateJsonFormValues(definition.fields, { ...definition.defaults, ...(value as Record<string, unknown>) });
  return definition.parseConfig(configJson);
}

export function validateProviderRegistry() {
  const providers = Object.keys(paymentProviderDefinitions);
  if (new Set(providers).size !== providers.length) throw new Error("PAYMENT_PROVIDER_REGISTRY_DUPLICATE");
  for (const [provider, definition] of Object.entries(paymentProviderDefinitions)) {
    if (definition.provider !== provider || definition.schemaVersion !== 1 || definition.fields.some((field) => !field.key.trim())) throw new Error("PAYMENT_PROVIDER_REGISTRY_INVALID");
  }
  return true;
}

validateProviderRegistry();
