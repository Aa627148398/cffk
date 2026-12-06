import assert from "node:assert/strict";
import { createCipheriv, generateKeyPairSync, sign as signData, verify as verifyData } from "node:crypto";
// @ts-expect-error Tests run with Bun, while this project intentionally omits Bun's global type package.
import { test } from "bun:test";
import { parseWxpayConfig } from "../../lib/config-schemas";
import { normalizePaymentCallbackPayload } from "../../server/payment/callback-payload";
import { createProviderAdapter } from "../../server/payment/providers";
import { getPaymentUrlDefaults, parseProviderConfig, paymentProviderDefinitions } from "../../server/payment/registry";
import { createWxpayJsapiPayment, decryptWxpayResource, refundWxpayPayment } from "../../server/payment/wxpay";

const merchantKeyPair = generateKeyPairSync("rsa", { modulusLength: 2048 });
const merchantPrivateKey = merchantKeyPair.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
const merchantPublicKey = merchantKeyPair.publicKey.export({ type: "spki", format: "pem" }).toString();

const platformKeyPair = generateKeyPairSync("rsa", { modulusLength: 2048 });
const platformPrivateKey = platformKeyPair.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
const platformPublicKey = platformKeyPair.publicKey.export({ type: "spki", format: "pem" }).toString();

// Throwaway self-signed fixture (generated for these tests only) used to prove
// the platform-certificate PEM path can extract the SPKI public key.
const platformCertSerial = "1E87600E0E945B64E83E208F1943FC96CCB55A4E";
const platformCertPem = `-----BEGIN CERTIFICATE-----
MIIDHTCCAgWgAwIBAgIUHodgDg6UW2ToPiCPGUP8lsy1Wk4wDQYJKoZIhvcNAQEL
BQAwHjEcMBoGA1UEAwwTV3hwYXkgVGVzdCBQbGF0Zm9ybTAeFw0yNjEyMDYxMTIw
MjJaFw0zNjEyMDMxMTIwMjJaMB4xHDAaBgNVBAMME1d4cGF5IFRlc3QgUGxhdGZv
cm0wggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQC+md5BXtcFz2R2WRYZ
2ntCMagjHIbM84uDKTa0F8bqG1doisyz+6P6rON9KPvmM5H36c52VSItw4aNMPxh
BkZpAH7dWMq04SSXHJRzqWX7saKJ2LRBxRmlpp51wPLGu13dWDEtAquabkx2p+Tc
aF+FrxuPRg15gZj3++BS+QhMsS+7+4hIppojBbr+I1WWp6TReiEQW+Rt/+Ij5CMz
y5+68nwbxUJi14XbXNjalXUNjjuQ1BPUAMCNcC92usKSsPJb+GK9uhbdigVxr0+i
j8Jx7sj5+sokBykF9XeVNYyVj9FEETXwNyqJM6AHldpR24YjE+0bESKsP9PuFiWe
enrzAgMBAAGjUzBRMB0GA1UdDgQWBBTC5vMtexKOAdhUJuPJGQvKnEUqnDAfBgNV
HSMEGDAWgBTC5vMtexKOAdhUJuPJGQvKnEUqnDAPBgNVHRMBAf8EBTADAQH/MA0G
CSqGSIb3DQEBCwUAA4IBAQBLoCRn7Uy5LtjT4JfvZFImoLHwH8bowDZV2v1Ansq1
jOg6KF+gqZM+f+vbdPt6EhqQ77oNFc/VKGbhqu+JpgVaCvUVXBUERL7LyX6dWwH+
/jeAhjTlDE2NVoZKmLEUylXn9/Rmzj1A2tRAqclZAj2Slgzzk6GeYpL9pn2YLTqH
/lOhStrWlGPezAFpqPuqXV17EiqcU82I1O5jTwGaxHBy4sPiIk47zFI0EZlOFx5P
2PtrYHFu6kwP3XAC9tfE2WRAdM7NzNPk4M578KnmQKXllLR6Exfkw8z6XInOW9t9
DnKbXXecD73Yr52M8BZpyp6KHtrh2053FNq7BwX0ru2x
-----END CERTIFICATE-----`;
const platformCertKeyPem = `-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC+md5BXtcFz2R2WRYZ
2ntCMagjHIbM84uDKTa0F8bqG1doisyz+6P6rON9KPvmM5H36c52VSItw4aN
MPxhBkZpAH7dWMq04SSXHJRzqWX7saKJ2LRBxRmlpp51wPLGu13dWDEtAquabkx2
p+TcaF+FrxuPRg15gZj3++BS+QhMsS+7+4hIppojBbr+I1WWp6TReiEQW+Rt/+Ij
5CMzy5+68nwbxUJi14XbXNjalXUNjjuQ1BPUAMCNcC92usKSsPJb+GK9uhbdigVx
r0+ij8Jx7sj5+sokBykF9XeVNYyVj9FEETXwNyqJM6AHldpR24YjE+0bESKsP9Pu
FiWeenrzAgMBAAECggEAJNVlbyqd0SCgIILc04g2U7d277oejtLt/h3j1W/W3/0C
qlBQeOPDb7kjiVd3PqhuqANGA/Y10bQ8d2KlEzb8OmR/H9V97vCnepBqW+O7sqVE
bPE0/JTTfQCzFLyB7kfdPt5BOpqOgRyZqECP6Mw+0X3ijJCUIAwcfKfvVPmNUgyC
UOtwmVMEYiR0/7AtNsoRwyO/e1mJPC/3/XuSDwbpPYnNGDGEu8YF6yBsSx9ePdJd
dhtRcH6vqk6nBGJohbtHTTrTajKan4oG3uDtalgrvnRw9tdJG71m6KfgmmK0FWHX
dQdLu5qGBesCJsoMo0EufrMk1IclsIMwiWU3AdFvuQKBgQDqFJhXraKMAZjhNDoK
LNjJ9b+E3L7h86t/8UTuqpHMX0bUxx7zqnDft64KB39k1lhGjm1+gJ1mU3aXBcVE
HKbjwSULCvaAvVHFpUQ/tALrXBKTY3mx/gCQ8tkDNXFMWp3/jmuPOFFfzqM70/+8
PB8YhVSPxFvlonZxSYjciMdXpwKBgQDQcvrHPSx8y2au0AMb2jU0Dgypwz9zg/zG
qxny7qLT5Q8Hccjfn2wiCw5oZLBIWAZUPo9C65xuZjxFsA5RUn0CPoeSDaRhgg8B
izbtLgxSrSby//3pakZ+ueT7/870U/hUwRe9QhHdPDDIGWLT+is974mRDPiA5pkT
Jxf68J6r1QKBgQDIb0wnP4nA4pk6tRLBpbcX7/LHXJGiPpjqW/iPeMSRQEARcFND
h/1QwyImelcOTC+Yctq1CII+nVcdaBaLBRGuUbNbak662+FKIQJ4nbYmPFe3luUc
kQeBFkDWa4uROsKxkgztvOaI6BKD5zrCvqRNxdUrqZKa5esPhEzJseEnXwKBgFcU
UXM+OQGBL0pEF6hhBezTGbMpn64wKz8LZ3G3A0ql3BtuC05wGQo3uDMgLQxryWkU
IWEBcH4mM3OhUrniTdrMKHJ5RHx/iqlIcQ+wNvGq6CSHkJkcDosOOXyUpu4mzg0K
BVLI8RGM/Yv6HvETB1F+aeewlXez3arEoB3yuzZpAoGAX8uVLH72W5qOuFWCRJuw
rLYa2+OMBTbt27fjPmg2kDH+04Omv8dppB587285iuiryqwfpqJrX8b9q1Ady13X
vB/h/N4s44BQjlN8YHrey3zBvVLeQN6ZOmCjjGxgel4LKx33FsMfU1oa2Y+LxPdd
AfmUhBbc4h3A6em4uhto/cw=
-----END PRIVATE KEY-----`;

const apiV3Key = "0123456789abcdef0123456789abcdef";

const wxpayConfig = {
  schemaVersion: 1,
  mchId: "1230000109",
  appId: "wx1234567890abcdef",
  certSerial: "MERCHANT-CERT-SERIAL",
  privateKey: merchantPrivateKey,
  apiV3Key,
  platformCert: platformPublicKey,
  platformSerial: "PLATFORM-SERIAL-1",
  notifyUrl: "https://shop.example/api/payments/wxpay/notify",
  returnUrl: "https://shop.example/payment-result",
};

function wxpayResponse(body: unknown, options: { status?: number; serial?: string; signingKey?: string; timestamp?: string; nonce?: string } = {}) {
  const bodyText = typeof body === "string" ? body : JSON.stringify(body);
  const timestamp = options.timestamp ?? Math.floor(Date.now() / 1000).toString();
  const nonce = options.nonce ?? "responsenonce123";
  const signature = signData("RSA-SHA256", Buffer.from(`${timestamp}\n${nonce}\n${bodyText}\n`), options.signingKey ?? platformPrivateKey).toString("base64");
  return new Response(bodyText, {
    status: options.status ?? 200,
    headers: {
      "content-type": "application/json",
      "Wechatpay-Timestamp": timestamp,
      "Wechatpay-Nonce": nonce,
      "Wechatpay-Signature": signature,
      "Wechatpay-Serial": options.serial ?? "PLATFORM-SERIAL-1",
    },
  });
}

function authorizationParts(request: Request) {
  const header = request.headers.get("Authorization") ?? "";
  const match = header.match(/^WECHATPAY2-SHA256-RSA2048 mchid="([^"]+)",nonce_str="([^"]+)",signature="([^"]+)",timestamp="([^"]+)",serial_no="([^"]+)"$/);
  assert.ok(match, `unexpected Authorization header: ${header}`);
  return { mchid: match[1]!, nonce: match[2]!, signature: match[3]!, timestamp: match[4]!, serial: match[5]! };
}

function requestSignatureValid(request: Request, bodyText: string) {
  const parts = authorizationParts(request);
  const url = new URL(request.url);
  const message = `${request.method}\n${url.pathname}${url.search}\n${parts.timestamp}\n${parts.nonce}\n${bodyText}\n`;
  return verifyData("RSA-SHA256", Buffer.from(message), merchantPublicKey, Buffer.from(parts.signature, "base64"));
}

function encryptResource(plaintext: string, associatedData: string, nonce: string) {
  const cipher = createCipheriv("aes-256-gcm", Buffer.from(apiV3Key, "utf8"), Buffer.from(nonce, "utf8"));
  cipher.setAAD(Buffer.from(associatedData, "utf8"));
  const encrypted = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  return Buffer.concat([encrypted, cipher.getAuthTag()]).toString("base64");
}

function callbackEnvelope(transaction: Record<string, unknown>) {
  const nonce = "abcdefgh1234";
  const rawBody = JSON.stringify({
    id: "EV-1",
    create_time: "2026-01-01T00:00:00+08:00",
    event_type: "TRANSACTION.SUCCESS",
    resource_type: "encrypt-resource",
    resource: {
      algorithm: "AEAD_AES_256_GCM",
      ciphertext: encryptResource(JSON.stringify(transaction), "transaction", nonce),
      associated_data: "transaction",
      nonce,
      original_type: "transaction",
    },
    summary: "支付成功",
  });
  const timestamp = Math.floor(Date.now() / 1000).toString();
  const signature = signData("RSA-SHA256", Buffer.from(`${timestamp}\ncallbacknonce\n${rawBody}\n`), platformPrivateKey).toString("base64");
  const headers = new Headers({
    "Wechatpay-Timestamp": timestamp,
    "Wechatpay-Nonce": "callbacknonce",
    "Wechatpay-Signature": signature,
    "Wechatpay-Serial": "PLATFORM-SERIAL-1",
  });
  return { rawBody, headers };
}

const paidTransaction = {
  mchid: wxpayConfig.mchId,
  appid: wxpayConfig.appId,
  out_trade_no: "ORD-WX-2",
  transaction_id: "TXN-2",
  trade_type: "NATIVE",
  trade_state: "SUCCESS",
  amount: { total: 1234, payer_total: 1234, currency: "CNY", payer_currency: "CNY" },
};

test("Wxpay configuration requires every credential field and a 32-byte APIv3 key", () => {
  const parsed = parseWxpayConfig(JSON.stringify(wxpayConfig));
  assert.equal(parsed.mchId, "1230000109");
  assert.equal(parsed.platformSerial, "PLATFORM-SERIAL-1");
  for (const field of ["mchId", "appId", "certSerial", "privateKey", "apiV3Key", "platformCert", "platformSerial"] as const) {
    assert.throws(() => parseWxpayConfig(JSON.stringify({ ...wxpayConfig, [field]: "" })), new RegExp(field));
    assert.throws(() => parseWxpayConfig(JSON.stringify({ ...wxpayConfig, [field]: "   " })), new RegExp(field));
  }
  assert.throws(() => parseWxpayConfig(JSON.stringify({ ...wxpayConfig, apiV3Key: "too-short" })), /apiV3Key/);
  assert.throws(() => parseWxpayConfig(JSON.stringify({ ...wxpayConfig, apiV3Key: `${apiV3Key}x` })), /apiV3Key/);
  assert.throws(() => parseWxpayConfig(JSON.stringify({ ...wxpayConfig, schemaVersion: 2 })), /schemaVersion/);
  assert.throws(() => parseWxpayConfig("not json"), /Wxpay/);
});

test("Wxpay registry entry parses configs, derives URLs and exposes the wxpay channel", () => {
  const parsed = parseProviderConfig("WXPAY", JSON.stringify(wxpayConfig));
  assert.equal((parsed as { mchId?: string }).mchId, "1230000109");
  assert.deepEqual(getPaymentUrlDefaults("WXPAY", "https://shop.example.com/store/"), {
    notifyUrl: "https://shop.example.com/api/payments/wxpay/notify",
    returnUrl: "https://shop.example.com/payment-result",
  });
  assert.deepEqual(paymentProviderDefinitions.WXPAY.getChannels(parsed), ["wxpay"]);
  assert.equal(paymentProviderDefinitions.WXPAY.title, "微信支付");
});

test("Wxpay Native create signs the APIv3 request and returns the code_url as a QR payment", async () => {
  const originalFetch = globalThis.fetch;
  let request: Request | undefined;
  let requestBody = "";
  globalThis.fetch = async (input, init) => {
    request = new Request(input, init);
    requestBody = await request.text();
    return wxpayResponse({ code_url: "weixin://wxpay/bizpayurl?pr=abc123" });
  };
  try {
    const adapter = createProviderAdapter("WXPAY", wxpayConfig);
    const payment = await adapter.create({ orderNo: "ORD-WX-1", amount: 1234, subject: "Order", notifyUrl: wxpayConfig.notifyUrl, returnUrl: wxpayConfig.returnUrl });
    assert.deepEqual(payment, { mode: "qr", qrCode: "weixin://wxpay/bizpayurl?pr=abc123", paymentOrderNo: "ORD-WX-1" });
    assert.equal(request!.url, "https://api.mch.weixin.qq.com/v3/pay/transactions/native");
    assert.equal(request!.method, "POST");
    const parts = authorizationParts(request!);
    assert.equal(parts.mchid, "1230000109");
    assert.equal(parts.serial, "MERCHANT-CERT-SERIAL");
    assert.equal(requestSignatureValid(request!, requestBody), true);
    const body = JSON.parse(requestBody) as Record<string, unknown>;
    assert.equal(body.appid, "wx1234567890abcdef");
    assert.equal(body.mchid, "1230000109");
    assert.equal(body.out_trade_no, "ORD-WX-1");
    assert.equal(body.notify_url, wxpayConfig.notifyUrl);
    assert.deepEqual(body.amount, { total: 1234, currency: "CNY" });
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("Wxpay maps 35-char CFFK order numbers to WeChat's 32-char out_trade_no limit", async () => {
  const originalFetch = globalThis.fetch;
  const orderNo = "ORD0123456789abcdef0123456789abcdef";
  const wxOrderNo = "0123456789abcdef0123456789abcdef";
  assert.equal(orderNo.length, 35);
  assert.equal(wxOrderNo.length, 32);
  try {
    const adapter = createProviderAdapter("WXPAY", wxpayConfig);
    let createBody = "";
    globalThis.fetch = async (input, init) => {
      const request = new Request(input, init);
      createBody = await request.text();
      return wxpayResponse({ code_url: "weixin://wxpay/bizpayurl?pr=longno" });
    };
    const payment = await adapter.create({ orderNo, amount: 100, subject: "Order", notifyUrl: wxpayConfig.notifyUrl, returnUrl: wxpayConfig.returnUrl });
    assert.equal(payment.paymentOrderNo, orderNo);
    assert.equal((JSON.parse(createBody) as Record<string, unknown>).out_trade_no, wxOrderNo);

    let queryUrl = "";
    globalThis.fetch = async (input) => {
      queryUrl = String(input);
      return wxpayResponse({ out_trade_no: wxOrderNo, transaction_id: "TXN-LONG", trade_state: "SUCCESS", amount: { total: 100, currency: "CNY" } });
    };
    const result = await adapter.query!({ orderNo, amount: 100 });
    assert.equal(result.orderNo, orderNo);
    assert.equal(result.status, "PAID");
    assert.equal(new URL(queryUrl).pathname, `/v3/pay/transactions/out-trade-no/${wxOrderNo}`);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("Wxpay create rejects unverifiable responses and surfaces signed API errors", async () => {
  const originalFetch = globalThis.fetch;
  try {
    const adapter = createProviderAdapter("WXPAY", wxpayConfig);
    globalThis.fetch = async () => wxpayResponse({ code_url: "weixin://wxpay/bizpayurl?pr=forged" }, { signingKey: merchantPrivateKey });
    await assert.rejects(
      () => adapter.create({ orderNo: "ORD-WX-3", amount: 100, subject: "Order", notifyUrl: wxpayConfig.notifyUrl, returnUrl: wxpayConfig.returnUrl }),
      /WXPAY_RESPONSE_VERIFY_FAILED/,
    );
    globalThis.fetch = async () => wxpayResponse({ code: "PARAM_ERROR", message: "参数错误" }, { status: 400 });
    await assert.rejects(
      () => adapter.create({ orderNo: "ORD-WX-3", amount: 100, subject: "Order", notifyUrl: wxpayConfig.notifyUrl, returnUrl: wxpayConfig.returnUrl }),
      /WXPAY_CREATE_FAILED:PARAM_ERROR/,
    );
    globalThis.fetch = async () => wxpayResponse({ code_url: "weixin://wxpay/bizpayurl?pr=abc" }, { serial: "OTHER-SERIAL" });
    await assert.rejects(
      () => adapter.create({ orderNo: "ORD-WX-3", amount: 100, subject: "Order", notifyUrl: wxpayConfig.notifyUrl, returnUrl: wxpayConfig.returnUrl }),
      /WXPAY_RESPONSE_VERIFY_FAILED/,
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("Wxpay accepts a platform certificate PEM by extracting its public key", async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => {
    const bodyText = JSON.stringify({ code_url: "weixin://wxpay/bizpayurl?pr=cert" });
    const timestamp = Math.floor(Date.now() / 1000).toString();
    const signature = signData("RSA-SHA256", Buffer.from(`${timestamp}\ncertnonce\n${bodyText}\n`), platformCertKeyPem).toString("base64");
    return new Response(bodyText, {
      status: 200,
      headers: { "Wechatpay-Timestamp": timestamp, "Wechatpay-Nonce": "certnonce", "Wechatpay-Signature": signature, "Wechatpay-Serial": platformCertSerial },
    });
  };
  try {
    const adapter = createProviderAdapter("WXPAY", { ...wxpayConfig, platformCert: platformCertPem, platformSerial: platformCertSerial });
    const payment = await adapter.create({ orderNo: "ORD-WX-CERT", amount: 100, subject: "Order", notifyUrl: wxpayConfig.notifyUrl, returnUrl: wxpayConfig.returnUrl });
    assert.equal(payment.qrCode, "weixin://wxpay/bizpayurl?pr=cert");
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("Wxpay active query verifies the signed response and maps trade states", async () => {
  const originalFetch = globalThis.fetch;
  let request: Request | undefined;
  globalThis.fetch = async (input, init) => {
    request = new Request(input, init);
    return wxpayResponse({ out_trade_no: "ORD-WX-4", transaction_id: "TXN-4", trade_state: "SUCCESS", amount: { total: 1234, currency: "CNY" } });
  };
  try {
    const adapter = createProviderAdapter("WXPAY", wxpayConfig);
    const result = await adapter.query!({ orderNo: "ORD-WX-4", amount: 1234 });
    assert.deepEqual(result, { provider: "WXPAY", verified: true, orderNo: "ORD-WX-4", paymentOrderNo: "TXN-4", amount: 1234, currency: "CNY", status: "PAID", message: "WXPAY_QUERY" });
    assert.equal(request!.method, "GET");
    const url = new URL(request!.url);
    assert.equal(url.pathname, "/v3/pay/transactions/out-trade-no/ORD-WX-4");
    assert.equal(url.searchParams.get("mchid"), "1230000109");
    assert.equal(requestSignatureValid(request!, ""), true);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("Wxpay query treats a signed ORDER_NOT_EXIST as verified pending and rejects forged responses", async () => {
  const originalFetch = globalThis.fetch;
  try {
    const adapter = createProviderAdapter("WXPAY", wxpayConfig);
    globalThis.fetch = async () => wxpayResponse({ code: "ORDER_NOT_EXIST", message: "订单不存在" }, { status: 404 });
    const missing = await adapter.query!({ orderNo: "ORD-WX-5", amount: 100 });
    assert.deepEqual(missing, { provider: "WXPAY", verified: true, orderNo: "ORD-WX-5", paymentOrderNo: "ORD-WX-5", status: "PENDING", message: "WXPAY_TRADE_NOT_EXIST" });

    globalThis.fetch = async () => wxpayResponse({ out_trade_no: "ORD-WX-5", trade_state: "SUCCESS", amount: { total: 100 } }, { signingKey: merchantPrivateKey });
    const forged = await adapter.query!({ orderNo: "ORD-WX-5", amount: 100 });
    assert.deepEqual(forged, { provider: "WXPAY", verified: false, orderNo: "ORD-WX-5", status: "PENDING", message: "WXPAY_QUERY_FAILED" });
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("Wxpay callback verifies the platform signature and decrypts the transaction resource", async () => {
  const adapter = createProviderAdapter("WXPAY", wxpayConfig);
  const { rawBody, headers } = callbackEnvelope(paidTransaction);
  const payload = normalizePaymentCallbackPayload("POST", "https://shop.example/api/payments/wxpay/notify", rawBody, "WXPAY");
  assert.equal(payload.__raw_body, rawBody);
  const result = await adapter.verify({ payload, rawBody, headers });
  assert.deepEqual(result, { provider: "WXPAY", verified: true, orderNo: "ORD-WX-2", paymentOrderNo: "TXN-2", amount: 1234, currency: "CNY", status: "PAID", message: "WXPAY_CALLBACK" });
});

test("Wxpay callback rejects forged signatures, wrong serials, stale timestamps and foreign merchants", async () => {
  const adapter = createProviderAdapter("WXPAY", wxpayConfig);
  const { rawBody, headers } = callbackEnvelope(paidTransaction);

  const forgedHeaders = new Headers(headers);
  const timestamp = forgedHeaders.get("Wechatpay-Timestamp")!;
  forgedHeaders.set("Wechatpay-Signature", signData("RSA-SHA256", Buffer.from(`${timestamp}\ncallbacknonce\n${rawBody}\n`), merchantPrivateKey).toString("base64"));
  const forged = await adapter.verify({ payload: {}, rawBody, headers: forgedHeaders });
  assert.equal(forged.verified, false);
  assert.equal(forged.message, "WXPAY_CALLBACK_VERIFY_FAILED");

  const wrongSerial = new Headers(headers);
  wrongSerial.set("Wechatpay-Serial", "PUB_KEY_ID_9999");
  const serialResult = await adapter.verify({ payload: {}, rawBody, headers: wrongSerial });
  assert.equal(serialResult.verified, false);
  assert.equal(serialResult.message, "WXPAY_CALLBACK_SERIAL_MISMATCH");

  const staleTimestamp = (Math.floor(Date.now() / 1000) - 3600).toString();
  const staleHeaders = new Headers({
    "Wechatpay-Timestamp": staleTimestamp,
    "Wechatpay-Nonce": "callbacknonce",
    "Wechatpay-Signature": signData("RSA-SHA256", Buffer.from(`${staleTimestamp}\ncallbacknonce\n${rawBody}\n`), platformPrivateKey).toString("base64"),
    "Wechatpay-Serial": "PLATFORM-SERIAL-1",
  });
  const stale = await adapter.verify({ payload: {}, rawBody, headers: staleHeaders });
  assert.equal(stale.verified, false);
  assert.equal(stale.message, "WXPAY_CALLBACK_TIMESTAMP_EXPIRED");

  const foreign = callbackEnvelope({ ...paidTransaction, mchid: "9999999999" });
  const foreignResult = await adapter.verify({ payload: {}, rawBody: foreign.rawBody, headers: foreign.headers });
  assert.equal(foreignResult.verified, false);
  assert.equal(foreignResult.message, "WXPAY_CALLBACK_MERCHANT_MISMATCH");

  const missing = await adapter.verify({ payload: {}, rawBody, headers: new Headers() });
  assert.equal(missing.verified, false);
  assert.equal(missing.message, "WXPAY_CALLBACK_INVALID");
});

test("Wxpay resource decryption round-trips AES-256-GCM payloads and validates the key", async () => {
  const ciphertext = encryptResource("{\"hello\":\"wxpay\"}", "transaction", "nonce1234567");
  const plaintext = await decryptWxpayResource(apiV3Key, { ciphertext, nonce: "nonce1234567", associated_data: "transaction" });
  assert.equal(plaintext, "{\"hello\":\"wxpay\"}");
  await assert.rejects(() => decryptWxpayResource("short-key", { ciphertext, nonce: "nonce1234567" }), /WXPAY_API_V3_KEY_INVALID/);
  await assert.rejects(() => decryptWxpayResource(apiV3Key, { ciphertext: Buffer.from("tampered").toString("base64"), nonce: "nonce1234567", associated_data: "transaction" }));
});

test("Wxpay JSAPI create returns invoke parameters signed for WeixinJSBridge", async () => {
  const originalFetch = globalThis.fetch;
  let requestBody = "";
  globalThis.fetch = async (input, init) => {
    const request = new Request(input, init);
    requestBody = await request.text();
    return wxpayResponse({ prepay_id: "wx20260101000000" });
  };
  try {
    const result = await createWxpayJsapiPayment({
      configJson: JSON.stringify(wxpayConfig),
      orderNo: "ORD-WX-6",
      amount: 1234,
      subject: "Order",
      notifyUrl: wxpayConfig.notifyUrl,
      openid: "oUpF8uMuAJO_M2pxb1Q9zNjWeS6o",
    });
    assert.equal(result.prepayId, "wx20260101000000");
    assert.equal(result.invoke.package, "prepay_id=wx20260101000000");
    assert.equal(result.invoke.signType, "RSA");
    assert.equal(result.invoke.appId, wxpayConfig.appId);
    const message = `${result.invoke.appId}\n${result.invoke.timeStamp}\n${result.invoke.nonceStr}\n${result.invoke.package}\n`;
    assert.equal(verifyData("RSA-SHA256", Buffer.from(message), merchantPublicKey, Buffer.from(result.invoke.paySign, "base64")), true);
    assert.deepEqual((JSON.parse(requestBody) as { payer?: unknown }).payer, { openid: "oUpF8uMuAJO_M2pxb1Q9zNjWeS6o" });
    await assert.rejects(
      () => createWxpayJsapiPayment({ configJson: JSON.stringify(wxpayConfig), orderNo: "ORD-WX-6", amount: 100, subject: "Order", openid: "" }),
      /WXPAY_OPENID_REQUIRED/,
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("Wxpay refund posts a signed refund request and validates amounts", async () => {
  const originalFetch = globalThis.fetch;
  let request: Request | undefined;
  let requestBody = "";
  globalThis.fetch = async (input, init) => {
    request = new Request(input, init);
    requestBody = await request.text();
    return wxpayResponse({ refund_id: "RF-1", out_refund_no: "REF-1", status: "PROCESSING" });
  };
  try {
    const result = await refundWxpayPayment({ configJson: JSON.stringify(wxpayConfig), orderNo: "ORD-WX-1", refundNo: "REF-1", amount: 500, total: 1234, reason: "用户申请退款" });
    assert.equal(result.refundId, "RF-1");
    assert.equal(result.refundNo, "REF-1");
    assert.equal(result.status, "PROCESSING");
    assert.equal(request!.url, "https://api.mch.weixin.qq.com/v3/refund/domestic/refunds");
    assert.equal(requestSignatureValid(request!, requestBody), true);
    const body = JSON.parse(requestBody) as Record<string, unknown>;
    assert.equal(body.out_trade_no, "ORD-WX-1");
    assert.equal(body.out_refund_no, "REF-1");
    assert.deepEqual(body.amount, { refund: 500, total: 1234, currency: "CNY" });
    await assert.rejects(
      () => refundWxpayPayment({ configJson: JSON.stringify(wxpayConfig), orderNo: "ORD-WX-1", refundNo: "REF-2", amount: 2000, total: 1234 }),
      /WXPAY_REFUND_AMOUNT_INVALID/,
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});
