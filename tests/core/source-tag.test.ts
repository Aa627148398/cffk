// @ts-expect-error Tests run with Bun, while this project intentionally omits Bun's global type package.
import { afterEach, describe, expect, test } from "bun:test";
// @ts-expect-error Tests run with Bun, while this project intentionally omits Bun's global type package.
import type { Database } from "bun:sqlite";
import { createOrder, sanitizeSourceTag } from "../../server/order/service.ts";
import { composeSourceTag, isValidSourceTag } from "../../lib/source-tag.ts";
import { getSiteSettings, invalidateSiteSettings } from "@/server/site/public-settings";
import { createTestDatabase } from "../helpers/sqlite-d1.ts";

const databases: Array<ReturnType<typeof createTestDatabase>> = [];

afterEach(() => {
  invalidateSiteSettings();
  while (databases.length) databases.pop()!.close();
});

function seedStore(sqlite: Database) {
  const now = Date.now();
  sqlite.query("INSERT INTO siteSetting (id, siteName, siteUrl, registrationEnabled, timezone, currency, exchangeRate, createdAt, updatedAt) VALUES (1, 'Tag Shop', 'https://shop.example.com', 1, 'Asia/Shanghai', 'CNY', 1, ?, ?)").run(now, now);
  sqlite.query("INSERT INTO product_v2 (name, slug, status, sort, createdAt, updatedAt) VALUES ('Tag product', 'tag-product', 'ACTIVE', 0, ?, ?)").run(now, now);
  const product = sqlite.query("SELECT id FROM product_v2 WHERE slug = 'tag-product'").get() as { id: number };
  sqlite.query("INSERT INTO productSku (productId, name, price, status, deliveryType, fixedDeliveryContent, minBuy, maxBuy, sort, createdAt, updatedAt) VALUES (?, 'Default', 100, 'ACTIVE', 'FIXED_CARD', 'TRIAL-CONTENT', 1, 1, 0, ?, ?)").run(product.id, now, now);
  return { productId: product.id, productSkuId: (sqlite.query("SELECT id FROM productSku WHERE productId = ?").get(product.id) as { id: number }).id };
}

async function createTaggedOrder(tag?: string) {
  const context = createTestDatabase();
  databases.push(context);
  const { productId, productSkuId } = seedStore(context.sqlite);
  invalidateSiteSettings();
  await getSiteSettings(context.database);
  const created = await createOrder(context.database, {
    productId,
    productSkuId,
    quantity: 1,
    paymentProvider: "ALIPAY",
    contactType: "EMAIL",
    contactValue: "buyer@example.com",
    ...(tag !== undefined ? { sourceTag: tag } : {}),
  }, null);
  const row = context.sqlite.query("SELECT sourceTag FROM `order` WHERE orderNo = ?").get(created.orderNo) as { sourceTag: string | null };
  return row.sourceTag;
}

describe("source tag sanitization", () => {
  test("accepts a well-formed tag and normalizes case", () => {
    expect(sanitizeSourceTag("douyin/video/test-01")).toBe("douyin/video/test-01");
    expect(sanitizeSourceTag("YouTube/Video/Channel")).toBe("youtube/video/channel");
  });

  test("drops malformed or hostile values instead of failing", () => {
    expect(sanitizeSourceTag(undefined)).toBeNull();
    expect(sanitizeSourceTag("")).toBeNull();
    expect(sanitizeSourceTag("douyin")).toBeNull();
    expect(sanitizeSourceTag("douyin/video")).toBeNull();
    expect(sanitizeSourceTag("dou yin/video/test-01")).toBeNull();
    expect(sanitizeSourceTag("douyin/video/<script>alert(1)</script>")).toBeNull();
    expect(sanitizeSourceTag("douyin/video/test-01/extra")).toBeNull();
    expect(sanitizeSourceTag("a".repeat(200))).toBeNull();
    expect(sanitizeSourceTag(42)).toBeNull();
  });

  test("client compose/validate agree with the server rules", () => {
    expect(composeSourceTag({ source: "douyin", medium: "video", campaign: "test-01" })).toBe("douyin/video/test-01");
    expect(composeSourceTag({ source: "youtube", campaign: "channel" })).toBe("youtube/link/channel");
    expect(composeSourceTag({ source: "" })).toBeNull();
    expect(composeSourceTag({ source: "bad source!" })).toBeNull();
    expect(isValidSourceTag("xiaohongshu/video/ai-laoban-03")).toBe(true);
    expect(isValidSourceTag("xiaohongshu/video")).toBe(false);
  });
});

describe("source tag on orders", () => {
  test("persists a valid tag on the order row", async () => {
    expect(await createTaggedOrder("douyin/video/test-01")).toBe("douyin/video/test-01");
  });

  test("stores null when the visitor has no tag", async () => {
    expect(await createTaggedOrder(undefined)).toBeNull();
  });

  test("stores null for an invalid tag and still creates the order", async () => {
    expect(await createTaggedOrder("douyin/video/<script>")).toBeNull();
  });
});
