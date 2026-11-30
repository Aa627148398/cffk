/**
 * First-touch source attribution for storefront links.
 *
 * Marketing links carry utm_source / utm_medium / utm_campaign. On the first
 * landing that has them we persist a compact tag ("source/medium/campaign")
 * in localStorage; later landings never overwrite it (first-touch wins). The
 * tag is attached to the order at checkout so the admin can trace which
 * platform / video an order came from.
 *
 * Every part is sanitized to a strict whitelist so the stored value is always
 * safe to render and to persist server-side. The server re-validates with the
 * same rules (see sanitizeSourceTag in server/order/service.ts).
 */

export const SOURCE_TAG_STORAGE_KEY = "cffk_source_tag";

const PART_PATTERN = /^[a-z0-9][a-z0-9\-_]*$/;
const PART_LIMITS = { source: 32, medium: 32, campaign: 64 } as const;

function sanitizePart(value: string | null | undefined, maxLength: number): string | null {
  if (!value) return null;
  const normalized = value.trim().toLowerCase().slice(0, maxLength);
  return PART_PATTERN.test(normalized) ? normalized : null;
}

/** Compose a tag from raw utm parts; returns null when there is no usable source. */
export function composeSourceTag(parts: { source?: string | null; medium?: string | null; campaign?: string | null }): string | null {
  const source = sanitizePart(parts.source, PART_LIMITS.source);
  if (!source) return null;
  const medium = sanitizePart(parts.medium, PART_LIMITS.medium) ?? "link";
  const campaign = sanitizePart(parts.campaign, PART_LIMITS.campaign) ?? "none";
  return `${source}/${medium}/${campaign}`;
}

/** Validate a composed tag (used client-side before sending; server re-checks). */
export function isValidSourceTag(value: unknown): value is string {
  if (typeof value !== "string" || value.length > 128) return false;
  const parts = value.split("/");
  if (parts.length !== 3) return false;
  const limits = [PART_LIMITS.source, PART_LIMITS.medium, PART_LIMITS.campaign];
  return parts.every((part, index) => part.length <= limits[index]! && PART_PATTERN.test(part));
}

/** Capture utm_* from the current URL on first touch. Client-only. */
export function captureSourceTag(): void {
  try {
    if (localStorage.getItem(SOURCE_TAG_STORAGE_KEY)) return;
    const params = new URLSearchParams(window.location.search);
    const tag = composeSourceTag({
      source: params.get("utm_source"),
      medium: params.get("utm_medium"),
      campaign: params.get("utm_campaign"),
    });
    if (tag) localStorage.setItem(SOURCE_TAG_STORAGE_KEY, tag);
  } catch {
    // Storage can be unavailable (private mode, embedded webviews); attribution is best-effort.
  }
}

/** Read the stored first-touch tag, or null when this visitor has none. */
export function readSourceTag(): string | null {
  try {
    const value = localStorage.getItem(SOURCE_TAG_STORAGE_KEY);
    return isValidSourceTag(value) ? value : null;
  } catch {
    return null;
  }
}
