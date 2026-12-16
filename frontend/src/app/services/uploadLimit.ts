import { authApiUrl, authenticatedFetch } from "./authService";

let cached: number | null | undefined;

/**
 * The largest capture the server accepts as an upload, in bytes, or null when it cannot be found out (an older backend, or
 * no answer). Asked once and remembered, because it only changes when the server is restarted with another setting.
 */
export async function fetchMaxUploadBytes(): Promise<number | null> {
  if (cached !== undefined) return cached;
  try {
    const response = await authenticatedFetch(authApiUrl("/health"), {
      cache: "no-store",
    });
    if (!response.ok) return null;
    const body: unknown = await response.json();
    const value = (body as { limits?: { maxPcapUploadBytes?: unknown } })
      ?.limits?.maxPcapUploadBytes;
    cached = typeof value === "number" && value > 0 ? value : null;
    return cached;
  } catch {
    return null; // not cached: try again next time
  }
}

/** Forgets the remembered limit (for tests). */
export function resetMaxUploadBytesCache(): void {
  cached = undefined;
}
