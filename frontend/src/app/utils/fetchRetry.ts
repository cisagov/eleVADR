/**
 * Retries a request that failed at the network level (the browser reports it as "Failed to fetch"), then explains the
 * failure in plain language instead of passing the bare browser message through.
 *
 * Only network failures are retried. An HTTP error status is a real answer and is returned to the caller, and a
 * cancellation (AbortError) is passed straight through.
 */
export interface RetryOptions {
  /** What was being fetched, for the message: for example "the finished analysis report". */
  describe: string;
  attempts?: number;
  delayMs?: number;
  isCanceled?: () => boolean;
  sleep?: (ms: number) => Promise<void>;
}

export async function fetchWithRetry(
  doFetch: () => Promise<Response>,
  options: RetryOptions,
): Promise<Response> {
  const attempts = Math.max(1, options.attempts ?? 3);
  const sleep =
    options.sleep ??
    ((ms: number) =>
      new Promise<void>((resolve) => window.setTimeout(resolve, ms)));
  let lastError: unknown;
  for (let attempt = 1; attempt <= attempts; attempt += 1) {
    try {
      return await doFetch();
    } catch (error) {
      if (error instanceof DOMException && error.name === "AbortError")
        throw error;
      lastError = error;
      if (options.isCanceled?.() || attempt === attempts) break;
      await sleep((options.delayMs ?? 1000) * attempt);
    }
  }
  const reason =
    lastError instanceof Error ? lastError.message : String(lastError);
  throw new Error(
    `Lost contact with the eleVADR server while fetching ${options.describe} (${reason}). ` +
      "The analysis may have finished: check the Analyses tab. If it did not, the server log says why. " +
      "Very large captures produce very large reports, so also check the server's free memory.",
  );
}
