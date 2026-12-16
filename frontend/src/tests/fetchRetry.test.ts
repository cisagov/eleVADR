import { describe, expect, it, vi } from "vitest";
import { fetchWithRetry } from "../app/utils/fetchRetry";

const ok = () => new Response("{}", { status: 200 });
const noWait = async () => undefined;

describe("fetchWithRetry", () => {
  it("returns the first response when the request works", async () => {
    const fetcher = vi.fn().mockResolvedValue(ok());
    const response = await fetchWithRetry(fetcher, {
      describe: "the report",
      sleep: noWait,
    });
    expect(response.status).toBe(200);
    expect(fetcher).toHaveBeenCalledTimes(1);
  });

  it("retries a network failure and returns the response once it works", async () => {
    const fetcher = vi
      .fn()
      .mockRejectedValueOnce(new TypeError("Failed to fetch"))
      .mockResolvedValue(ok());
    const response = await fetchWithRetry(fetcher, {
      describe: "the report",
      sleep: noWait,
    });
    expect(response.status).toBe(200);
    expect(fetcher).toHaveBeenCalledTimes(2);
  });

  it("waits a little longer before each retry", async () => {
    const delays: number[] = [];
    const sleep = async (ms: number) => {
      delays.push(ms);
    };
    const fetcher = vi.fn().mockRejectedValue(new TypeError("Failed to fetch"));
    await expect(
      fetchWithRetry(fetcher, {
        describe: "x",
        sleep,
        delayMs: 500,
        attempts: 3,
      }),
    ).rejects.toThrow();
    expect(delays).toEqual([500, 1000]);
  });

  it("explains a persistent failure instead of showing the bare browser message", async () => {
    const fetcher = vi.fn().mockRejectedValue(new TypeError("Failed to fetch"));
    const attempt = fetchWithRetry(fetcher, {
      describe: "the finished analysis report",
      sleep: noWait,
    });
    await expect(attempt).rejects.toThrow(
      /Lost contact with the eleVADR server while fetching the finished analysis report \(Failed to fetch\)/,
    );
    await expect(attempt).rejects.toThrow(/check the Analyses tab/);
    expect(fetcher).toHaveBeenCalledTimes(3);
  });

  it("does not retry an HTTP error status, which is a real answer", async () => {
    const fetcher = vi
      .fn()
      .mockResolvedValue(new Response("nope", { status: 500 }));
    const response = await fetchWithRetry(fetcher, {
      describe: "x",
      sleep: noWait,
    });
    expect(response.status).toBe(500);
    expect(fetcher).toHaveBeenCalledTimes(1);
  });

  it("passes a cancellation straight through without retrying", async () => {
    const abort = new DOMException("aborted", "AbortError");
    const fetcher = vi.fn().mockRejectedValue(abort);
    await expect(
      fetchWithRetry(fetcher, { describe: "x", sleep: noWait }),
    ).rejects.toBe(abort);
    expect(fetcher).toHaveBeenCalledTimes(1);
  });

  it("stops retrying once the user has canceled", async () => {
    const fetcher = vi.fn().mockRejectedValue(new TypeError("Failed to fetch"));
    await expect(
      fetchWithRetry(fetcher, {
        describe: "x",
        sleep: noWait,
        isCanceled: () => true,
      }),
    ).rejects.toThrow(/Lost contact/);
    expect(fetcher).toHaveBeenCalledTimes(1);
  });
});
