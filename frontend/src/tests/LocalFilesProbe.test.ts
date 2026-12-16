import { beforeEach, describe, expect, it, vi } from "vitest";
import { probeLocalFiles } from "../app/services/localFiles";

const authenticatedFetch = vi.fn();
vi.mock("../app/services/authService", () => ({
  authApiUrl: (path: string) => path,
  authenticatedFetch: (...args: unknown[]) => authenticatedFetch(...args),
}));

const reply = (status: number, body: unknown) =>
  Promise.resolve(new Response(JSON.stringify(body), { status }));

describe("checking whether a capture can be opened from this computer", () => {
  beforeEach(() => {
    authenticatedFetch.mockReset();
  });

  it("is available, with the scope the backend reports", async () => {
    authenticatedFetch.mockReturnValueOnce(reply(200, { scope: "allowed" }));
    expect(await probeLocalFiles()).toEqual({
      state: "available",
      scope: "allowed",
      nativeDialog: false,
    });
    authenticatedFetch.mockReturnValueOnce(reply(200, {}));
    expect(await probeLocalFiles()).toEqual({
      state: "available",
      scope: "anywhere",
      nativeDialog: false,
    });
    authenticatedFetch.mockReturnValueOnce(
      reply(200, { scope: "anywhere", nativeDialog: true }),
    );
    expect(await probeLocalFiles()).toMatchObject({ nativeDialog: true });
  });

  it.each([
    [404, { error: "local_files_disabled" }],
    [403, { error: "forbidden" }],
    [401, { error: "authentication_required" }],
  ])(
    "is off on purpose for %i, which is not worth mentioning",
    async (status, body) => {
      authenticatedFetch.mockReturnValueOnce(reply(status, body));
      expect(await probeLocalFiles()).toEqual({ state: "disabled" });
    },
  );

  it("says so when the backend did not answer", async () => {
    authenticatedFetch.mockRejectedValueOnce(new TypeError("Failed to fetch"));
    expect(await probeLocalFiles()).toEqual({
      state: "unreachable",
      reason: "the eleVADR backend did not answer",
    });
  });

  it("says so when the backend is an older version that does not know the feature", async () => {
    authenticatedFetch.mockReturnValueOnce(reply(404, { error: "not_found" }));
    const probe = await probeLocalFiles();
    expect(probe.state).toBe("unreachable");
    expect(probe).toMatchObject({
      reason: expect.stringContaining("older version"),
    });
  });

  it("reports a server error with its number", async () => {
    authenticatedFetch.mockReturnValueOnce(
      reply(500, { error: "internal_error" }),
    );
    expect(await probeLocalFiles()).toEqual({
      state: "unreachable",
      reason: "the backend returned an error (500)",
    });
  });
});
