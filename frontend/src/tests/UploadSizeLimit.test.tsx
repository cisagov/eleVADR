import React from "react";
import { fireEvent, render, screen } from "@testing-library/react";
import "@testing-library/jest-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "../app/App";
import { probeSettings } from "../app/services/localFiles";
import { resetMaxUploadBytesCache } from "../app/services/uploadLimit";

const authenticatedFetch = vi.fn();
vi.mock("../app/services/authService", () => ({
  AUTH_EXPIRED_EVENT: "elevadr-auth-expired",
  fetchAuthState: vi.fn().mockResolvedValue({
    authEnabled: false,
    user: { id: "", username: "", authenticated: false, role: "anonymous" },
  }),
  login: vi.fn(),
  logout: vi.fn(),
  authApiUrl: (path: string) => `http://127.0.0.1:8765${path}`,
  authenticatedFetch: (...args: unknown[]) => authenticatedFetch(...args),
}));

const BACKEND = "http://127.0.0.1:8765";
const MB = 1024 * 1024;
const reply = (status: number, body: unknown) =>
  Promise.resolve(
    new Response(JSON.stringify(body), {
      status,
      headers: { "Content-Type": "application/json" },
    }),
  );

function capture(name: string, bytes: number): File {
  const file = new File(["x"], name, { type: "application/octet-stream" });
  Object.defineProperty(file, "size", { value: bytes }); // the file is not really that big
  return file;
}

function backend(options: { limit?: number | null; browse: boolean }) {
  const calls: string[] = [];
  authenticatedFetch.mockImplementation((url: string) => {
    calls.push(url);
    if (url === `${BACKEND}/health`)
      return options.limit === null
        ? reply(200, { status: "ok" })
        : options.limit === undefined
          ? Promise.reject(new TypeError("Failed to fetch"))
          : reply(200, {
              status: "ok",
              limits: { maxPcapUploadBytes: options.limit },
            });
    if (url === `${BACKEND}/api/v1/local-files`)
      return options.browse
        ? reply(200, {
            enabled: true,
            scope: "anywhere",
            roots: [{ name: "Home", path: "/h" }],
            entries: [],
          })
        : reply(404, { error: "local_files_disabled" });
    if (url === `${BACKEND}/api/v1/pcap-context-discovery`)
      return reply(400, { message: "stop here" });
    return reply(404, {});
  });
  return calls;
}

async function choose(file: File, browseAvailable = false) {
  render(<App />);
  const input = await screen.findByLabelText("Open PCAP or JSON report");
  // the page asks the backend whether Browse is available as it loads; wait for that, as a person would
  if (browseAvailable) await screen.findByRole("button", { name: "Open" });
  fireEvent.change(input, { target: { files: [file] } });
}

describe("a capture larger than the server accepts as an upload", () => {
  beforeEach(() => {
    authenticatedFetch.mockReset();
    resetMaxUploadBytesCache();
    probeSettings.delaysMs = [];
  });

  it("is refused up front, naming both sizes and pointing to Open when it is available", async () => {
    const calls = backend({ limit: 256 * MB, browse: true });
    await choose(capture("big-test.pcap", 1.5 * 1024 * MB), true);
    const message = await screen.findByText(/big-test\.pcap is 1\.5 GB/);
    expect(message).toHaveTextContent(/accepts uploads of up to 256 MB/);
    expect(message).toHaveTextContent(/Use "Open" instead/);
    expect(calls).not.toContain(`${BACKEND}/api/v1/pcap-context-discovery`);
  });

  it("tells an analyst with no Open button what to ask for", async () => {
    backend({ limit: 256 * MB, browse: false });
    await choose(capture("big-test.pcap", 600 * MB));
    const message = await screen.findByText(/big-test\.pcap is 600 MB/);
    expect(message).toHaveTextContent(/ELEVADR_MAX_PCAP_UPLOAD_MB/);
    expect(message).not.toHaveTextContent(/Use "Open" instead/);
  });

  it("is uploaded as usual when it fits", async () => {
    const calls = backend({ limit: 256 * MB, browse: true });
    await choose(capture("small.pcap", 100 * MB));
    await screen.findByText(/stop here/);
    expect(calls).toContain(`${BACKEND}/api/v1/pcap-context-discovery`);
  });

  it("is uploaded as usual when the limit cannot be found out", async () => {
    for (const limit of [null, undefined]) {
      resetMaxUploadBytesCache();
      authenticatedFetch.mockReset();
      const calls = backend({ limit, browse: false });
      const { unmount } = render(<App />);
      const input = await screen.findByLabelText("Open PCAP or JSON report");
      fireEvent.change(input, {
        target: { files: [capture("huge.pcap", 5 * 1024 * MB)] },
      });
      await screen.findByText(/stop here/);
      expect(calls).toContain(`${BACKEND}/api/v1/pcap-context-discovery`);
      unmount();
    }
  });
});
