import React from "react";
import { fireEvent, render, screen } from "@testing-library/react";
import "@testing-library/jest-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "../app/App";
import { probeSettings } from "../app/services/localFiles";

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
const reply = (status: number, body: unknown) =>
  Promise.resolve(
    new Response(JSON.stringify(body), {
      status,
      headers: { "Content-Type": "application/json" },
    }),
  );

const ROOTS = {
  enabled: true,
  path: null,
  parent: null,
  entries: [],
  roots: [{ name: "Home", path: "/home/me" }],
};
const FOLDER = {
  enabled: true,
  path: "/home/me/captures",
  parent: "/home/me",
  roots: [],
  entries: [{ name: "plant.pcap", kind: "capture", sizeBytes: 2_254_857_830 }],
};
const DISCOVERED = {
  assets: [],
  segments: [],
  pairs: [],
  evidenceToken: "tok-1",
  sourceFilename: "plant.pcap",
  captureId: "cap-1",
  evidence: { reusable: true, pcapSha256: "a".repeat(64) },
};

function backend(options: { localFiles: boolean }) {
  const calls: Array<{ url: string; init?: RequestInit }> = [];
  authenticatedFetch.mockImplementation((url: string, init?: RequestInit) => {
    calls.push({ url, init });
    if (url === `${BACKEND}/api/v1/local-files`)
      return options.localFiles
        ? reply(200, ROOTS)
        : reply(404, { error: "local_files_disabled" });
    if (url.startsWith(`${BACKEND}/api/v1/local-files?path=`))
      return reply(200, FOLDER);
    if (url === `${BACKEND}/api/v1/pcap-context-discovery/local`)
      return reply(202, { jobId: "job-1", status: "queued" });
    if (url === `${BACKEND}/api/v1/pcap-context-discovery/job-1`)
      return reply(200, {
        status: "completed",
        stage: "completed",
        progress: 100,
        message: "done",
        result: DISCOVERED,
      });
    return reply(404, { error: "unexpected", url });
  });
  return calls;
}

describe("opening a capture from this computer instead of uploading it", () => {
  beforeEach(() => {
    authenticatedFetch.mockReset();
    probeSettings.delaysMs = [2000, 6000, 15000];
  });

  it(
    "offers browsing when the backend allows it, sends only the path, and reaches the Context step",
    { timeout: 20000 },
    async () => {
      const calls = backend({ localFiles: true });
      render(<App />);
      fireEvent.click(await screen.findByRole("button", { name: "Open" }));
      fireEvent.change(await screen.findByLabelText("Folder"), {
        target: { value: "/home/me/captures" },
      });
      fireEvent.click(screen.getByRole("button", { name: "Go" }));
      fireEvent.click(await screen.findByText("plant.pcap"));

      expect(
        await screen.findByText("Choose Context", {}, { timeout: 6000 }),
      ).toBeInTheDocument();
      expect(screen.getAllByText(/plant\.pcap/).length).toBeGreaterThan(0);

      const start = calls.find(
        (call) => call.url === `${BACKEND}/api/v1/pcap-context-discovery/local`,
      );
      expect(start?.init?.method).toBe("POST");
      expect(start?.init?.body).toBe(
        JSON.stringify({ path: "/home/me/captures/plant.pcap" }),
      );
      expect(start?.init?.body).not.toBeInstanceOf(FormData);
      expect(
        calls.some(
          (call) => call.url === `${BACKEND}/api/v1/pcap-context-discovery`,
        ),
      ).toBe(false); // the upload route is never used
    },
  );

  it("describes Open as shared folders when the administrator limited the folders", async () => {
    authenticatedFetch.mockImplementation((url: string) =>
      url === `${BACKEND}/api/v1/local-files`
        ? reply(200, { ...ROOTS, scope: "allowed" })
        : reply(404, {}),
    );
    render(<App />);
    expect(
      await screen.findByRole("button", { name: "Open" }),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/folders your administrator made available/),
    ).toBeInTheDocument();
    expect(
      screen.queryByText(/on this computer: no upload/),
    ).not.toBeInTheDocument();
  });

  it("keeps trying when the backend is still starting, and shows the button once it answers", async () => {
    probeSettings.delaysMs = [20, 20, 20];
    let calls = 0;
    authenticatedFetch.mockImplementation((url: string) => {
      if (url === `${BACKEND}/api/v1/local-files`) {
        calls += 1;
        return calls < 3
          ? Promise.reject(new TypeError("Failed to fetch"))
          : reply(200, ROOTS);
      }
      return reply(404, {});
    });
    render(<App />);
    expect(
      await screen.findByRole("button", { name: "Open" }),
    ).toBeInTheDocument();
    expect(calls).toBe(3);
    expect(
      screen.queryByText(/not available right now/),
    ).not.toBeInTheDocument();
  });

  it("says why when the backend cannot offer it, and still lets the user upload", async () => {
    probeSettings.delaysMs = [];
    authenticatedFetch.mockImplementation((url: string) =>
      url === `${BACKEND}/api/v1/local-files`
        ? reply(404, { error: "not_found" })
        : reply(404, {}),
    );
    render(<App />);
    expect(await screen.findByRole("status")).toHaveTextContent(
      /not available right now.*older version.*restart eleVADR/,
    );
    expect(
      screen.queryByRole("button", { name: "Open" }),
    ).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Upload" })).toBeInTheDocument();
  });

  it("stays quiet while it retries and only says something once every check has failed", async () => {
    probeSettings.delaysMs = [300];
    authenticatedFetch.mockImplementation((url: string) =>
      url === `${BACKEND}/api/v1/local-files`
        ? Promise.reject(new TypeError("Failed to fetch"))
        : reply(404, {}),
    );
    render(<App />);
    await screen.findByText("Open a report or packet capture");
    await new Promise((resolve) => window.setTimeout(resolve, 60));
    expect(screen.queryByRole("status")).not.toBeInTheDocument();
    expect(
      await screen.findByRole("status", {}, { timeout: 3000 }),
    ).toHaveTextContent(/not available right now.*did not answer/);
  });

  it("says nothing when it is off on purpose", async () => {
    probeSettings.delaysMs = [];
    backend({ localFiles: false });
    render(<App />);
    await screen.findByText("Open a report or packet capture");
    await new Promise((resolve) => window.setTimeout(resolve, 50));
    expect(
      screen.queryByText(/not available right now/),
    ).not.toBeInTheDocument();
  });

  it("shows no browse button when the backend does not allow it", async () => {
    backend({ localFiles: false });
    render(<App />);
    await screen.findByText("Open a report or packet capture");
    await new Promise((resolve) => window.setTimeout(resolve, 50));
    expect(
      screen.queryByRole("button", { name: "Open" }),
    ).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Upload" })).toBeInTheDocument();
  });

  it("shows a problem from the server in the usual error place", async () => {
    const calls = backend({ localFiles: true });
    authenticatedFetch.mockImplementation((url: string, init?: RequestInit) => {
      calls.push({ url, init });
      if (url === `${BACKEND}/api/v1/local-files`) return reply(200, ROOTS);
      if (url.startsWith(`${BACKEND}/api/v1/local-files?path=`))
        return reply(200, FOLDER);
      if (url === `${BACKEND}/api/v1/pcap-context-discovery/local`)
        return reply(400, {
          error: "not_a_capture",
          message: "That file does not look like a packet capture.",
        });
      return reply(404, {});
    });
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: "Open" }));
    fireEvent.change(await screen.findByLabelText("Folder"), {
      target: { value: "/home/me/captures" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Go" }));
    fireEvent.click(await screen.findByText("plant.pcap"));
    expect(
      await screen.findByText(/does not look like a packet capture/),
    ).toBeInTheDocument();
    expect(screen.queryByText("Choose Context")).not.toBeInTheDocument();
  });
});
