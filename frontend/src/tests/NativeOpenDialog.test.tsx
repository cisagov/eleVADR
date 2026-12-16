import React from "react";
import { fireEvent, render, screen } from "@testing-library/react";
import "@testing-library/jest-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "../app/App";
import { createMockReport } from "./reportFactory";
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

const B = "http://127.0.0.1:8765";
const reply = (status: number, body: unknown) =>
  Promise.resolve(
    new Response(JSON.stringify(body), {
      status,
      headers: { "Content-Type": "application/json" },
    }),
  );
const DISCOVERED = {
  assets: [],
  segments: [],
  pairs: [],
  evidenceToken: "tok",
  sourceFilename: "plant.pcap",
  captureId: "cap",
  evidence: { reusable: true, pcapSha256: "a".repeat(64) },
};

interface Options {
  nativeDialog: boolean;
  scope?: "anywhere" | "allowed";
  pick?: () => Promise<Response>;
  report?: () => Promise<Response>;
}

function backend(options: Options) {
  const calls: Array<{ url: string; body?: unknown }> = [];
  authenticatedFetch.mockImplementation((url: string, init?: RequestInit) => {
    calls.push({ url, body: init?.body });
    if (url === `${B}/health`)
      return reply(200, { limits: { maxPcapUploadBytes: 256 * 1024 * 1024 } });
    if (url === `${B}/api/v1/local-files`)
      return reply(200, {
        enabled: true,
        scope: options.scope ?? "anywhere",
        nativeDialog: options.nativeDialog,
        roots: [{ name: "Home", path: "/home/me" }],
        entries: [],
      });
    if (url === `${B}/api/v1/local-files/pick`)
      return options.pick ? options.pick() : reply(200, { cancelled: true });
    if (url === `${B}/api/v1/local-files/report`)
      return options.report ? options.report() : reply(200, createMockReport());
    if (url === `${B}/api/v1/pcap-context-discovery/local`)
      return reply(202, { jobId: "job-1" });
    if (url === `${B}/api/v1/pcap-context-discovery/job-1`)
      return reply(200, {
        status: "completed",
        progress: 100,
        result: DISCOVERED,
      });
    return reply(404, {});
  });
  return calls;
}

const picks = (calls: Array<{ url: string }>) =>
  calls.filter((call) => call.url === `${B}/api/v1/local-files/pick`).length;

describe("opening a saved report", () => {
  beforeEach(() => {
    authenticatedFetch.mockReset();
    resetMaxUploadBytesCache();
    probeSettings.delaysMs = [];
  });

  const pickReport = () =>
    reply(200, {
      kind: "report",
      path: "/home/me/plant-report.json",
      filename: "plant-report.json",
      sizeBytes: 1234,
    });

  it("Open fetches the report the dialog chose and shows it, with no upload", async () => {
    const calls = backend({ nativeDialog: true, pick: pickReport });
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: "Open" }));
    expect(
      await screen.findByRole(
        "navigation",
        { name: "Report sections" },
        { timeout: 6000 },
      ),
    ).toBeInTheDocument();
    const read = calls.find(
      (call) => call.url === `${B}/api/v1/local-files/report`,
    );
    expect(read?.body).toBe(
      JSON.stringify({ path: "/home/me/plant-report.json" }),
    );
    expect(
      calls.some((call) => call.url.includes("pcap-context-discovery")),
    ).toBe(false);
  });

  it("the built-in folder browser opens a report too", async () => {
    const calls = backend({ nativeDialog: false });
    authenticatedFetch.mockImplementation((url: string, init?: RequestInit) => {
      calls.push({ url, body: init?.body });
      if (url === `${B}/health`) return reply(200, {});
      if (url === `${B}/api/v1/local-files`)
        return reply(200, {
          enabled: true,
          scope: "anywhere",
          nativeDialog: false,
          roots: [{ name: "Home", path: "/home/me" }],
          entries: [],
        });
      if (url.startsWith(`${B}/api/v1/local-files?path=`))
        return reply(200, {
          enabled: true,
          scope: "anywhere",
          path: "/home/me",
          parent: "/",
          roots: [],
          entries: [
            { name: "plant-report.json", kind: "report", sizeBytes: 1234 },
          ],
        });
      if (url === `${B}/api/v1/local-files/report`)
        return reply(200, createMockReport());
      return reply(404, {});
    });
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: "Open" }));
    fireEvent.click(await screen.findByRole("button", { name: "Home" }));
    fireEvent.click(await screen.findByText("plant-report.json"));
    expect(
      await screen.findByRole(
        "navigation",
        { name: "Report sections" },
        { timeout: 6000 },
      ),
    ).toBeInTheDocument();
    expect(
      calls.some((call) => call.url === `${B}/api/v1/local-files/report`),
    ).toBe(true);
  });

  it("says why a report cannot be opened", async () => {
    backend({
      nativeDialog: true,
      pick: pickReport,
      report: () =>
        reply(400, {
          error: "report_too_large",
          message:
            "That report is 900 MB, more than the 256 MB a report can be opened at.",
        }),
    });
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: "Open" }));
    expect(
      await screen.findByText(/That report is 900 MB/),
    ).toBeInTheDocument();
  });

  it("treats a JSON file that is not a report exactly as Upload does", async () => {
    const odd = { hello: "world" };
    const outcome = async () => ({
      navigation:
        screen.queryByRole("navigation", { name: "Report sections" }) !== null,
      errors: screen.queryAllByText(/Unable to open file/).length > 0,
    });
    // by Upload
    backend({ nativeDialog: true });
    const first = render(<App />);
    fireEvent.change(await screen.findByLabelText("Open PCAP or JSON report"), {
      target: {
        files: [
          new File([JSON.stringify(odd)], "odd.json", {
            type: "application/json",
          }),
        ],
      },
    });
    await new Promise((resolve) => window.setTimeout(resolve, 600));
    const byUpload = await outcome();
    first.unmount();
    // by Open
    authenticatedFetch.mockReset();
    backend({
      nativeDialog: true,
      pick: pickReport,
      report: () => reply(200, odd),
    });
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: "Open" }));
    await new Promise((resolve) => window.setTimeout(resolve, 600));
    expect(await outcome()).toEqual(byUpload);
  });

  it("asks the system dialog for reports only, and says so, while a capture is being processed", async () => {
    const calls = backend({
      nativeDialog: true,
      pick: () =>
        reply(200, {
          kind: "capture",
          path: "/home/me/plant.pcap",
          filename: "plant.pcap",
          sizeBytes: 1,
        }),
    });
    authenticatedFetch.mockImplementation((url: string, init?: RequestInit) => {
      calls.push({ url, body: init?.body });
      if (url === `${B}/api/v1/local-files`)
        return reply(200, {
          enabled: true,
          scope: "anywhere",
          nativeDialog: true,
          roots: [],
          entries: [],
        });
      if (url === `${B}/api/v1/local-files/pick`)
        return reply(200, {
          kind: "capture",
          path: "/home/me/plant.pcap",
          filename: "plant.pcap",
          sizeBytes: 1,
        });
      if (url === `${B}/api/v1/pcap-context-discovery/local`)
        return reply(202, { jobId: "job-1" });
      if (url === `${B}/api/v1/pcap-context-discovery/job-1`)
        return reply(200, {
          status: "running",
          stage: "zeek",
          progress: 20,
          message: "Analyzing",
        });
      return reply(404, {});
    });
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: "Open" }));
    expect(
      await screen.findByText(
        /only a saved report \(\.json\) can be opened now/,
      ),
    ).toBeInTheDocument();
    authenticatedFetch.mockImplementation((url: string, init?: RequestInit) => {
      calls.push({ url, body: init?.body });
      return url === `${B}/api/v1/local-files/pick`
        ? reply(200, { cancelled: true })
        : reply(404, {});
    });
    fireEvent.click(screen.getByRole("button", { name: "Open" }));
    await screen.findByText(/only a saved report/);
    const picks = calls.filter(
      (call) => call.url === `${B}/api/v1/local-files/pick`,
    );
    expect(picks[0].body).toBe(JSON.stringify({ reportsOnly: false }));
    expect(picks[picks.length - 1].body).toBe(
      JSON.stringify({ reportsOnly: true }),
    );
  });
});

describe("the Upload and Open buttons", () => {
  beforeEach(() => {
    authenticatedFetch.mockReset();
    resetMaxUploadBytesCache();
    probeSettings.delaysMs = [];
  });

  it("explain themselves, including the upload limit", async () => {
    backend({ nativeDialog: true });
    render(<App />);
    await screen.findByRole("button", { name: "Open" });
    expect(screen.getByRole("button", { name: "Upload" })).toBeInTheDocument();
    expect(
      await screen.findByText(/Best for captures up to 256 MB/),
    ).toBeInTheDocument();
    expect(screen.getByText(/no upload and no size limit/)).toBeInTheDocument();
    expect(
      screen.getAllByText(/Also opens a saved report \(\.json\)/),
    ).toHaveLength(2); // both buttons
    expect(screen.queryByText(/Browse/)).not.toBeInTheDocument();
  });

  it("show only Upload, with its own help, when this computer cannot open a capture directly", async () => {
    authenticatedFetch.mockImplementation((url: string) =>
      url === `${B}/api/v1/local-files`
        ? reply(404, { error: "local_files_disabled" })
        : reply(404, {}),
    );
    render(<App />);
    expect(
      await screen.findByRole("button", { name: "Upload" }),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/Sends the file through your browser/),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Open" }),
    ).not.toBeInTheDocument();
  });

  it("Open shows the system's own dialog and starts the analysis from the file chosen, with no upload", async () => {
    const calls = backend({
      nativeDialog: true,
      pick: () =>
        reply(200, {
          path: "/home/me/caps/plant.pcap",
          filename: "plant.pcap",
          sizeBytes: 1610612736,
        }),
    });
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: "Open" }));
    expect(
      await screen.findByText("Choose Context", {}, { timeout: 6000 }),
    ).toBeInTheDocument();
    const start = calls.find(
      (call) => call.url === `${B}/api/v1/pcap-context-discovery/local`,
    );
    expect(start?.body).toBe(
      JSON.stringify({ path: "/home/me/caps/plant.pcap" }),
    );
    expect(
      screen.queryByRole("dialog", {
        name: /Open a capture or report from this computer/,
      }),
    ).not.toBeInTheDocument();
    expect(
      calls.some((call) => call.url === `${B}/api/v1/pcap-context-discovery`),
    ).toBe(false);
  });

  it("shows that it is waiting while the dialog is open", async () => {
    let finish: (value: Response) => void = () => undefined;
    backend({
      nativeDialog: true,
      pick: () =>
        new Promise<Response>((resolve) => {
          finish = resolve;
        }),
    });
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: "Open" }));
    const waiting = await screen.findByRole("button", {
      name: /Waiting for the file dialog/,
    });
    expect(waiting).toBeDisabled();
    expect(screen.getByText(/look behind this window/)).toBeInTheDocument();
    finish(new Response(JSON.stringify({ cancelled: true }), { status: 200 }));
    expect(await screen.findByRole("button", { name: "Open" })).toBeEnabled();
  });

  it("does nothing, and says nothing, when the person cancels the dialog", async () => {
    const calls = backend({ nativeDialog: true });
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: "Open" }));
    await screen.findByRole("button", { name: "Open" });
    expect(picks(calls)).toBe(1);
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(calls.some((call) => call.url.endsWith("/local"))).toBe(false);
    expect(
      screen.queryByRole("dialog", { name: /Open a capture/ }),
    ).not.toBeInTheDocument();
  });

  it("shows why a chosen file cannot be used", async () => {
    backend({
      nativeDialog: true,
      pick: () =>
        reply(400, {
          error: "not_a_capture",
          message: "That file does not look like a packet capture.",
        }),
    });
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: "Open" }));
    expect(
      await screen.findByText(/does not look like a packet capture/),
    ).toBeInTheDocument();
  });

  it("falls back to the built-in folder browser, once, when the system dialog cannot be shown", async () => {
    const calls = backend({
      nativeDialog: true,
      pick: () =>
        reply(501, {
          error: "native_dialog_unavailable",
          message: "cannot open display",
        }),
    });
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: "Open" }));
    expect(
      await screen.findByRole("dialog", {
        name: /Open a capture or report from this computer/,
      }),
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Close" }));
    fireEvent.click(screen.getByRole("button", { name: "Open" }));
    expect(
      await screen.findByRole("dialog", {
        name: /Open a capture or report from this computer/,
      }),
    ).toBeInTheDocument();
    expect(picks(calls)).toBe(1); // the second click goes straight to the folder browser
  });

  it("uses the folder browser straight away when the backend cannot show the system dialog", async () => {
    const calls = backend({ nativeDialog: false });
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: "Open" }));
    expect(
      await screen.findByRole("dialog", {
        name: /Open a capture or report from this computer/,
      }),
    ).toBeInTheDocument();
    expect(picks(calls)).toBe(0);
  });

  it("never uses the system dialog when the folders are limited by an administrator", async () => {
    const calls = backend({ nativeDialog: true, scope: "allowed" });
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: "Open" }));
    expect(
      await screen.findByRole("dialog", { name: /shared folder/ }),
    ).toBeInTheDocument();
    expect(picks(calls)).toBe(0);
  });

  it("clicking the help text does not open the upload dialog", async () => {
    backend({ nativeDialog: true });
    render(<App />);
    await screen.findByRole("button", { name: "Open" });
    const input = screen.getByLabelText(
      "Open PCAP or JSON report",
    ) as HTMLInputElement;
    const click = vi.spyOn(input, "click");
    fireEvent.click(screen.getByText(/no upload and no size limit/));
    expect(click).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Upload" }));
    expect(click).toHaveBeenCalled();
  });
});
