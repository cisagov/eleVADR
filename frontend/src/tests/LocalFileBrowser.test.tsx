import React from "react";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import "@testing-library/jest-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import LocalFileBrowser from "../app/components/LocalFileBrowser/LocalFileBrowser";
import { formatBytes, joinLocalPath } from "../app/services/localFiles";

const authenticatedFetch = vi.fn();
vi.mock("../app/services/authService", () => ({
  authApiUrl: (path: string) => path,
  authenticatedFetch: (...args: unknown[]) => authenticatedFetch(...args),
}));

const json = (status: number, body: unknown) =>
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
  roots: [
    { name: "Home", path: "C:\\Users\\me" },
    { name: "C:\\", path: "C:\\" },
  ],
};
const CAPTURES = {
  enabled: true,
  path: "C:\\captures",
  parent: "C:\\",
  roots: [],
  entries: [
    { name: "site-a", kind: "folder" },
    { name: "plant.pcap", kind: "capture", sizeBytes: 2_254_857_830 },
  ],
};

function serve(routes: Record<string, () => Promise<Response>>) {
  authenticatedFetch.mockImplementation((url: string) => {
    const handler = routes[url];
    if (!handler) throw new Error(`unexpected request ${url}`);
    return handler();
  });
}

describe("browsing this computer for a capture", () => {
  beforeEach(() => {
    authenticatedFetch.mockReset();
  });

  it("starts at the places, then opens folders and picks a capture", async () => {
    serve({
      "/api/v1/local-files": () => json(200, ROOTS),
      [`/api/v1/local-files?path=${encodeURIComponent("C:\\captures")}`]: () =>
        json(200, CAPTURES),
    });
    const onChoose = vi.fn();
    render(<LocalFileBrowser onChoose={onChoose} onClose={vi.fn()} />);

    expect(
      await screen.findByRole("button", { name: "Home" }),
    ).toBeInTheDocument();
    expect(screen.getByText(/Choose a place above/)).toBeInTheDocument();

    const input = screen.getByLabelText("Folder");
    fireEvent.change(input, { target: { value: "C:\\captures" } });
    fireEvent.click(screen.getByRole("button", { name: "Go" }));

    expect(await screen.findByText("plant.pcap")).toBeInTheDocument();
    expect(screen.getByText("2.1 GB")).toBeInTheDocument();
    expect(screen.getByText("site-a")).toBeInTheDocument();

    fireEvent.click(screen.getByText("plant.pcap"));
    expect(onChoose).toHaveBeenCalledWith({
      kind: "capture",
      path: "C:\\captures\\plant.pcap",
      name: "plant.pcap",
      sizeBytes: 2_254_857_830,
    });
  });

  it("goes into a folder and back up", async () => {
    const inner = {
      enabled: true,
      path: "C:\\captures\\site-a",
      parent: "C:\\captures",
      roots: [],
      entries: [],
    };
    serve({
      "/api/v1/local-files": () => json(200, ROOTS),
      [`/api/v1/local-files?path=${encodeURIComponent("C:\\captures")}`]: () =>
        json(200, CAPTURES),
      [`/api/v1/local-files?path=${encodeURIComponent("C:\\captures\\site-a")}`]:
        () => json(200, inner),
    });
    render(<LocalFileBrowser onChoose={vi.fn()} onClose={vi.fn()} />);
    await screen.findByRole("button", { name: "Home" });
    fireEvent.change(screen.getByLabelText("Folder"), {
      target: { value: "C:\\captures" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Go" }));
    fireEvent.click(await screen.findByText("site-a"));
    expect(
      await screen.findByText(
        /No folders, packet captures .* or saved reports/,
      ),
    ).toBeInTheDocument();
    expect(screen.getByLabelText("Folder")).toHaveValue("C:\\captures\\site-a");
    fireEvent.click(screen.getByRole("button", { name: "Up" }));
    expect(await screen.findByText("plant.pcap")).toBeInTheDocument();
  });

  it("explains a folder that cannot be opened and stays usable", async () => {
    serve({
      "/api/v1/local-files": () => json(200, ROOTS),
      [`/api/v1/local-files?path=${encodeURIComponent("C:\\nope")}`]: () =>
        json(400, {
          error: "not_found",
          message: "That folder does not exist.",
        }),
    });
    render(<LocalFileBrowser onChoose={vi.fn()} onClose={vi.fn()} />);
    await screen.findByRole("button", { name: "Home" });
    fireEvent.change(screen.getByLabelText("Folder"), {
      target: { value: "C:\\nope" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Go" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "That folder does not exist.",
    );
    expect(screen.getByRole("button", { name: "Home" })).toBeInTheDocument();
  });

  it("says so when opening captures from this computer is not available", async () => {
    serve({
      "/api/v1/local-files": () => json(404, { error: "local_files_disabled" }),
    });
    render(<LocalFileBrowser onChoose={vi.fn()} onClose={vi.fn()} />);
    expect(await screen.findByRole("alert")).toHaveTextContent(/not available/);
  });

  it("closes with Escape and with the Close button, and tells the user the file stays put", async () => {
    serve({ "/api/v1/local-files": () => json(200, ROOTS) });
    const onClose = vi.fn();
    render(<LocalFileBrowser onChoose={vi.fn()} onClose={onClose} />);
    await screen.findByRole("button", { name: "Home" });
    expect(screen.getByText(/no upload/)).toBeInTheDocument();
    fireEvent.keyDown(window, { key: "Escape" });
    fireEvent.click(screen.getByRole("button", { name: "Close" }));
    expect(onClose).toHaveBeenCalledTimes(2);
    expect(screen.getByRole("dialog")).toHaveAttribute("aria-modal", "true");
  });

  it("warns when a folder has more items than can be shown", async () => {
    serve({
      "/api/v1/local-files": () => json(200, ROOTS),
      [`/api/v1/local-files?path=${encodeURIComponent("C:\\big")}`]: () =>
        json(200, { ...CAPTURES, path: "C:\\big", truncated: true }),
    });
    render(<LocalFileBrowser onChoose={vi.fn()} onClose={vi.fn()} />);
    await screen.findByRole("button", { name: "Home" });
    fireEvent.change(screen.getByLabelText("Folder"), {
      target: { value: "C:\\big" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Go" }));
    await waitFor(() =>
      expect(
        screen.getByText(/more items than can be shown/),
      ).toBeInTheDocument(),
    );
  });
});

describe("in a shared-folder (allow-list) setup", () => {
  beforeEach(() => {
    authenticatedFetch.mockReset();
  });

  it("says shared folders, offers only the allowed places, and cannot go above the top", async () => {
    const top = {
      enabled: true,
      scope: "allowed",
      path: "/srv/drop",
      parent: null,
      roots: [],
      entries: [{ name: "plant.pcap", kind: "capture", sizeBytes: 1024 }],
    };
    serve({
      "/api/v1/local-files": () =>
        json(200, {
          ...ROOTS,
          scope: "allowed",
          roots: [{ name: "drop", path: "/srv/drop" }],
        }),
      [`/api/v1/local-files?path=${encodeURIComponent("/srv/drop")}`]: () =>
        json(200, top),
    });
    render(
      <LocalFileBrowser scope="allowed" onChoose={vi.fn()} onClose={vi.fn()} />,
    );
    expect(
      await screen.findByRole("heading", {
        name: "Open a capture or report from a shared folder",
      }),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/your administrator has made available/),
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "drop" }));
    expect(await screen.findByText("plant.pcap")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Up" })).toBeDisabled();
  });

  it("shows the server's reason for a folder outside the allowed ones", async () => {
    serve({
      "/api/v1/local-files": () => json(200, { ...ROOTS, scope: "allowed" }),
      [`/api/v1/local-files?path=${encodeURIComponent("/etc")}`]: () =>
        json(400, {
          error: "outside_allowed_folders",
          message:
            "That location is not one of the folders that may be opened here.",
        }),
    });
    render(
      <LocalFileBrowser scope="allowed" onChoose={vi.fn()} onClose={vi.fn()} />,
    );
    await screen.findByRole("button", { name: "Home" });
    fireEvent.change(screen.getByLabelText("Folder"), {
      target: { value: "/etc" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Go" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      /not one of the folders that may be opened here/,
    );
  });
});

describe("saved reports in the folder browser", () => {
  beforeEach(() => {
    authenticatedFetch.mockReset();
  });

  const WITH_REPORT = {
    enabled: true,
    path: "C:\\captures",
    parent: "C:\\",
    roots: [],
    entries: [
      { name: "plant.pcap", kind: "capture", sizeBytes: 2048 },
      { name: "plant-report.json", kind: "report", sizeBytes: 5_000_000 },
    ],
  };
  const open = async (reportsOnly: boolean, onChoose = vi.fn()) => {
    serve({
      "/api/v1/local-files": () => json(200, ROOTS),
      [`/api/v1/local-files?path=${encodeURIComponent("C:\\captures")}`]: () =>
        json(200, WITH_REPORT),
    });
    render(
      <LocalFileBrowser
        reportsOnly={reportsOnly}
        onChoose={onChoose}
        onClose={vi.fn()}
      />,
    );
    await screen.findByRole("button", { name: "Home" });
    fireEvent.change(screen.getByLabelText("Folder"), {
      target: { value: "C:\\captures" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Go" }));
    return onChoose;
  };

  it("lists reports next to captures, marked as reports, and picking one says what it is", async () => {
    const onChoose = await open(false);
    expect(await screen.findByText("plant.pcap")).toBeInTheDocument();
    expect(screen.getByText(/Report · 4\.8 MB/)).toBeInTheDocument();
    expect(
      screen.getByRole("heading", {
        name: "Open a capture or report from this computer",
      }),
    ).toBeInTheDocument();
    fireEvent.click(screen.getByText("plant-report.json"));
    expect(onChoose).toHaveBeenCalledWith({
      kind: "report",
      path: "C:\\captures\\plant-report.json",
      name: "plant-report.json",
      sizeBytes: 5_000_000,
    });
  });

  it("shows only reports, and says so, while a capture is being processed", async () => {
    await open(true);
    expect(await screen.findByText("plant-report.json")).toBeInTheDocument();
    expect(screen.queryByText("plant.pcap")).not.toBeInTheDocument();
    expect(
      screen.getByRole("heading", {
        name: "Open a saved report from this computer",
      }),
    ).toBeInTheDocument();
  });
});

describe("helpers", () => {
  it("joins with the folder's own separator", () => {
    expect(joinLocalPath("C:\\captures", "a.pcap")).toBe(
      "C:\\captures\\a.pcap",
    );
    expect(joinLocalPath("C:\\", "a.pcap")).toBe("C:\\a.pcap");
    expect(joinLocalPath("/home/me", "a.pcap")).toBe("/home/me/a.pcap");
    expect(joinLocalPath("/", "a.pcap")).toBe("/a.pcap");
  });

  it("shows sizes people can read", () => {
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(1536)).toBe("1.5 KB");
    expect(formatBytes(268_435_456)).toBe("256 MB");
    expect(formatBytes(2_254_857_830)).toBe("2.1 GB");
    expect(formatBytes(undefined)).toBe("");
  });
});
