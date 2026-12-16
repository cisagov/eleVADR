import { authApiUrl, authenticatedFetch } from "./authService";

/** Browsing this computer's folders, for opening a capture where it is instead of uploading it. */
export interface LocalFolderEntry {
  name: string;
  kind: "folder" | "capture" | "report";
  sizeBytes?: number;
  modified?: number;
}

export interface LocalRoot {
  name: string;
  path: string;
}

/** "anywhere": any folder on this computer. "allowed": only the folders an administrator listed (a shared server). */
export type LocalScope = "anywhere" | "allowed";

export interface LocalListing {
  scope: LocalScope;
  path: string | null;
  parent: string | null;
  entries: LocalFolderEntry[];
  roots: LocalRoot[];
  truncated?: boolean;
}

// Resolved when used, against the same backend address as every other call (the app may be served from another port).
export const localFilesUrl = (): string => authApiUrl("/api/v1/local-files");
export const localDiscoveryUrl = (): string =>
  authApiUrl("/api/v1/pcap-context-discovery/local");

/** Thrown for a problem with the chosen path; the message is safe to show. */
export class LocalFileProblem extends Error {
  code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "LocalFileProblem";
    this.code = code;
  }
}

async function readBody(response: Response): Promise<Record<string, unknown>> {
  try {
    const body: unknown = await response.json();
    return body && typeof body === "object"
      ? (body as Record<string, unknown>)
      : {};
  } catch {
    return {};
  }
}

/**
 * The folders in `path`, or this computer's starting places when `path` is empty.
 * Returns null when opening captures from this computer is not available (for example on a shared server).
 */
export async function fetchLocalFolder(
  path?: string,
): Promise<LocalListing | null> {
  const url = path
    ? `${localFilesUrl()}?path=${encodeURIComponent(path)}`
    : localFilesUrl();
  let response: Response;
  try {
    response = await authenticatedFetch(url, { cache: "no-store" });
  } catch {
    return null;
  }
  const body = await readBody(response);
  if (response.status === 404 || response.status === 403) {
    if (!path) return null;
  }
  if (!response.ok) {
    throw new LocalFileProblem(
      String(body.error || "unavailable"),
      String(
        body.message || `Could not open that folder (${response.status}).`,
      ),
    );
  }
  return {
    scope: body.scope === "allowed" ? "allowed" : "anywhere",
    path: typeof body.path === "string" ? body.path : null,
    parent: typeof body.parent === "string" ? body.parent : null,
    entries: Array.isArray(body.entries)
      ? (body.entries as LocalFolderEntry[])
      : [],
    roots: Array.isArray(body.roots) ? (body.roots as LocalRoot[]) : [],
    truncated: body.truncated === true,
  };
}

/** Timing for re-checking whether browsing is available. A page can load while the backend is still starting. */
export const probeSettings = { delaysMs: [2000, 6000, 15000] };

export type LocalFilesProbe =
  | { state: "available"; scope: LocalScope; nativeDialog: boolean }
  | { state: "disabled" }
  | { state: "unreachable"; reason: string };

/**
 * Asks whether opening a capture from this computer is available, and says why not when it is not.
 * "disabled" is a deliberate answer (a shared server, a read-only account, not signed in) and is not worth mentioning.
 * "unreachable" means the backend did not answer or does not know the feature, which is worth telling the user.
 */
export async function probeLocalFiles(): Promise<LocalFilesProbe> {
  let response: Response;
  try {
    // Anything that goes wrong before an answer arrives (including building the address) is "no answer".
    response = await authenticatedFetch(localFilesUrl(), { cache: "no-store" });
  } catch {
    return {
      state: "unreachable",
      reason: "the eleVADR backend did not answer",
    };
  }
  const body = await readBody(response);
  if (response.ok) {
    return {
      state: "available",
      scope: body.scope === "allowed" ? "allowed" : "anywhere",
      nativeDialog: body.nativeDialog === true,
    };
  }
  if (
    (response.status === 404 && body.error === "local_files_disabled") ||
    response.status === 403 ||
    response.status === 401
  )
    return { state: "disabled" };
  if (response.status === 404)
    return {
      state: "unreachable",
      reason:
        "this backend is an older version without the feature; restart eleVADR so it uses the current version",
    };
  return {
    state: "unreachable",
    reason: `the backend returned an error (${response.status})`,
  };
}

export const localPickUrl = (): string =>
  authApiUrl("/api/v1/local-files/pick");
export const localReportUrl = (): string =>
  authApiUrl("/api/v1/local-files/report");

export type NativePick =
  | {
      state: "picked";
      kind: "capture" | "report";
      path: string;
      name: string;
      sizeBytes?: number;
    }
  | { state: "cancelled" }
  | { state: "unavailable"; reason: string }
  | { state: "problem"; message: string };

/**
 * Shows the operating system's own "Open file" dialog on this computer (the backend opens it) and returns the file chosen.
 * "unavailable" means no such dialog can be shown here, so the caller should use the built-in folder browser; "problem"
 * is a file that was chosen but cannot be used, with a message to show.
 */
export async function pickLocalCapture(
  options: { reportsOnly?: boolean } = {},
): Promise<NativePick> {
  let response: Response;
  try {
    response = await authenticatedFetch(localPickUrl(), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ reportsOnly: options.reportsOnly === true }),
    });
  } catch {
    return {
      state: "unavailable",
      reason: "the eleVADR backend did not answer",
    };
  }
  const body = await readBody(response);
  if (response.ok) {
    if (body.cancelled === true) return { state: "cancelled" };
    if (typeof body.path === "string" && body.path)
      return {
        state: "picked",
        kind: body.kind === "report" ? "report" : "capture",
        path: body.path,
        name: String(body.filename || body.path),
        sizeBytes:
          typeof body.sizeBytes === "number" ? body.sizeBytes : undefined,
      };
    return { state: "unavailable", reason: "the backend gave no file" };
  }
  if (response.status === 400)
    return {
      state: "problem",
      message: String(body.message || "That file cannot be opened."),
    };
  if (response.status === 409)
    return {
      state: "problem",
      message: String(body.message || "A file dialog is already open."),
    };
  return {
    state: "unavailable",
    reason: String(
      body.message || `the backend returned an error (${response.status})`,
    ),
  };
}

/** The contents of a saved report on this computer, as if the file had been uploaded. */
export async function fetchLocalReport(path: string): Promise<Blob> {
  const response = await authenticatedFetch(localReportUrl(), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ path }),
  });
  if (!response.ok) {
    const body = await readBody(response);
    throw new LocalFileProblem(
      String(body.error || "unreadable"),
      String(
        body.message || `That report could not be opened (${response.status}).`,
      ),
    );
  }
  return response.blob();
}

/** Joins a folder and an entry name with the folder's own separator. */
export function joinLocalPath(folder: string, name: string): string {
  const separator = folder.includes("\\") && !folder.includes("/") ? "\\" : "/";
  return folder.endsWith(separator)
    ? `${folder}${name}`
    : `${folder}${separator}${name}`;
}

export function formatBytes(bytes: number | undefined): string {
  if (typeof bytes !== "number" || !Number.isFinite(bytes)) return "";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value >= 10 || unit === 0 ? Math.round(value) : value.toFixed(1)} ${units[unit]}`;
}
