import React, { useCallback, useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import {
  fetchLocalFolder,
  formatBytes,
  joinLocalPath,
  LocalFileProblem,
  LocalListing,
  LocalScope,
} from "../../services/localFiles";
import "./LocalFileBrowser.css";

export interface ChosenLocalCapture {
  kind: "capture" | "report";
  path: string;
  name: string;
  sizeBytes?: number;
}

interface LocalFileBrowserProps {
  scope?: LocalScope;
  /** While a capture is being processed only a saved report can be opened. */
  reportsOnly?: boolean;
  onChoose: (capture: ChosenLocalCapture) => void;
  onClose: () => void;
}

/** A small file browser for the computer that runs eleVADR: pick a packet capture without uploading it. */
const LocalFileBrowser: React.FC<LocalFileBrowserProps> = ({
  scope = "anywhere",
  reportsOnly = false,
  onChoose,
  onClose,
}) => {
  const [listing, setListing] = useState<LocalListing | null>(null);
  const [typed, setTyped] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [roots, setRoots] = useState<LocalListing["roots"]>([]);
  const requestRef = useRef(0);
  const closeRef = useRef<HTMLButtonElement | null>(null);

  const open = useCallback(async (path?: string) => {
    const request = ++requestRef.current;
    setLoading(true);
    setError(null);
    try {
      const result = await fetchLocalFolder(path);
      if (request !== requestRef.current) return;
      if (!result) {
        setError("Opening a capture from this computer is not available.");
        return;
      }
      setListing(result);
      if (result.roots.length) setRoots(result.roots);
      setTyped(result.path ?? "");
    } catch (problem) {
      if (request !== requestRef.current) return;
      setError(
        problem instanceof LocalFileProblem
          ? problem.message
          : "Could not open that folder.",
      );
    } finally {
      if (request === requestRef.current) setLoading(false);
    }
  }, []);

  useEffect(() => {
    void open();
  }, [open]);

  useEffect(() => {
    closeRef.current?.focus();
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  const shared = (listing?.scope ?? scope) === "allowed";
  const visibleEntries = (listing?.entries ?? []).filter(
    (entry) => !reportsOnly || entry.kind !== "capture",
  );
  const here = listing?.path ?? null;
  const showingRoots = !here;

  return createPortal(
    <div className="local-browser-backdrop" role="presentation">
      <div
        className="local-browser-dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby="local-browser-title"
      >
        <div className="local-browser-header">
          <h2 id="local-browser-title">
            {reportsOnly
              ? shared
                ? "Open a saved report from a shared folder"
                : "Open a saved report from this computer"
              : shared
                ? "Open a capture or report from a shared folder"
                : "Open a capture or report from this computer"}
          </h2>
          <button
            ref={closeRef}
            type="button"
            className="local-browser-close"
            onClick={onClose}
          >
            Close
          </button>
        </div>
        <p className="local-browser-note">
          {shared
            ? "These are the folders your administrator has made available. The capture is read where it is, so there is no upload, and the original file is not changed or moved."
            : "The capture is read where it is, so there is no upload. The original file is not changed or moved."}
        </p>

        <form
          className="local-browser-path"
          onSubmit={(event) => {
            event.preventDefault();
            if (typed.trim()) void open(typed.trim());
          }}
        >
          <label htmlFor="local-browser-path-input">Folder</label>
          <input
            id="local-browser-path-input"
            type="text"
            value={typed}
            spellCheck={false}
            autoComplete="off"
            placeholder={
              shared
                ? "Choose a folder below, or type a path inside one"
                : "Type a folder path and press Enter"
            }
            onChange={(event) => setTyped(event.target.value)}
          />
          <button type="submit">Go</button>
          <button
            type="button"
            onClick={() => listing?.parent && void open(listing.parent)}
            disabled={!listing?.parent}
          >
            Up
          </button>
        </form>

        {roots.length > 0 && (
          <div className="local-browser-roots" aria-label="Places">
            {roots.map((root) => (
              <button
                key={root.path}
                type="button"
                onClick={() => void open(root.path)}
              >
                {root.name}
              </button>
            ))}
          </div>
        )}

        {error && (
          <p className="local-browser-error" role="alert">
            {error}
          </p>
        )}

        <div
          className="local-browser-list"
          aria-busy={loading}
          aria-label={here ? `Contents of ${here}` : "Places"}
        >
          {loading && <p className="local-browser-empty">Loading…</p>}
          {!loading && showingRoots && !error && (
            <p className="local-browser-empty">
              Choose a place above, or type a folder path.
            </p>
          )}
          {!loading &&
            here &&
            listing &&
            visibleEntries.length === 0 &&
            !error && (
              <p className="local-browser-empty">
                {reportsOnly
                  ? "No folders or saved reports (.json) here."
                  : "No folders, packet captures (.pcap, .pcapng) or saved reports (.json) here."}
              </p>
            )}
          {!loading &&
            here &&
            visibleEntries.map((entry) => {
              const full = joinLocalPath(here, entry.name);
              return entry.kind === "folder" ? (
                <button
                  key={`d:${entry.name}`}
                  type="button"
                  className="local-browser-row is-folder"
                  onClick={() => void open(full)}
                >
                  <span className="local-browser-name">{entry.name}</span>
                  <span className="local-browser-meta">Folder</span>
                </button>
              ) : (
                <button
                  key={`f:${entry.name}`}
                  type="button"
                  className={`local-browser-row ${entry.kind === "report" ? "is-report" : "is-capture"}`}
                  onClick={() =>
                    onChoose({
                      kind: entry.kind === "report" ? "report" : "capture",
                      path: full,
                      name: entry.name,
                      sizeBytes: entry.sizeBytes,
                    })
                  }
                >
                  <span className="local-browser-name">{entry.name}</span>
                  <span className="local-browser-meta">
                    {entry.kind === "report" ? "Report · " : ""}
                    {formatBytes(entry.sizeBytes)}
                  </span>
                </button>
              );
            })}
          {listing?.truncated && (
            <p className="local-browser-empty">
              This folder has more items than can be shown. Type a more specific
              folder path.
            </p>
          )}
        </div>
      </div>
    </div>,
    document.body,
  );
};

export default LocalFileBrowser;
