import { createPortal } from "react-dom";
import React, {
  ChangeEvent,
  Dispatch,
  SetStateAction,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { ElevadrReport } from "../../types/Report";
import { normalizeElevadrReport } from "../../utils/reportCompatibility";
import { fetchWithRetry } from "../../utils/fetchRetry";
import { readJsonFile, readJsonOrNull } from "../../utils/parseJsonOffThread";
import {
  activateProfile,
  createEmptyProfile,
  listProfiles,
  loadActiveProfile,
  normalizeProfile,
  removeProfile,
  saveProfileWithinQuota,
  describeStorageUsage,
  describeTrim,
  removeObservedDataFromStored,
  storageUsage,
  profileStorageMode,
  storageLimitChars,
} from "../DetectionConfiguration/profile";
import {
  onStoreStatus,
  storeError,
} from "../DetectionConfiguration/profileStore";
import { DetectionConfigurationProfile } from "../DetectionConfiguration/types";
import { ALL_DETECTION_MODULES } from "../DetectionConfiguration/moduleCatalog";
import {
  mergeScanIntoProfile,
  ZeekScanResult,
} from "../DetectionConfiguration/zeekScanner";
import "./UploadForm.css";
import { authenticatedFetch } from "../../services/authService";
import LocalFileBrowser, {
  ChosenLocalCapture,
} from "../LocalFileBrowser/LocalFileBrowser";
import {
  fetchLocalReport,
  formatBytes,
  localDiscoveryUrl,
  LocalScope,
  pickLocalCapture,
  probeLocalFiles,
  probeSettings,
} from "../../services/localFiles";
import { fetchMaxUploadBytes } from "../../services/uploadLimit";

const PCAP_ANALYSIS_URL = (() => {
  const configured = (
    import.meta as ImportMeta & { env?: Record<string, string | undefined> }
  ).env?.VITE_PCAP_ANALYSIS_URL?.trim();
  return configured || "/api/v1/pcap-analysis";
})();
const PCAP_CONTEXT_DISCOVERY_URL = (() => {
  const configured = (
    import.meta as ImportMeta & { env?: Record<string, string | undefined> }
  ).env?.VITE_PCAP_CONTEXT_DISCOVERY_URL?.trim();
  return configured || "/api/v1/pcap-context-discovery";
})();

interface ProgressEvent {
  stage: string;
  progress: number | null;
  message: string;
  detail?: string | null;
  elapsedSeconds?: number;
}
interface RecoverableJob {
  jobId: string;
  phase: string;
  status: string;
  message?: string;
  detail?: string;
  sourceFilename?: string;
  progress?: number | null;
}
interface UploadFormProps {
  recoveryJob?: RecoverableJob | null;
  onReportLoaded: (report: ElevadrReport) => void;
  report: ElevadrReport | null;
  isAnalyzing: boolean;
  setIsAnalyzing?: Dispatch<SetStateAction<boolean>>;
  inputId?: string;
  onOpenDetectionContext?: () => void;
  onOpenDetectionModules?: () => void;
  nestedDialogOpen?: boolean;
  profileRevision?: number;
  refreshRequestRevision?: number;
  onReanalysisStatus?: (
    status: "started" | "completed" | "failed" | "unavailable",
    message?: string,
  ) => void;
}
type SupportedFileKind = "pcap" | "json";

class AnalysisCanceledError extends Error {
  constructor(message = "Analysis canceled.") {
    super(message);
    this.name = "AnalysisCanceledError";
  }
}

const UploadForm: React.FC<UploadFormProps> = ({
  onReportLoaded,
  recoveryJob,
  report,
  isAnalyzing,
  setIsAnalyzing,
  inputId,
  onOpenDetectionContext,
  onOpenDetectionModules,
  nestedDialogOpen = false,
  profileRevision = 0,
  refreshRequestRevision = 0,
  onReanalysisStatus,
}) => {
  const [error, setError] = useState<string | null>(null);
  const [progress, setProgress] = useState<ProgressEvent | null>(null);
  const [progressMinimized, setProgressMinimized] = useState(false);
  const [notice, setNotice] = useState<"evidence" | null>(null);
  const [pendingPcap, setPendingPcap] = useState<File | null>(null);
  // True when the backend runs on this computer and can open a capture where it is, without an upload.
  const [localFilesAvailable, setLocalFilesAvailable] = useState(false);
  // The backend can show the system's own Open dialog (it runs on this computer). Cleared if showing it fails.
  const [nativeDialogAvailable, setNativeDialogAvailable] = useState(false);
  const [pickingFile, setPickingFile] = useState(false);
  const [uploadLimit, setUploadLimit] = useState<number | null>(null);
  // Set when the check could not reach the feature (as opposed to it being off on purpose).
  const [localFilesProblem, setLocalFilesProblem] = useState<string | null>(
    null,
  );
  const [localFilesScope, setLocalFilesScope] =
    useState<LocalScope>("anywhere");
  const [localBrowserOpen, setLocalBrowserOpen] = useState(false);
  // The expanded popup is non-modal. Any interaction outside it collapses
  // progress to the title bar without blocking the underlying action.
  useEffect(() => {
    const progressVisible =
      isAnalyzing || (notice === "evidence" && !!pendingPcap);
    if (!progressVisible || progressMinimized) return;
    const handleOutsidePointer = (event: PointerEvent) => {
      const target = event.target;
      if (!(target instanceof Node)) return;
      // Preserve clicks inside the popup; outside clicks still reach their targets.
      if (document.querySelector(".analysis-slide-down")?.contains(target))
        return;
      setProgressMinimized(true);
    };
    document.addEventListener("pointerdown", handleOutsidePointer, true);
    return () =>
      document.removeEventListener("pointerdown", handleOutsidePointer, true);
  }, [isAnalyzing, progressMinimized, notice, pendingPcap]);

  const [phase, setPhase] = useState<"evidence" | "modules">("evidence");
  const [selectedFileName, setSelectedFileName] = useState<string | null>(null);
  const [selectedFileKind, setSelectedFileKind] =
    useState<SupportedFileKind | null>(null);
  const [contextDialogOpen, setContextDialogOpen] = useState(false);
  const [selectedProfileId, setSelectedProfileId] = useState(() => {
    const stored = listProfiles();
    const active = loadActiveProfile();
    return stored.some((profile) => profile.id === active.id)
      ? active.id
      : stored[0]?.id || "";
  });
  const [profileListRevision, setProfileListRevision] = useState(0);
  const [contextMessage, setContextMessage] = useState<string | null>(null);
  // Shown after the dialog closes, so a Context that could not be fully stored is never silent.
  const [saveNote, setSaveNote] = useState<string | null>(null);
  // A failed background write to browser storage (Contexts stay available in memory until the page closes).
  const [storeFault, setStoreFault] = useState<string | null>(() =>
    storeError(),
  );
  useEffect(() => onStoreStatus(() => setStoreFault(storeError())), []);
  const [contextDiscovery, setContextDiscovery] =
    useState<ZeekScanResult | null>(null);
  const [zeekEvidenceToken, setZeekEvidenceToken] = useState<string | null>(
    null,
  );
  const [zeekEvidencePcapSha256, setZeekEvidencePcapSha256] = useState<
    string | null
  >(null);
  const [retainedCaptureId, setRetainedCaptureId] = useState<string | null>(
    null,
  );
  const [lastPcapSession, setLastPcapSession] = useState<{
    file: File;
    evidenceToken: string;
    pcapSha256: string;
    captureId?: string | null;
  } | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const activeJobUrlRef = useRef<string | null>(null);
  const cancelRequestedRef = useRef(false);
  const lastHandledRefreshRequestRef = useRef(refreshRequestRevision);

  const recoveryHandledRef = useRef<string | null>(null);
  // Reattach to server-owned jobs after authentication. Never upload or rerun Zeek.
  useEffect(() => {
    if (
      !recoveryJob ||
      activeJobUrlRef.current ||
      recoveryHandledRef.current === recoveryJob.jobId
    )
      return;
    if (isAnalyzing && !activeJobUrlRef.current) return;
    recoveryHandledRef.current = recoveryJob.jobId;
    let canceled = false;
    const url = `${recoveryJob.phase === "evidence" ? PCAP_CONTEXT_DISCOVERY_URL : PCAP_ANALYSIS_URL}/${encodeURIComponent(recoveryJob.jobId)}`;
    const resume = async () => {
      activeJobUrlRef.current = url;
      setPhase(recoveryJob.phase === "evidence" ? "evidence" : "modules");
      setProgressMinimized(false);
      setNotice(null);
      setError(null);
      setIsAnalyzing?.(true);
      try {
        for (;;) {
          const response = await authenticatedFetch(url, { cache: "no-store" });
          if (!response.ok)
            throw new Error(
              `Unable to reconnect to processing job (${response.status}).`,
            );
          const job = (await response.json()) as {
            status: string;
            stage?: string;
            progress?: number | null;
            message?: string;
            detail?: string;
            elapsedSeconds?: number;
            result?: unknown;
          };
          if (canceled) return;
          setProgress({
            stage: job.stage || "processing",
            progress: job.progress ?? null,
            message: job.message || "Processing capture…",
            detail: job.detail,
            elapsedSeconds: job.elapsedSeconds,
          });
          if (job.status === "completed") {
            if (recoveryJob.phase === "modules") {
              const { report: normalized } = normalizeElevadrReport(job.result);
              onReportLoaded(normalized);
              setProgress(null);
            } else {
              const result = job.result as ZeekScanResult & {
                evidenceToken?: string;
                sourceFilename?: string;
                evidence?: { pcapSha256?: string };
                captureId?: string;
              };
              if (!result?.evidenceToken || !result.evidence?.pcapSha256)
                throw new Error(
                  "Recovered evidence is missing its reusable token. Collect evidence again.",
                );
              const filename =
                result.sourceFilename || recoveryJob.sourceFilename;
              if (!filename || !/\.pcap(?:ng)?$/i.test(filename))
                throw new Error(
                  "Recovered job does not include the original PCAP filename. Cannot safely reuse Zeek evidence.",
                );
              setPendingPcap(new File([], filename));
              setSelectedFileName(filename);
              setSelectedFileKind("pcap");
              setContextDiscovery(result);
              setZeekEvidenceToken(result.evidenceToken);
              setZeekEvidencePcapSha256(result.evidence.pcapSha256);
              setRetainedCaptureId(result.captureId || null);
              setNotice("evidence");
            }
            return;
          }
          if (job.status === "failed" || job.status === "canceled") {
            throw new Error(job.message || `Processing job ${job.status}.`);
          }
          await new Promise((resolve) => window.setTimeout(resolve, 1500));
          if (canceled) return;
        }
      } catch (err) {
        if (!canceled)
          setError(err instanceof Error ? err.message : "Job recovery failed.");
      } finally {
        if (!canceled) {
          activeJobUrlRef.current = null;
          setIsAnalyzing?.(false);
        }
      }
    };
    void resume();
    return () => {
      canceled = true;
    };
  }, [recoveryJob?.jobId]);

  // Is opening a capture from this computer available? The page can load before the backend is ready, so an
  // unanswered check is repeated a few times and again when the tab is shown, instead of hiding the button for good.
  useEffect(() => {
    let canceled = false;
    void fetchMaxUploadBytes().then((value) => {
      if (!canceled) setUploadLimit(value);
    });
    let timer: number | undefined;
    let attempt = 0;
    let settled = false;
    const check = async () => {
      if (settled || canceled) return;
      const probe = await probeLocalFiles();
      if (canceled) return;
      if (probe.state === "available") {
        settled = true;
        setLocalFilesAvailable(true);
        setNativeDialogAvailable(
          probe.nativeDialog && probe.scope === "anywhere",
        );
        setLocalFilesScope(probe.scope);
        setLocalFilesProblem(null);
      } else if (probe.state === "disabled") {
        settled = true;
        setLocalFilesAvailable(false);
        setLocalFilesProblem(null);
      } else {
        // Say nothing while retries remain (a backend that is still starting answers a moment later); only tell the
        // user once the check has failed every time.
        const delay = probeSettings.delaysMs[attempt++];
        if (delay !== undefined)
          timer = window.setTimeout(
            () => void check().catch(() => undefined),
            delay,
          );
        else setLocalFilesProblem(probe.reason);
      }
    };
    const recheck = () => {
      if (document.visibilityState === "hidden" || settled) return;
      window.clearTimeout(timer);
      void check().catch(() => undefined);
    };
    void check().catch(() => undefined);
    document.addEventListener("visibilitychange", recheck);
    window.addEventListener("focus", recheck);
    return () => {
      canceled = true;
      window.clearTimeout(timer);
      document.removeEventListener("visibilitychange", recheck);
      window.removeEventListener("focus", recheck);
    };
  }, []);

  const profiles = useMemo(
    () => listProfiles(),
    [profileRevision, contextDialogOpen, profileListRevision],
  );
  const selectedProfile: DetectionConfigurationProfile | null = useMemo(
    () =>
      profiles.find((profile) => profile.id === selectedProfileId) ||
      profiles[0] ||
      null,
    [profiles, selectedProfileId],
  );
  // Warn before storage runs out, naming the Contexts that use the space.
  const storageView = useMemo(() => {
    void profileListRevision;
    const usage = storageUsage();
    return usage.usedChars > storageLimitChars() * 0.4
      ? {
          text: describeStorageUsage(usage),
          large: usage.profiles.filter((p) => p.chars > 100_000),
        }
      : null;
  }, [profiles, profileListRevision]);
  const removeObservedData = (id: string, name: string) => {
    const result = removeObservedDataFromStored(id);
    setProfileListRevision((value) => value + 1);
    setContextMessage(
      result
        ? `Removed ${result.removed.toLocaleString()} observed entries from "${name}" and freed ${(result.freedChars / 1_000_000).toFixed(1)} MB. Entries you added or edited, and all policy settings, were kept. Observed entries come back when you analyze a capture with this Context.`
        : `"${name}" was not found.`,
    );
  };
  const effectiveProfile: DetectionConfigurationProfile | null = useMemo(
    () =>
      selectedProfile && contextDiscovery
        ? mergeScanIntoProfile(selectedProfile, contextDiscovery)
        : selectedProfile,
    [selectedProfile, contextDiscovery],
  );

  const getFileKind = (file: File): SupportedFileKind | null => {
    const name = file.name.toLowerCase();
    if (name.endsWith(".json") || file.type === "application/json")
      return "json";
    if (name.endsWith(".pcap") || name.endsWith(".pcapng")) return "pcap";
    return null;
  };

  const loadJsonReport = async (file: File): Promise<void> => {
    try {
      const parsed: unknown = await readJsonFile(file);
      const { report: normalized } = normalizeElevadrReport(parsed);
      onReportLoaded(normalized);
    } catch (err: unknown) {
      setError(
        err instanceof Error ? err.message : "Failed to load JSON report",
      );
    }
  };

  const discoverPcapContext = async (
    file: File,
    localPath?: string,
  ): Promise<{
    scan: ZeekScanResult;
    evidenceToken: string;
    pcapSha256: string;
    captureId: string | null;
  }> => {
    setError(null);

    setPhase("evidence");
    setProgressMinimized(false);
    setNotice(null);
    setIsAnalyzing?.(true);
    setProgress({
      stage: localPath ? "preparing" : "uploading",
      progress: 1,
      message: localPath
        ? "Preparing the capture from this computer for one-time Zeek evidence extraction…"
        : "Uploading packet capture for one-time Zeek evidence extraction…",
      detail: file.name,
    });
    try {
      let response: Response;
      if (localPath) {
        // The capture is read where it is; only its path is sent.
        response = await authenticatedFetch(localDiscoveryUrl(), {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ path: localPath }),
        });
      } else {
        const formData = new FormData();
        formData.append("file", file);
        response = await authenticatedFetch(PCAP_CONTEXT_DISCOVERY_URL, {
          method: "POST",
          body: formData,
        });
      }
      const text = await response.text();
      let payload: unknown;
      try {
        payload = JSON.parse(text);
      } catch {
        payload = null;
      }
      if (!response.ok) {
        const message =
          payload && typeof payload === "object" && "message" in payload
            ? String((payload as { message?: unknown }).message || "")
            : text;
        throw new Error(
          message ||
            `PCAP context discovery failed with status ${response.status}`,
        );
      }
      const jobId =
        payload && typeof payload === "object" && "jobId" in payload
          ? String((payload as { jobId?: unknown }).jobId || "")
          : "";
      if (!jobId)
        throw new Error("Backend did not return a context-discovery job ID.");

      const statusUrl = `${PCAP_CONTEXT_DISCOVERY_URL.replace(/\/$/, "")}/${encodeURIComponent(jobId)}`;
      activeJobUrlRef.current = statusUrl;
      cancelRequestedRef.current = false;
      for (;;) {
        await new Promise((resolve) => window.setTimeout(resolve, 650));
        // The result travels in this response and can be large, so a dropped connection is retried and, if it
        // persists, explained, rather than shown as the browser's bare "Failed to fetch".
        const statusResponse = await fetchWithRetry(
          () =>
            authenticatedFetch(statusUrl, {
              method: "GET",
              cache: "no-store",
            }),
          {
            describe: "the capture's discovery progress or results",
            isCanceled: () => cancelRequestedRef.current,
          },
        );
        // The finished-analysis poll carries the whole report (tens of MB);
        // parse it off the main thread so the page stays responsive.
        const statusPayload: unknown = await readJsonOrNull(statusResponse);
        if (
          !statusResponse.ok ||
          !statusPayload ||
          typeof statusPayload !== "object"
        ) {
          throw new Error(
            `Unable to read PCAP context-discovery progress (${statusResponse.status}).`,
          );
        }
        const status = statusPayload as {
          status?: string;
          stage?: string;
          progress?: number | null;
          message?: string;
          detail?: string | null;
          elapsedSeconds?: number;
          result?: unknown;
        };
        setProgress({
          stage: status.stage || "discovery",
          progress:
            typeof status.progress === "number" ? status.progress : null,
          message: status.message || "Discovering Detection Context…",
          detail: status.detail ?? null,
          elapsedSeconds:
            typeof status.elapsedSeconds === "number"
              ? status.elapsedSeconds
              : undefined,
        });
        if (status.status === "canceled")
          throw new AnalysisCanceledError(
            status.message || "Context discovery canceled.",
          );
        if (status.status === "failed")
          throw new Error(status.message || "PCAP context discovery failed.");
        if (status.status === "completed") {
          const result = status.result;
          if (
            !result ||
            typeof result !== "object" ||
            !Array.isArray((result as Partial<ZeekScanResult>).assets) ||
            !Array.isArray((result as Partial<ZeekScanResult>).segments)
          ) {
            throw new Error(
              "Backend did not return valid Detection Context discovery data.",
            );
          }
          const evidenceToken =
            "evidenceToken" in result
              ? String(
                  (result as { evidenceToken?: unknown }).evidenceToken || "",
                )
              : "";
          const evidence =
            "evidence" in result &&
            (result as { evidence?: unknown }).evidence &&
            typeof (result as { evidence?: unknown }).evidence === "object"
              ? (result as { evidence: { pcapSha256?: unknown } }).evidence
              : null;
          const pcapSha256 = evidence ? String(evidence.pcapSha256 || "") : "";
          const captureId =
            "captureId" in result
              ? String((result as { captureId?: unknown }).captureId || "") ||
                null
              : null;
          if (!evidenceToken || !pcapSha256)
            throw new Error(
              "Backend did not retain complete Zeek evidence identity for detector analysis.",
            );
          return {
            scan: result as ZeekScanResult,
            evidenceToken,
            pcapSha256,
            captureId,
          };
        }
      }
    } finally {
      activeJobUrlRef.current = null;
      cancelRequestedRef.current = false;
      setIsAnalyzing?.(false);
    }
  };

  const analyzePcap = async (
    file: File,
    profile: DetectionConfigurationProfile,
    evidenceToken: string | null,
    evidencePcapSha256: string | null,
    captureId: string | null = null,
  ): Promise<string | null> => {
    setError(null);

    setPhase("modules");
    setProgressMinimized(false);
    setNotice(null);
    setIsAnalyzing?.(true);
    setProgress({
      stage: "preparing-analysis",
      progress: 1,
      message: evidenceToken
        ? "Applying Detection Context to retained Zeek evidence…"
        : "Uploading PCAP and Detection Context…",
      detail: file.name,
    });
    try {
      const formData = new FormData();
      formData.append("profile", JSON.stringify(normalizeProfile(profile)));
      formData.append("sourceFilename", file.name);
      if (evidenceToken) {
        formData.append("evidenceToken", evidenceToken);
        if (evidencePcapSha256)
          formData.append("evidencePcapSha256", evidencePcapSha256);
        if (captureId) formData.append("captureId", captureId);
      } else formData.append("file", file);
      const response = await authenticatedFetch(PCAP_ANALYSIS_URL, {
        method: "POST",
        body: formData,
      });
      const text = await response.text();
      let payload: unknown;
      try {
        payload = JSON.parse(text);
      } catch {
        payload = null;
      }
      if (!response.ok) {
        const message =
          payload && typeof payload === "object" && "message" in payload
            ? String((payload as { message?: unknown }).message || "")
            : text;
        throw new Error(
          message || `PCAP analysis failed with status ${response.status}`,
        );
      }
      const jobId =
        payload && typeof payload === "object" && "jobId" in payload
          ? String((payload as { jobId?: unknown }).jobId || "")
          : "";
      if (!jobId)
        throw new Error("Backend did not return a PCAP-analysis job ID.");

      const statusUrl = `${PCAP_ANALYSIS_URL.replace(/\/$/, "")}/${encodeURIComponent(jobId)}`;
      activeJobUrlRef.current = statusUrl;
      cancelRequestedRef.current = false;
      for (;;) {
        await new Promise((resolve) => window.setTimeout(resolve, 650));
        // The result travels in this response and can be large, so a dropped connection is retried and, if it
        // persists, explained, rather than shown as the browser's bare "Failed to fetch".
        const statusResponse = await fetchWithRetry(
          () =>
            authenticatedFetch(statusUrl, {
              method: "GET",
              cache: "no-store",
            }),
          {
            describe: "the analysis progress or the finished report",
            isCanceled: () => cancelRequestedRef.current,
          },
        );
        // The finished-analysis poll carries the whole report (tens of MB);
        // parse it off the main thread so the page stays responsive.
        const statusPayload: unknown = await readJsonOrNull(statusResponse);
        if (
          !statusResponse.ok ||
          !statusPayload ||
          typeof statusPayload !== "object"
        ) {
          throw new Error(
            `Unable to read PCAP analysis progress (${statusResponse.status}).`,
          );
        }
        const status = statusPayload as {
          status?: string;
          stage?: string;
          progress?: number | null;
          message?: string;
          detail?: string | null;
          elapsedSeconds?: number;
          result?: unknown;
        };
        setProgress({
          stage: status.stage || "analysis",
          progress:
            typeof status.progress === "number" ? status.progress : null,
          message: status.message || "Analyzing PCAP…",
          detail: status.detail ?? null,
          elapsedSeconds:
            typeof status.elapsedSeconds === "number"
              ? status.elapsedSeconds
              : undefined,
        });
        if (status.status === "canceled")
          throw new AnalysisCanceledError(
            status.message || "PCAP analysis canceled.",
          );
        if (status.status === "failed")
          throw new Error(status.message || "PCAP analysis failed.");
        if (status.status === "completed") {
          const { report: normalized } = normalizeElevadrReport(status.result);
          setProgress({
            stage: "loading-report",
            progress: 100,
            message: "Loading generated eleVADR report…",
            detail: normalized.report_id,
          });
          onReportLoaded(normalized);

          return null;
        }
      }
    } catch (err) {
      const message =
        err instanceof AnalysisCanceledError
          ? err.message
          : err instanceof Error
            ? err.message
            : "Failed to analyze PCAP";
      if (!(err instanceof AnalysisCanceledError)) {
        setError(message);
      }
      return message;
    } finally {
      activeJobUrlRef.current = null;
      cancelRequestedRef.current = false;
      setIsAnalyzing?.(false);
    }
  };

  const processFile = async (file: File, localPath?: string): Promise<void> => {
    const kind = getFileKind(file);
    if (kind === "pcap" && (isAnalyzing || contextDialogOpen)) {
      setError(
        "A packet capture is already being processed or awaiting Detection Context. Finish or cancel it before opening another PCAP.",
      );
      return;
    }
    if (isAnalyzing && kind !== "json") return;
    setError(null);
    if (!isAnalyzing) {
      setProgress(null);
    }
    if (!kind) {
      setSelectedFileName(null);
      setSelectedFileKind(null);
      setError(
        "Unsupported file type. Choose a .pcap, .pcapng, or eleVADR .json report.",
      );
      return;
    }
    if (kind === "json") {
      // Opening a report must not invalidate the active capture's evidence token,
      // context selection, or background polling state.
      await loadJsonReport(file);
      if (!isAnalyzing && !contextDialogOpen) {
        setSelectedFileName(file.name);
        setSelectedFileKind(kind);
      }
      return;
    }
    if (!localPath) {
      // An upload larger than the server accepts is refused only after the browser has started sending it, which looks
      // like a vague network error. Say so up front, and say what to do.
      const limit = await fetchMaxUploadBytes();
      if (limit && file.size > limit) {
        setSelectedFileName(null);
        setSelectedFileKind(null);
        setError(
          `${file.name} is ${formatBytes(file.size)}, but this eleVADR accepts uploads of up to ${formatBytes(limit)}. ` +
            (localFilesAvailable
              ? 'Use "Open" instead: it reads the file where it is, with no upload and no size limit.'
              : "Ask the administrator to raise ELEVADR_MAX_PCAP_UPLOAD_MB (the most it can be set to is 2048), or to put the capture in a folder eleVADR can open directly."),
        );
        return;
      }
    }
    setSelectedFileName(file.name);
    setSelectedFileKind(kind);
    setLastPcapSession(null);
    setZeekEvidenceToken(null);
    setZeekEvidencePcapSha256(null);
    setPendingPcap(file);
    try {
      const discovery = await discoverPcapContext(file, localPath);
      setContextDiscovery(discovery.scan);
      setZeekEvidenceToken(discovery.evidenceToken);
      setZeekEvidencePcapSha256(discovery.pcapSha256);
      setRetainedCaptureId(discovery.captureId);
      setLastPcapSession({
        file,
        evidenceToken: discovery.evidenceToken,
        pcapSha256: discovery.pcapSha256,
        captureId: discovery.captureId,
      });
      const stored = listProfiles();
      const active = loadActiveProfile();
      const nextId = stored.some((profile) => profile.id === active.id)
        ? active.id
        : stored[0]?.id || "";
      setSelectedProfileId(nextId);
      setContextDialogOpen(false);
      setProgressMinimized(false);
      setNotice("evidence");
      setProgress(null);
    } catch (err) {
      setPendingPcap(null);
      setNotice(null);
      setContextDiscovery(null);
      setZeekEvidenceToken(null);
      setZeekEvidencePcapSha256(null);
      if (!(err instanceof AnalysisCanceledError))
        setError(
          err instanceof Error
            ? err.message
            : "Failed to discover Detection Context from PCAP",
        );
      else {
        setProgress(null);
        setSelectedFileName(null);
        setSelectedFileKind(null);
      }
    }
  };

  useEffect(() => {
    if (refreshRequestRevision === lastHandledRefreshRequestRef.current) return;
    lastHandledRefreshRequestRef.current = refreshRequestRevision;
    if (!refreshRequestRevision) return;
    if (!lastPcapSession) {
      onReanalysisStatus?.(
        "unavailable",
        "The original packet capture is not available in this browser session. Reopen the PCAP to generate a report with the updated configuration.",
      );
      return;
    }

    const profile = normalizeProfile(loadActiveProfile());
    onReanalysisStatus?.("started");
    void analyzePcap(
      lastPcapSession.file,
      profile,
      lastPcapSession.evidenceToken,
      lastPcapSession.pcapSha256,
      lastPcapSession.captureId || null,
    ).then((analysisError) => {
      if (analysisError) onReanalysisStatus?.("failed", analysisError);
      else onReanalysisStatus?.("completed");
    });
  }, [refreshRequestRevision]);

  const cancelActiveAnalysis = async () => {
    const url = activeJobUrlRef.current;
    if (!url || cancelRequestedRef.current) return;
    cancelRequestedRef.current = true;
    setProgress((current) => ({
      stage: "canceling",
      progress: null,
      message: "Canceling analysis…",
      detail: current?.detail ?? null,
      elapsedSeconds: current?.elapsedSeconds,
    }));
    try {
      const response = await authenticatedFetch(url, { method: "DELETE" });
      if (!response.ok) {
        throw new Error(`Cancellation rejected (HTTP ${response.status})`);
      }
    } catch {
      cancelRequestedRef.current = false;
      setError(
        "Unable to send the cancellation request. The analysis may still be running.",
      );
    }
  };

  const handleFileInput = (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (file) void processFile(file);
    event.target.value = "";
  };
  const openFilePicker = () => {
    inputRef.current?.click();
  };
  // "Open": the system's own file dialog when this computer can show it, otherwise the built-in folder browser.
  const openCapture = async () => {
    if (!nativeDialogAvailable) {
      setLocalBrowserOpen(true);
      return;
    }
    setPickingFile(true);
    setError(null);
    try {
      const pick = await pickLocalCapture({
        reportsOnly: isAnalyzing || contextDialogOpen,
      });
      if (pick.state === "picked") {
        chooseLocalCapture({
          kind: pick.kind,
          path: pick.path,
          name: pick.name,
          sizeBytes: pick.sizeBytes,
        });
      } else if (pick.state === "problem") {
        setError(pick.message);
      } else if (pick.state === "unavailable") {
        setNativeDialogAvailable(false); // not for the rest of this session
        setLocalBrowserOpen(true);
      }
    } finally {
      setPickingFile(false);
    }
  };
  // A saved report on this computer: fetched from the backend and opened as if it had been uploaded.
  const openLocalReport = async (path: string, name: string) => {
    setError(null);
    try {
      const blob = await fetchLocalReport(path);
      await processFile(new File([blob], name, { type: "application/json" }));
    } catch (problem) {
      setError(
        problem instanceof Error
          ? problem.message
          : "That report could not be opened.",
      );
    }
  };
  const chooseLocalCapture = (capture: ChosenLocalCapture) => {
    setLocalBrowserOpen(false);
    if (capture.kind === "report") {
      void openLocalReport(capture.path, capture.name);
      return;
    }
    // No bytes are needed in the browser: the server holds the capture and, once discovery finishes, the evidence.
    void processFile(new File([], capture.name), capture.path);
  };
  const closeContextDialog = () => {
    setContextMessage(null);
    setContextDialogOpen(false);
    setPendingPcap(null);
    setContextDiscovery(null);
    setZeekEvidenceToken(null);
    setZeekEvidencePcapSha256(null);
    setSelectedFileName(null);
    setSelectedFileKind(null);
  };
  /** Saves the selected Context with this capture's observations. `note` says so when it did not all fit. */
  const materializeSelectedProfile = (): {
    profile: DetectionConfigurationProfile;
    note: string | null;
  } | null => {
    if (!effectiveProfile) return null;
    const { profile: saved, trimmed } = saveProfileWithinQuota(
      normalizeProfile(effectiveProfile),
    );
    const note = trimmed ? describeTrim(trimmed) : null;
    setContextMessage(note);
    activateProfile(saved.id);
    setProfileListRevision((value) => value + 1);
    return { profile: saved, note };
  };

  const startAnalysis = () => {
    if (!pendingPcap) return;
    let storageNote: string | null;
    if (!effectiveProfile) {
      setError("Create or select a Context before analyzing the PCAP.");
      return;
    }
    try {
      storageNote = materializeSelectedProfile()?.note ?? null;
    } catch (error) {
      // The analysis needs the Context in memory, not in storage. Run it anyway and say what was not kept.
      storageNote = `The Context could not be saved, so this capture's observations were not stored. The analysis ran with them. ${error instanceof Error ? error.message : String(error)}`;
    }
    // Analyze with the complete Context even when only part of it fit in storage.
    const analysisProfile = normalizeProfile(effectiveProfile);
    setSaveNote(storageNote);
    const file = pendingPcap;
    const evidenceToken = zeekEvidenceToken;
    const evidencePcapSha256 = zeekEvidencePcapSha256;
    const captureId = retainedCaptureId;
    setContextDialogOpen(false);
    setPendingPcap(null);
    setContextDiscovery(null);
    void analyzePcap(
      file,
      analysisProfile,
      evidenceToken,
      evidencePcapSha256,
      captureId,
    );
  };

  const createNewDetectionContext = () => {
    const existingNames = new Set(
      profiles.map((profile) => profile.name.trim().toLowerCase()),
    );
    let name = "New Context";
    let suffix = 2;
    while (existingNames.has(name.toLowerCase())) {
      name = `New Context ${suffix}`;
      suffix += 1;
    }
    const empty = { ...createEmptyProfile(), name };
    const populated = contextDiscovery
      ? mergeScanIntoProfile(empty, contextDiscovery)
      : empty;
    try {
      const { profile: created, trimmed } = saveProfileWithinQuota(populated);
      setSelectedProfileId(created.id);
      setProfileListRevision((value) => value + 1);
      setContextMessage(trimmed ? describeTrim(trimmed) : null);
      onOpenDetectionContext?.();
    } catch (error) {
      setContextMessage(
        `The Context could not be created: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  };

  const deleteSelectedDetectionContext = () => {
    if (!selectedProfile) return;
    const remaining = removeProfile(selectedProfile.id);
    const next = remaining[0] || null;
    setSelectedProfileId(next?.id || "");
    if (next) activateProfile(next.id);
    setProfileListRevision((value) => value + 1);
  };

  const editSelectedDetectionContext = () => {
    let saved: ReturnType<typeof materializeSelectedProfile>;
    try {
      saved = materializeSelectedProfile();
    } catch (error) {
      // The save of this capture's new observations failed (storage full). Still open the Context as it is stored, so
      // it can be edited and cleaned up, and say why the new observations were not added.
      if (selectedProfile) {
        activateProfile(selectedProfile.id);
        setContextMessage(
          `Opened without this capture's new observations, because they could not be saved: ${error instanceof Error ? error.message : String(error)}`,
        );
        onOpenDetectionContext?.();
      } else {
        setContextMessage(
          `The Context could not be opened for editing: ${error instanceof Error ? error.message : String(error)}`,
        );
      }
      return;
    }
    if (!saved) {
      createNewDetectionContext();
      return;
    }
    onOpenDetectionContext?.();
  };

  return (
    <div className="upload-container">
      <div
        className={`file-picker-panel ${isAnalyzing ? "is-busy" : ""}`}
        role="button"
        tabIndex={0}
        aria-disabled={false}
        aria-label="Open a PCAP, PCAPNG, or JSON report"
        onClick={openFilePicker}
        onKeyDown={(event) => {
          if ((event.key === "Enter" || event.key === " ") && true) {
            event.preventDefault();
            openFilePicker();
          }
        }}
      >
        <input
          ref={inputRef}
          id={inputId}
          className="file-picker-input"
          type="file"
          accept={
            isAnalyzing || contextDialogOpen
              ? ".json,application/json"
              : ".pcap,.pcapng,.json,application/json"
          }
          aria-label={
            isAnalyzing || contextDialogOpen
              ? "Open JSON report"
              : "Open PCAP or JSON report"
          }
          onChange={handleFileInput}
        />
        <div className="file-picker-icon" aria-hidden="true">
          <svg viewBox="0 0 24 24">
            <path d="M12 16V4" />
            <path d="m7 9 5-5 5 5" />
            <path d="M5 20h14" />
          </svg>
        </div>
        <div className="file-picker-copy">
          <strong>
            {isAnalyzing || contextDialogOpen
              ? "Open another JSON report"
              : "Open a report or packet capture"}
          </strong>
          <span>
            {isAnalyzing || contextDialogOpen
              ? "PCAP uploads are paused until the current capture finishes."
              : "Choose a PCAP, PCAPNG, or eleVADR JSON report to open."}
          </span>
          <div className="file-picker-types" aria-hidden="true">
            {!isAnalyzing && !contextDialogOpen && <span>PCAP</span>}
            {!isAnalyzing && !contextDialogOpen && <span>PCAPNG</span>}
            <span>JSON</span>
          </div>
        </div>
        <div
          className="file-picker-actions"
          onClick={(event) => event.stopPropagation()}
        >
          <div className="file-picker-action">
            <button
              type="button"
              className="file-picker-button"
              onClick={(event) => {
                event.stopPropagation();
                openFilePicker();
              }}
            >
              Upload
            </button>
            <span className="file-picker-help">
              Sends the file through your browser to eleVADR
              {uploadLimit
                ? `. Best for captures up to ${formatBytes(uploadLimit)}.`
                : "."}{" "}
              Also opens a saved report (.json).
            </span>
          </div>
          {localFilesAvailable && (
            <div className="file-picker-action">
              <button
                type="button"
                className="file-picker-button"
                disabled={pickingFile}
                onClick={(event) => {
                  event.stopPropagation();
                  void openCapture();
                }}
              >
                {pickingFile ? "Waiting for the file dialog…" : "Open"}
              </button>
              <span className="file-picker-help">
                {pickingFile
                  ? "A file dialog has opened on this computer. If you do not see it, look behind this window."
                  : isAnalyzing || contextDialogOpen
                    ? "A capture is being processed, so only a saved report (.json) can be opened now."
                    : localFilesScope === "allowed"
                      ? "Choose a capture or saved report from the folders your administrator made available. Nothing is uploaded."
                      : "Reads a capture where it is on this computer: no upload and no size limit. Use this for large captures. Also opens a saved report (.json)."}
              </span>
            </div>
          )}
        </div>
      </div>
      {localFilesProblem && !localFilesAvailable && (
        <p className="file-picker-hint" role="status">
          Open (reading a capture from this computer, with no upload) is not
          available right now: {localFilesProblem}. You can still use Upload.
        </p>
      )}
      {localBrowserOpen && (
        <LocalFileBrowser
          scope={localFilesScope}
          reportsOnly={isAnalyzing || contextDialogOpen}
          onChoose={chooseLocalCapture}
          onClose={() => setLocalBrowserOpen(false)}
        />
      )}

      {selectedFileName && (
        <div className="selected-file-status" aria-live="polite">
          <span className={`selected-file-kind ${selectedFileKind ?? ""}`}>
            {selectedFileKind === "pcap" ? "Packet capture" : "JSON report"}
          </span>
          <strong>{selectedFileName}</strong>
          {report && !isAnalyzing && (
            <span className="report-source-meta">
              <b>Report ID</b> {report.report_id}
            </span>
          )}
          {(error ||
            (selectedFileKind === "pcap" && isAnalyzing) ||
            (selectedFileKind === "pcap" && contextDialogOpen)) && (
            <span>
              {error
                ? "Could not load"
                : isAnalyzing
                  ? "Analysis in progress"
                  : "Awaiting Context"}
            </span>
          )}
        </div>
      )}

      {(isAnalyzing || (notice === "evidence" && !!pendingPcap)) &&
        progressMinimized &&
        createPortal(
          <button
            type="button"
            className="analysis-titlebar-status"
            onClick={() => setProgressMinimized(false)}
            aria-label={
              notice === "evidence" && !isAnalyzing
                ? "Show evidence ready actions"
                : "Expand processing progress"
            }
            title={
              notice === "evidence" && !isAnalyzing
                ? "Evidence ready: choose context"
                : "Expand processing progress"
            }
          >
            <span className="analysis-status-pulse" aria-hidden="true" />
            {notice === "evidence" && !isAnalyzing
              ? "Evidence ready · Choose Context"
              : phase === "evidence"
                ? "Zeek collecting evidence"
                : "Detection modules running"}
            {notice === "evidence" && !isAnalyzing
              ? ""
              : progress?.progress != null
                ? ` · ${progress.progress}%`
                : " · Working"}
            <span aria-hidden="true"> ▾</span>
          </button>,
          document.querySelector(".titlebar-center") ?? document.body,
        )}

      {(isAnalyzing || (notice === "evidence" && !!pendingPcap)) &&
        !progressMinimized &&
        createPortal(
          <div className="upload-status analysis-slide-down" aria-live="polite">
            <div className="processing-heading">
              <strong>
                {notice === "evidence" && !isAnalyzing
                  ? "Stage 1 complete: Evidence ready"
                  : phase === "evidence"
                    ? "Stage 1 of 2: Zeek evidence collection"
                    : "Stage 2 of 2: Detection modules"}
              </strong>
              <button
                type="button"
                onClick={() => setProgressMinimized((v) => !v)}
                aria-label="Minimize processing status to title bar"
                title="Minimize to title bar"
              >
                <svg
                  width="18"
                  height="18"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="2"
                  aria-hidden="true"
                >
                  <path d="M5 12h14" />
                </svg>
              </button>
            </div>
            {notice === "evidence" && !isAnalyzing ? (
              <div className="analysis-ready-actions">
                <p>
                  Zeek evidence is ready. Select a Detection Context to continue
                  analysis.
                </p>
                <button
                  type="button"
                  onClick={() => {
                    setProgressMinimized(true);
                    setContextDialogOpen(true);
                  }}
                >
                  Choose Context
                </button>
              </div>
            ) : (
              <p className="processing-advisory">
                Large captures may take some time. Keep this page open while
                processing; you can review other reports when available.
              </p>
            )}
            {isAnalyzing && (
              <>
                <div className="upload-progress-row">
                  <div className="upload-progress-copy">
                    <p className="loading-text">
                      {progress?.message ?? "Starting analysis…"}
                    </p>
                    {progress?.detail && (
                      <p className="progress-detail">{progress.detail}</p>
                    )}
                  </div>
                  <p className="progress-percent">
                    {progress?.progress !== null &&
                    progress?.progress !== undefined
                      ? `${progress.progress}%`
                      : progress?.elapsedSeconds !== undefined
                        ? `${Math.floor(progress.elapsedSeconds / 60)}:${String(Math.floor(progress.elapsedSeconds % 60)).padStart(2, "0")}`
                        : "Working"}
                  </p>
                </div>
                <div
                  className={`progress-bar-track ${progress?.progress == null ? "is-indeterminate" : ""}`}
                  role="progressbar"
                  aria-valuemin={0}
                  aria-valuemax={100}
                  {...(progress?.progress == null
                    ? {}
                    : { "aria-valuenow": progress.progress })}
                >
                  <div
                    className="progress-bar-fill"
                    style={
                      progress?.progress == null
                        ? undefined
                        : { width: `${progress.progress}%` }
                    }
                  />
                </div>
                <div className="analysis-running-actions">
                  <button
                    type="button"
                    className="analysis-module-cancel"
                    onClick={() => void cancelActiveAnalysis()}
                    disabled={cancelRequestedRef.current}
                  >
                    Cancel analysis
                  </button>
                </div>
              </>
            )}
          </div>,
          document.body,
        )}

      {saveNote && (
        <div className="analysis-module-note" role="status">
          {saveNote}{" "}
          <button
            type="button"
            className="context-storage-action"
            onClick={() => setSaveNote(null)}
          >
            Dismiss
          </button>
        </div>
      )}

      {error && (
        <div className="error-container" role="alert">
          <p className="error-text">Unable to open file</p>
          <p className="error-details">{error}</p>
        </div>
      )}

      {contextDialogOpen &&
        pendingPcap &&
        !nestedDialogOpen &&
        createPortal(
          <div className="analysis-module-backdrop" role="presentation">
            <div
              className="analysis-module-dialog"
              role="dialog"
              aria-modal="true"
              aria-labelledby="pcap-context-title"
            >
              <div className="analysis-module-header">
                <div>
                  <span className="analysis-module-eyebrow">
                    Packet Capture Analysis
                  </span>
                  <h2 id="pcap-context-title">Choose Context</h2>
                  <p>
                    Zeek evidence has been extracted once from{" "}
                    <strong>{pendingPcap.name}</strong>. Choose a Context;
                    observed assets, segments, infrastructure, and
                    communications will prepopulate it, and the same retained
                    Zeek evidence will be reused for detector analysis.
                  </p>
                </div>
                <button
                  type="button"
                  className="analysis-module-close"
                  onClick={closeContextDialog}
                  aria-label="Cancel PCAP analysis"
                >
                  ×
                </button>
              </div>
              {effectiveProfile && (
                <section
                  className="analysis-module-selection-summary"
                  aria-label="Detection module selection summary"
                >
                  <div className="analysis-module-section-heading">
                    <span className="analysis-module-section-title">
                      Module Selection
                    </span>
                    {onOpenDetectionModules && (
                      <button
                        type="button"
                        className="analysis-section-edit"
                        onClick={onOpenDetectionModules}
                        aria-label="Edit Modules"
                        title="Edit Modules"
                      >
                        <svg viewBox="0 0 24 24" aria-hidden="true">
                          <path d="M4 20h4l11-11-4-4L4 16v4Z" />
                          <path d="m13.5 6.5 4 4" />
                        </svg>
                      </button>
                    )}
                  </div>
                  <div>
                    <strong>
                      {effectiveProfile.selectedModules.length} of{" "}
                      {ALL_DETECTION_MODULES.length}
                    </strong>
                    <span>detection modules selected for this context</span>
                  </div>
                </section>
              )}
              <div className="analysis-module-toolbar">
                <div className="context-profile-picker">
                  <div className="analysis-module-section-heading">
                    <span className="analysis-module-section-title">
                      Context Profile
                    </span>
                    {onOpenDetectionContext && (
                      <button
                        type="button"
                        className="analysis-section-edit"
                        onClick={editSelectedDetectionContext}
                        aria-label={
                          effectiveProfile ? "Edit Context" : "Create Context"
                        }
                        title={
                          effectiveProfile ? "Edit Context" : "Create Context"
                        }
                      >
                        <svg viewBox="0 0 24 24" aria-hidden="true">
                          <path d="M4 20h4l11-11-4-4L4 16v4Z" />
                          <path d="m13.5 6.5 4 4" />
                        </svg>
                      </button>
                    )}
                  </div>
                  <div className="context-profile-select-row">
                    <select
                      value={selectedProfile?.id || ""}
                      onChange={(e) => {
                        setSelectedProfileId(e.target.value);
                        activateProfile(e.target.value);
                      }}
                    >
                      {!profiles.length && (
                        <option value="" disabled>
                          No saved Context: use the + button
                        </option>
                      )}
                      {profiles.map((profile) => (
                        <option key={profile.id} value={profile.id}>
                          {profile.name}
                        </option>
                      ))}
                    </select>
                    <button
                      type="button"
                      className="context-profile-new"
                      onClick={createNewDetectionContext}
                      aria-label="New Context"
                      title="New Context, prepopulated with observations from this PCAP"
                    >
                      <svg viewBox="0 0 24 24" aria-hidden="true">
                        <path d="M12 5v14" />
                        <path d="M5 12h14" />
                      </svg>
                    </button>
                    {selectedProfile && (
                      <button
                        type="button"
                        className="context-profile-delete"
                        onClick={deleteSelectedDetectionContext}
                        aria-label={`Delete ${selectedProfile.name}`}
                        title={`Delete ${selectedProfile.name}`}
                      >
                        ×
                      </button>
                    )}
                  </div>
                </div>
              </div>
              {contextMessage && (
                <div className="analysis-module-note" role="alert">
                  {contextMessage}
                </div>
              )}
              {storeFault && (
                <div className="analysis-module-note" role="alert">
                  {storeFault}
                </div>
              )}
              {storageView && (
                <div className="analysis-module-note">
                  {storageView.text}{" "}
                  {profileStorageMode() === "indexeddb"
                    ? "Very large Contexts slow the app down. "
                    : "Saving is blocked once it is full. "}
                  Free space by removing the observed data from a Context (your
                  own entries and policy settings are kept), or delete Contexts
                  you no longer need with the {"\u00d7"} next to the Context
                  name.
                  {storageView.large.length > 0 && (
                    <ul className="context-storage-list">
                      {storageView.large.map((item) => (
                        <li key={item.id}>
                          <span>
                            "{item.name}" {(item.chars / 1_000_000).toFixed(1)}{" "}
                            MB
                          </span>
                          <button
                            type="button"
                            className="context-storage-action"
                            onClick={() =>
                              removeObservedData(item.id, item.name)
                            }
                          >
                            Remove observed data
                          </button>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              )}
              {effectiveProfile ? (
                <div className="analysis-module-note">
                  <strong>{effectiveProfile.name}</strong> ·{" "}
                  {effectiveProfile.assets.length} assets ·{" "}
                  {effectiveProfile.segments.length} segments ·{" "}
                  {effectiveProfile.communicationPairs.length} observed pairs.
                  Observed facts from the retained Zeek evidence have been
                  applied; policy choices remain yours. Analyze PCAP will reuse
                  the same evidence without running Zeek again.
                </div>
              ) : (
                <div className="analysis-module-note">
                  <strong>No saved Context.</strong> Click the{" "}
                  <em>+ (New Context)</em> button next to the list to create one
                  prepopulated with observations from this PCAP.
                </div>
              )}
              <div className="analysis-module-actions">
                <button
                  type="button"
                  className="analysis-module-cancel"
                  onClick={closeContextDialog}
                >
                  Cancel
                </button>
                <button
                  type="button"
                  className="analysis-module-run"
                  onClick={startAnalysis}
                  disabled={!effectiveProfile}
                  title={
                    !effectiveProfile
                      ? "Create or select a Context before analyzing this PCAP."
                      : "Analyze this PCAP using the selected Context and detection modules."
                  }
                >
                  Analyze PCAP
                </button>
              </div>
            </div>
          </div>,
          document.body,
        )}
    </div>
  );
};

export default UploadForm;
