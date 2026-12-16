"""Local stdlib reference server for eleVADR contract and PCAP analysis.

This server backs the local eleVADR platform. It is bound to loopback by
default and refuses other bind addresses unless --allow-non-loopback is given;
it speaks plain HTTP unless --tls-cert/--tls-key are given, and is not hardened for exposure beyond the workstation.
Multipart bodies are fed incrementally with a configurable bounded upload
ceiling; decoded PCAP parts are still materialized for the existing analysis API.

PCAP context discovery is job-based so the browser can poll real Zeek/Docker
progress while the capture is being processed.
"""
from __future__ import annotations

from backend.auth.capture_store import StorageQuotaExceeded
from backend.auth.limits import SavedItemLimitError
from backend.auth.permissions import can_write

import argparse
import atexit
import gzip
import hashlib
import ipaddress
import json
import logging
import os
import re
import shutil
import tempfile
import sys
import threading
import time
import uuid
from urllib.parse import parse_qs, urlsplit
from email.parser import BytesFeedParser
from email.policy import default
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from backend.integration.analysis_service import analyze_detection_request
from backend.integration.detector_runtime import ensure_detector_package
from backend.integration.pcap_analysis import analyze_pcap_to_report, analyze_zeek_evidence_to_report
from backend.integration.context_discovery import discover_context_with_retained_evidence
from backend.integration.job_pool import JobPool, JobQueueFull
from backend.integration import native_dialog
from backend.runtime.capture_limits import InsufficientDiskSpace
from backend.integration.local_files import (
    LocalFileError,
    link_or_copy,
    list_directory,
    list_roots,
    local_files_enabled,
    kind_of,
    parse_allowed_folders,
    validate_capture,
    validate_report_file,
)
from backend.integration.multipart_stream import MultipartError, parse_multipart

# Analysis and discovery jobs run through this bounded pool (see job_pool.py for the settings).
_JOB_POOL = JobPool.from_env()
# /detection-analysis runs on the request thread; this caps how many run at once.
def _inline_analysis_limit() -> int:
    try:
        return max(1, int(os.environ.get("ELEVADR_MAX_INLINE_ANALYSES", "2")))
    except ValueError:
        return 2


_INLINE_ANALYSES = threading.BoundedSemaphore(_inline_analysis_limit())

logger = logging.getLogger("elevadr.server")

ANALYSIS_PATH = "/api/v1/detection-analysis"
PCAP_PATH = "/api/v1/pcap-analysis"
DISCOVERY_PATH = "/api/v1/pcap-context-discovery"
HEALTH_PATH = "/health"
AUTH_LOGIN_PATH = "/auth/login"
AUTH_LOGOUT_PATH = "/auth/logout"
AUTH_ME_PATH = "/auth/me"
AUTH_RENEW_PATH = "/auth/renew"
AUTH_PASSWORD_PATH = "/auth/password"
USERS_PATH = "/api/v1/users"
REPORTS_PATH = "/api/v1/reports"
CAPTURES_PATH = "/api/v1/captures"
LOCAL_FILES_PATH = "/api/v1/local-files"
LOCAL_PICK_PATH = "/api/v1/local-files/pick"
LOCAL_REPORT_PATH = "/api/v1/local-files/report"
DISCOVERY_LOCAL_PATH = "/api/v1/pcap-context-discovery/local"
AUDIT_PATH = "/api/v1/audit"
STORAGE_PATH = "/api/v1/storage"
CONTEXT_PROFILES_PATH = "/api/v1/context-profiles"
TOPOLOGY_QUERIES_PATH = "/api/v1/topology-queries"
TOPOLOGY_COMPARISONS_PATH = "/api/v1/topology-comparisons"

_AUTH_SERVICE: Any = None
_REPORT_STORE: Any = None
_CAPTURE_STORE: Any = None
# Set at start-up (see main): whether the interface may browse this computer's folders and open a capture in place.
_LOCAL_FILES_ENABLED = False
# Folders an administrator allows (ELEVADR_LOCAL_FILES_FOLDERS). Empty means any folder on this computer.
_LOCAL_FILES_FOLDERS: tuple[Path, ...] = ()
_BOUND_TO_LOOPBACK = False


def _local_files_scope() -> str:
    return "allowed" if _LOCAL_FILES_FOLDERS else "anywhere"


def _native_dialog_usable() -> bool:
    """The system's own file dialog may be shown only for a backend that listens on this computer only, with no folder
    allow-list: on a shared server it would appear on the server's screen, not the user's, and could not be limited to
    the allowed folders."""
    return _LOCAL_FILES_ENABLED and not _LOCAL_FILES_FOLDERS and _BOUND_TO_LOOPBACK and native_dialog.available()
_AUDIT_STORE: Any = None
_CONTEXT_PROFILE_STORE: Any = None
_TOPOLOGY_QUERY_STORE: Any = None
_TOPOLOGY_COMPARISON_STORE: Any = None

_LOGIN_RATE_LOCK = threading.Lock()
_LOGIN_FAILURES: dict[str, list[float]] = {}
LOGIN_WINDOW_SECONDS = 300
LOGIN_MAX_FAILURES = 8  # per client address (and per user id for password changes)
LOGIN_MAX_USER_FAILURES = 30  # per account, summed over every address
# Upper bound on tracked ip/username keys so a spray of unique usernames cannot
# grow memory without limit.
LOGIN_MAX_TRACKED_KEYS = 10_000

def _login_rate_key(ip: str, username: str) -> tuple[str, str]:
    return (f"ip:{ip}", f"user:{username.strip().lower()}")


def _limit_for(key: str) -> int:
    """One address gets LOGIN_MAX_FAILURES tries; an account only locks after far more failures from many
    addresses, so a single caller cannot lock someone else's account (including the administrator's)."""
    return LOGIN_MAX_USER_FAILURES if key.startswith("user:") else LOGIN_MAX_FAILURES


def _retry_after_keys(keys: tuple[str, ...]) -> int:
    now = time.time()
    with _LOGIN_RATE_LOCK:
        waits = []
        for key in keys:
            rows = [t for t in _LOGIN_FAILURES.get(key, []) if now - t < LOGIN_WINDOW_SECONDS]
            if rows:
                _LOGIN_FAILURES[key] = rows
            else:
                _LOGIN_FAILURES.pop(key, None)
            if len(rows) >= _limit_for(key):
                waits.append(max(1, int(LOGIN_WINDOW_SECONDS - (now - rows[0]))))
        return max(waits, default=0)


def _record_failure_keys(keys: tuple[str, ...]) -> None:
    now = time.time()
    with _LOGIN_RATE_LOCK:
        for key in keys:
            rows = [t for t in _LOGIN_FAILURES.get(key, []) if now - t < LOGIN_WINDOW_SECONDS]
            rows.append(now)
            # Re-insert so dict order is recency of use: eviction below never depends on clock resolution.
            _LOGIN_FAILURES.pop(key, None)
            _LOGIN_FAILURES[key] = rows
        _prune_login_failures(now)


def _clear_failure_keys(keys: tuple[str, ...]) -> None:
    with _LOGIN_RATE_LOCK:
        for key in keys:
            _LOGIN_FAILURES.pop(key, None)


def _login_retry_after(ip: str, username: str) -> int:
    return _retry_after_keys(_login_rate_key(ip, username))


def _record_login_failure(ip: str, username: str) -> None:
    _record_failure_keys(_login_rate_key(ip, username))


def _clear_login_failures(ip: str, username: str) -> None:
    _clear_failure_keys(_login_rate_key(ip, username))


def _prune_login_failures(now: float) -> None:
    """Bound the failure table. Caller must hold _LOGIN_RATE_LOCK."""
    if len(_LOGIN_FAILURES) <= LOGIN_MAX_TRACKED_KEYS:
        return
    for key in [k for k, rows in _LOGIN_FAILURES.items() if not rows or now - rows[-1] >= LOGIN_WINDOW_SECONDS]:
        del _LOGIN_FAILURES[key]
    # Still over the cap: drop the least recently used keys. (Ordering by timestamp is wrong: timestamps tie on
    # coarse clocks such as Windows' ~15 ms tick, and a tie could evict the very key that is being throttled.)
    while len(_LOGIN_FAILURES) > LOGIN_MAX_TRACKED_KEYS:
        del _LOGIN_FAILURES[next(iter(_LOGIN_FAILURES))]


MAX_JSON_REQUEST_BYTES = 16 * 1024 * 1024
MAX_PCAP_UPLOAD_BYTES = int(float(os.environ.get("ELEVADR_MAX_PCAP_UPLOAD_MB", "256")) * 1024 * 1024)
MAX_UPLOAD_FILENAME_CHARS = 255


def _upload_deadline_seconds() -> float | None:
    """``ELEVADR_UPLOAD_TIMEOUT_SECONDS``: most time one upload may take (default 1800); 0 disables.

    The socket timeout only limits silence between reads, so a client sending a trickle could otherwise
    hold a reserved job slot (and a thread) indefinitely.
    """
    raw = os.environ.get("ELEVADR_UPLOAD_TIMEOUT_SECONDS", "").strip()
    try:
        value = float(raw) if raw else 1800.0
    except ValueError:
        value = 1800.0
    return value if value > 0 else None
# Authentication and user-management bodies are tiny; keep the unauthenticated
# surface from buffering megabytes before a request is even validated.
MAX_AUTH_JSON_BYTES = 64 * 1024
# A refusal sent while the client is still uploading: the reply goes out first, then up to this much of the unread
# body is read and dropped before the connection closes, so it is not closed with unread data (which can make some
# systems, notably Windows, reset it before the client reads the reply). Bigger bodies are not drained: the
# connection is simply closed after the reply.
EARLY_REPLY_DRAIN_BYTES = 64 * 1024
RESPONSE_WRITE_CHUNK_BYTES = 1024 * 1024
LARGE_RESPONSE_LOG_BYTES = 1024 * 1024
# JSON responses at least this large are gzip-compressed for clients that accept it. A finished analysis can be
# tens of MB of repetitive JSON, which compresses to a small fraction of its size; smaller bodies are not worth the CPU.
RESPONSE_GZIP_MIN_BYTES = 8 * 1024
DEFAULT_RESPONSE_GZIP_LEVEL = 5


def _read_gzip_level(environ: dict[str, str] | None = None) -> int:
    """ELEVADR_RESPONSE_GZIP_LEVEL: 0 turns response compression off, 1 to 9 sets the zlib level (default 5)."""
    raw = (environ if environ is not None else os.environ).get("ELEVADR_RESPONSE_GZIP_LEVEL", "").strip()
    if not raw:
        return DEFAULT_RESPONSE_GZIP_LEVEL
    try:
        level = int(raw)
    except ValueError:
        level = -1
    if not 0 <= level <= 9:
        logging.getLogger(__name__).warning(
            "Ignoring ELEVADR_RESPONSE_GZIP_LEVEL=%r (expected 0 to 9); using %d", raw, DEFAULT_RESPONSE_GZIP_LEVEL
        )
        return DEFAULT_RESPONSE_GZIP_LEVEL
    return level


RESPONSE_GZIP_LEVEL = _read_gzip_level()


def _accepts_gzip(accept_encoding: str | None) -> bool:
    """True if an Accept-Encoding header allows gzip (RFC 9110: an explicit gzip entry wins over ``*``; q=0 refuses)."""
    if not accept_encoding:
        return False
    explicit: float | None = None
    wildcard: float | None = None
    for part in accept_encoding.split(","):
        coding, *params = (piece.strip() for piece in part.split(";"))
        coding = coding.lower()
        if coding not in ("gzip", "x-gzip", "*"):
            continue
        quality = 1.0
        for param in params:
            name, _, value = param.partition("=")
            if name.strip().lower() == "q":
                try:
                    quality = float(value.strip())
                except ValueError:
                    quality = 0.0
        if coding == "*":
            wildcard = quality
        else:
            explicit = quality
    chosen = explicit if explicit is not None else wildcard
    return chosen is not None and chosen > 0


def _encode_json_body(body: bytes, accept_encoding: str | None, level: int | None = None) -> tuple[bytes, bool]:
    """Return ``(bytes_to_send, is_gzip)``. Compresses only large bodies, only when the client accepts gzip, and only
    when that actually makes the body smaller."""
    level = RESPONSE_GZIP_LEVEL if level is None else level
    if level <= 0 or len(body) < RESPONSE_GZIP_MIN_BYTES or not _accepts_gzip(accept_encoding):
        return body, False
    compressed = gzip.compress(body, compresslevel=level, mtime=0)
    if len(compressed) >= len(body):
        return body, False
    return compressed, True

# Seconds a client may stay silent before its connection is dropped (slow-client defense).
SOCKET_TIMEOUT_SECONDS = 30
_SMALL_BODY_PATHS = frozenset(
    {AUTH_LOGIN_PATH, AUTH_LOGOUT_PATH, AUTH_RENEW_PATH, AUTH_PASSWORD_PATH, USERS_PATH, f"{STORAGE_PATH}/cleanup"}
)


# ---- browser-facing request validation (DNS rebinding and cross-site request forgery) ----------------------
# A web page on another site can make the visiting browser send requests to this loopback server. Two
# checks close that door independently of authentication:
#   * Host must name this server (blocks DNS rebinding, where evil.example resolves to 127.0.0.1);
#   * a state-changing request that carries an Origin must come from an allowed origin (blocks forged POSTs).
# Non-browser clients (curl, scripts, tests) send no Origin and are unaffected.
_LOOPBACK_HOSTNAMES = frozenset({"localhost", "127.0.0.1", "::1"})
_ALLOWED_HOSTS: frozenset[str] = _LOOPBACK_HOSTNAMES
_STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_HOST_HEADER = re.compile(r"^(?:\[([0-9a-f:.]+)\]|([a-z0-9.-]+))(?::(\d{1,5}))?$")
_ANONYMOUS_MODE_WARNING = (
    "WARNING: authentication is disabled (anonymous mode). Anything that can reach this server has full access; "
    "the Host/Origin checks only protect against web pages, not against other programs on this machine."
)


def _parse_host_header(value: str | None) -> str | None:
    """Return the lower-cased host name from a Host header, or None when it is malformed."""
    if not value:
        return None
    match = _HOST_HEADER.match(value.strip().lower())
    return (match.group(1) or match.group(2)) if match else None


def _host_allowed(value: str | None) -> bool:
    host = _parse_host_header(value)
    if host is None:
        return False
    if host in _ALLOWED_HOSTS:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _configure_allowed_hosts(bind_host: str, extra: str = "") -> frozenset[str]:
    """Allow loopback names, the specific address the server was told to bind, and ELEVADR_ALLOWED_HOSTS."""
    global _ALLOWED_HOSTS
    names = set(_LOOPBACK_HOSTNAMES)
    for item in [bind_host, *extra.split(",")]:
        host = _parse_host_header(item)
        if host and host not in {"0.0.0.0", "::"}:
            names.add(host)
    _ALLOWED_HOSTS = frozenset(names)
    return _ALLOWED_HOSTS


def _allowed_origins() -> tuple[str, ...]:
    return getattr(getattr(_AUTH_SERVICE, "config", None), "cors_origins", ("http://127.0.0.1:5173", "http://localhost:5173"))


def _json_body_limit_for(path: str) -> int:
    """Maximum JSON body size accepted for a request path."""
    clean = path.split("?", 1)[0]
    if clean in _SMALL_BODY_PATHS or clean.startswith(f"{USERS_PATH}/"):
        return MAX_AUTH_JSON_BYTES
    return MAX_JSON_REQUEST_BYTES


class JobCancelled(RuntimeError):
    """Cooperative cancellation signal for reference analysis jobs."""


def _sanitize_upload_filename(value: str | None, default_name: str = "capture.pcap") -> str:
    raw = str(value or "").replace("\\", "/")
    name = raw.rsplit("/", 1)[-1]
    name = "".join(ch for ch in name if ch >= " " and ch != "\x7f").strip().strip(".")
    if not name:
        name = default_name
    return name[:MAX_UPLOAD_FILENAME_CHARS]


JOB_DIR_PREFIX = "elevadr-job-"
_PATH_IN_MESSAGE = re.compile(r"(?:[A-Za-z]:)?(?:[\\/][^\s\\/:'\"]+){2,}")
GENERIC_FAILURE = "The operation failed unexpectedly. Details were written to the server log."


def _public_error(exc: BaseException, fallback: str = GENERIC_FAILURE) -> str:
    """A message safe to show a client: our own errors, first line only, without file system paths.

    Unexpected exception types never reach the client; their text can contain paths, SQL-like fragments or
    library internals. The full traceback is logged instead.
    """
    if isinstance(exc, (RuntimeError, ValueError)):
        text = str(exc).strip()
        line = text.splitlines()[0] if text else ""
        line = _PATH_IN_MESSAGE.sub("<path>", line)[:500]
        return line or fallback
    return fallback


def _cleanup_upload(path: Path | None) -> None:
    """Delete an upload; when it sits in its own private job directory, delete the whole directory."""
    if path is None:
        return
    try:
        if path.parent.name.startswith(JOB_DIR_PREFIX):
            shutil.rmtree(path.parent, ignore_errors=True)
        else:
            os.unlink(path)
    except OSError:
        pass


def _validated_content_length(headers: Any, maximum: int, label: str) -> int:
    raw = headers.get("Content-Length", "0")
    try:
        length = int(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid Content-Length for {label}") from exc
    if length < 0:
        raise ValueError(f"Invalid Content-Length for {label}")
    if length > maximum:
        raise ValueError(f"{label} exceeds the {maximum}-byte developer-server limit")
    return length



def _parse_multipart_stream(rfile: Any, length: int, content_type: str) -> Any:
    """Legacy in-memory parser, kept for small bodies and compatibility. Uploads use ``parse_multipart``."""
    parser = BytesFeedParser(policy=default)
    parser.feed(f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode("utf-8"))
    remaining = length
    while remaining:
        try:
            chunk = rfile.read(min(1024 * 1024, remaining))
        except OSError as exc:  # includes socket timeouts from a stalled client
            raise ValueError("Request body was not received in time") from exc
        if not chunk:
            raise ValueError("PCAP upload ended before Content-Length bytes were received")
        parser.feed(chunk)
        remaining -= len(chunk)
    return parser.close()

def _strict_json_loads(raw: bytes) -> Any:
    text = raw.decode("utf-8")
    def reject_constant(value: str) -> None:
        raise ValueError(f"Non-finite JSON number is not allowed: {value}")
    try:
        return json.loads(text, parse_constant=reject_constant)
    except RecursionError as exc:  # absurdly nested input must be a 400, not an unhandled error
        raise ValueError("JSON nesting is too deep") from exc

_DISCOVERY_JOBS: dict[str, dict[str, Any]] = {}
_DISCOVERY_LOCK = threading.Lock()
_ANALYSIS_JOBS: dict[str, dict[str, Any]] = {}
_ANALYSIS_LOCK = threading.Lock()
_EVIDENCE_CACHE: dict[str, dict[str, Any]] = {}
_EVIDENCE_LOCK = threading.Lock()
EVIDENCE_TTL_SECONDS = int(os.environ.get("ELEVADR_EVIDENCE_TTL_SECONDS", "7200"))
FINISHED_JOB_TTL_SECONDS = int(os.environ.get("ELEVADR_FINISHED_JOB_TTL_SECONDS", "300"))
EVIDENCE_CACHE_ROOT = Path(os.environ.get("ELEVADR_EVIDENCE_CACHE_ROOT", str(Path(tempfile.gettempdir()) / "elevadr-zeek-evidence-cache")))


class EvidenceError(RuntimeError):
    """Base class for retained Zeek evidence lifecycle errors."""


class EvidenceExpired(EvidenceError):
    """The requested evidence token no longer refers to reusable evidence."""


class EvidenceBindingMismatch(EvidenceError):
    """The token was presented for a different PCAP identity."""


class EvidenceRuntimeMismatch(EvidenceError):
    """The extraction runtime/policy differs from the current runtime/policy."""


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _ensure_evidence_cache_root() -> Path:
    created = not EVIDENCE_CACHE_ROOT.exists()
    EVIDENCE_CACHE_ROOT.mkdir(parents=True, exist_ok=True)
    if created:  # Zeek evidence can contain captured cleartext credentials
        from backend.fs_permissions import restrict_to_owner

        restrict_to_owner(EVIDENCE_CACHE_ROOT)
    return EVIDENCE_CACHE_ROOT


def _cleanup_restart_orphans() -> None:
    """Remove retained evidence from a previous server process.

    Tokens are intentionally process-local. After a restart there is no in-memory
    mapping that can safely authenticate an old token, so old managed directories
    are deleted before accepting work.
    """
    root = _ensure_evidence_cache_root()
    # Upload directories a crashed run never got to delete (older than an hour, so a live job is safe).
    cutoff = time.time() - 3600
    for pattern in (f"{JOB_DIR_PREFIX}*", "elevadr-zeek-input-*"):
        for stale in Path(tempfile.gettempdir()).glob(pattern):
            try:
                if stale.is_dir() and stale.stat().st_mtime < cutoff:
                    shutil.rmtree(stale, ignore_errors=True)
            except OSError:
                pass
    for child in root.iterdir():
        if child.is_dir():
            shutil.rmtree(child, ignore_errors=True)
        else:
            try:
                child.unlink()
            except OSError:
                pass


def _record_is_expired(record: dict[str, Any], now: float | None = None) -> bool:
    current = time.time() if now is None else now
    return current - float(record.get("createdAt", current)) > EVIDENCE_TTL_SECONDS


def _cleanup_expired_evidence(*, force: bool = False) -> None:
    now = time.time()
    doomed: list[dict[str, Any]] = []
    with _EVIDENCE_LOCK:
        for token, record in list(_EVIDENCE_CACHE.items()):
            expired = force or _record_is_expired(record, now)
            if not expired:
                continue
            if not force and int(record.get("leases", 0)) > 0:
                record["expiredPendingRelease"] = True
                continue
            doomed.append(record)
            _EVIDENCE_CACHE.pop(token, None)
    for record in doomed:
        path = Path(str(record.get("path", "")))
        if str(path):
            shutil.rmtree(path, ignore_errors=True)


def _prune_finished_jobs() -> None:
    """Drop discovery/analysis jobs that finished more than FINISHED_JOB_TTL_SECONDS ago.

    Jobs are otherwise retained forever in memory, so without this the
    recovered-processing-activity banner accumulates every job ever run in the
    server process.
    """
    now = time.time()

    def expired(job: dict[str, Any]) -> bool:
        if job.get("status") not in {"completed", "failed", "canceled"}:
            return False
        return now - float(job.get("updatedAt", now)) > FINISHED_JOB_TTL_SECONDS

    with _DISCOVERY_LOCK:
        for job_id in [job_id for job_id, job in _DISCOVERY_JOBS.items() if expired(job)]:
            _DISCOVERY_JOBS.pop(job_id, None)
    with _ANALYSIS_LOCK:
        for job_id in [job_id for job_id, job in _ANALYSIS_JOBS.items() if expired(job)]:
            _ANALYSIS_JOBS.pop(job_id, None)


def _runtime_signature_matches(record: dict[str, Any]) -> bool:
    from backend.runtime.zeek_runtime import zeek_evidence_signature

    current = zeek_evidence_signature()
    return (
        str(record.get("zeek_policy_sha256", "")) == str(current.get("zeek_policy_sha256", ""))
        and str(record.get("zeek_runtime", "")) == str(current.get("zeek_runtime", ""))
    )


def _register_evidence(
    path: Path, filename: str, pcap_sha256: str, owner_id: str | None = None
) -> tuple[str, dict[str, Any]]:
    from backend.runtime.zeek_runtime import zeek_evidence_signature

    _cleanup_expired_evidence()
    token = uuid.uuid4().hex
    signature = zeek_evidence_signature()
    record = {
        "evidenceToken": token,
        "path": str(path.resolve()),
        "filename": _sanitize_upload_filename(filename),
        "pcap_sha256": pcap_sha256,
        "zeek_policy_sha256": signature.get("zeek_policy_sha256", ""),
        "zeek_runtime": signature.get("zeek_runtime", ""),
        "createdAt": time.time(),
        "leases": 0,
        "ownerId": owner_id,  # None only in anonymous mode; otherwise the user who extracted the evidence
    }
    with _EVIDENCE_LOCK:
        _EVIDENCE_CACHE[token] = record
    return token, dict(record)


def _evidence_snapshot(token: str, owner_id: str | None = None) -> dict[str, Any] | None:
    if len(token) != 32 or any(ch not in "0123456789abcdef" for ch in token.lower()):
        return None
    _cleanup_expired_evidence()
    with _EVIDENCE_LOCK:
        record = _EVIDENCE_CACHE.get(token)
        if record is None or record.get("ownerId") != owner_id:
            return None
        return dict(record)


def _acquire_evidence(
    token: str,
    *,
    expected_filename: str | None = None,
    expected_pcap_sha256: str | None = None,
    owner_id: str | None = None,
) -> dict[str, Any]:
    """Validate and lease retained evidence for one analysis job.

    Evidence belongs to the user who extracted it. Another user's token is indistinguishable from
    an expired one, so tokens are not an oracle for what exists.
    """
    if len(token) != 32 or any(ch not in "0123456789abcdef" for ch in token.lower()):
        raise EvidenceExpired("Retained Zeek evidence token is invalid or unavailable.")
    _cleanup_expired_evidence()
    with _EVIDENCE_LOCK:
        record = _EVIDENCE_CACHE.get(token)
        if record is None or _record_is_expired(record) or record.get("ownerId") != owner_id:
            raise EvidenceExpired("Retained Zeek evidence has expired or is unavailable. Re-open the PCAP to extract evidence again.")
        if expected_filename is not None:
            expected = _sanitize_upload_filename(expected_filename)
            if expected != str(record.get("filename", "")):
                raise EvidenceBindingMismatch("Retained Zeek evidence belongs to a different PCAP filename. Re-open the selected PCAP.")
        if expected_pcap_sha256:
            if expected_pcap_sha256.lower() != str(record.get("pcap_sha256", "")).lower():
                raise EvidenceBindingMismatch("Retained Zeek evidence does not match the selected PCAP identity. Re-open the selected PCAP.")
        if not _runtime_signature_matches(record):
            raise EvidenceRuntimeMismatch("The Zeek runtime or extraction policy changed after evidence extraction. Re-open the PCAP to regenerate compatible evidence.")
        path = Path(str(record.get("path", "")))
        if not path.is_dir():
            raise EvidenceExpired("Retained Zeek evidence files are unavailable. Re-open the PCAP to extract evidence again.")
        record["leases"] = int(record.get("leases", 0)) + 1
        return dict(record)


def _release_evidence(token: str) -> None:
    doomed: dict[str, Any] | None = None
    with _EVIDENCE_LOCK:
        record = _EVIDENCE_CACHE.get(token)
        if record is None:
            return
        record["leases"] = max(0, int(record.get("leases", 0)) - 1)
        if record["leases"] == 0 and (record.get("expiredPendingRelease") or _record_is_expired(record)):
            doomed = record
            _EVIDENCE_CACHE.pop(token, None)
    if doomed is not None:
        shutil.rmtree(Path(str(doomed.get("path", ""))), ignore_errors=True)


atexit.register(lambda: _cleanup_expired_evidence(force=True))


def _job_update(job_id: str, **updates: Any) -> None:
    with _DISCOVERY_LOCK:
        job = _DISCOVERY_JOBS.get(job_id)
        if job is not None:
            job.update(updates)
            job["updatedAt"] = time.time()


def _job_snapshot(job_id: str) -> dict[str, Any] | None:
    with _DISCOVERY_LOCK:
        job = _DISCOVERY_JOBS.get(job_id)
        return dict(job) if job is not None else None




def _analysis_job_update(job_id: str, **updates: Any) -> None:
    with _ANALYSIS_LOCK:
        job = _ANALYSIS_JOBS.get(job_id)
        if job is not None:
            job.update(updates)
            job["updatedAt"] = time.time()


def _analysis_job_snapshot(job_id: str) -> dict[str, Any] | None:
    with _ANALYSIS_LOCK:
        job = _ANALYSIS_JOBS.get(job_id)
        return dict(job) if job is not None else None


def _cancel_analysis_job(job_id: str) -> bool:
    with _ANALYSIS_LOCK:
        job = _ANALYSIS_JOBS.get(job_id)
        if job is None:
            return False
        if job.get("status") in {"completed", "failed", "canceled"}:
            return True
        job["cancelRequested"] = True
        job["status"] = "canceling"
        job["stage"] = "canceling"
        job["message"] = "Canceling PCAP analysis…"
        job["updatedAt"] = time.time()
        return True


def _cancel_discovery_job(job_id: str) -> bool:
    with _DISCOVERY_LOCK:
        job = _DISCOVERY_JOBS.get(job_id)
        if job is None:
            return False
        if job.get("status") in {"completed", "failed", "canceled"}:
            return True
        job["cancelRequested"] = True
        job["status"] = "canceling"
        job["stage"] = "canceling"
        job["message"] = "Canceling context discovery…"
        job["updatedAt"] = time.time()
        return True


def _raise_if_analysis_canceled(job_id: str) -> None:
    snapshot = _analysis_job_snapshot(job_id)
    if snapshot and snapshot.get("cancelRequested"):
        raise JobCancelled("PCAP analysis canceled by client")


def _raise_if_discovery_canceled(job_id: str) -> None:
    snapshot = _job_snapshot(job_id)
    if snapshot and snapshot.get("cancelRequested"):
        raise JobCancelled("Context discovery canceled by client")


def _json_fallback(value: Any) -> Any:
    """Make values the JSON encoder cannot handle (sets, datetimes, Paths, bytes) writable."""
    if isinstance(value, (set, frozenset)):
        return sorted(value, key=str)
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)


def _log_report_delivery(job_id: str, filename: str, report: dict[str, Any]) -> None:
    """Write one line per finished analysis: how big the report is and which lists were limited.

    The report is sent to the browser in one response, so its size is the first thing to check when a finished analysis
    fails to load. Logged as a warning when lists were limited or the report is still very large, so it shows up in the
    backend console window.
    """
    try:
        size_mb = len(json.dumps(report, separators=(",", ":"), default=_json_fallback)) / 1e6
        limits = (report.get("arch_insights", {}).get("analysis_provenance", {}) or {}).get("report_limits") or {}
        note = ""
        if limits:
            note = "; long lists limited: " + ", ".join(f"{k.replace('_', ' ')} {v['listed']:,} of {v['total']:,}" for k, v in limits.items())
        # A Detection Context built from a different capture lists hosts that are not in this one, which skews
        # device counts and the detectors that compare traffic with the asset list.
        panel = (report.get("modules", {}) or {}).get("device_panel", {}) or {}
        hosts, inventory_only = panel.get("hosts"), panel.get("inventory_only_hosts")
        context_mismatch = isinstance(hosts, int) and isinstance(inventory_only, int) and hosts > 0 and inventory_only * 2 >= hosts
        if context_mismatch:
            note += f"; {inventory_only:,} of {hosts:,} hosts exist only in the Detection Context asset list (it may come from a different capture)"
        message = "Analysis %s finished for %s: the report is %.1f MB%s"
        if limits or size_mb >= 25 or context_mismatch:
            logger.warning(message + ("; this is still very large for a browser" if size_mb >= 25 else ""), job_id, filename, size_mb, note)
        else:
            logger.info(message, job_id, filename, size_mb, note)
    except Exception:  # a logging problem must never fail an analysis
        logger.debug("Could not measure the report for %s", job_id, exc_info=True)


def _run_analysis_job(
    job_id: str,
    temp_path: Path | None,
    filename: str,
    profile: dict[str, Any],
    evidence_token: str | None = None,
    evidence_pcap_sha256: str | None = None,
    owner_id: str | None = None,
    owner_username: str | None = None,
    capture_id: str | None = None,
) -> None:
    started = time.time()
    evidence_leased = False

    def progress(stage: str, value: int | None, message: str, detail: str | None = None) -> None:
        _raise_if_analysis_canceled(job_id)
        _analysis_job_update(
            job_id,
            status="running",
            stage=stage,
            progress=value,
            message=message,
            detail=detail,
            elapsedSeconds=round(time.time() - started, 1),
        )

    try:
        if evidence_token:
            evidence = _acquire_evidence(
                evidence_token,
                expected_filename=filename,
                expected_pcap_sha256=evidence_pcap_sha256,
                owner_id=owner_id,
            )
            evidence_leased = True
            progress("preparing-analysis", 1, "Preparing analysis from retained Zeek evidence…", filename)
            report = analyze_zeek_evidence_to_report(
                Path(str(evidence["path"])),
                profile,
                source_filename=filename,
                progress=progress,
                evidence_metadata={
                    "zeek_evidence_id": evidence_token,
                    "pcap_sha256": evidence.get("pcap_sha256"),
                    "zeek_policy_sha256": evidence.get("zeek_policy_sha256"),
                    "zeek_evidence_created_at": evidence.get("createdAt"),
                },
            )
        else:
            if temp_path is None:
                raise ValueError("PCAP analysis requires either retained Zeek evidence or a PCAP upload")
            progress("preparing-analysis", 1, "Preparing PCAP analysis…", filename)
            report = analyze_pcap_to_report(temp_path, profile, source_filename=filename, progress=progress)
        _raise_if_analysis_canceled(job_id)
        _log_report_delivery(job_id, filename, report)
        not_saved_reason: str | None = None
        if _REPORT_STORE is not None and owner_id and owner_username:
            try:
                _REPORT_STORE.save(owner_id, owner_username, report, filename, capture_id=capture_id)
            except SavedItemLimitError as exc:
                # The request-time check normally prevents this; if two analyses race to the cap, the user
                # still gets the finished report to view and export, just not stored.
                not_saved_reason = str(exc)
        _raise_if_analysis_canceled(job_id)
        _analysis_job_update(
            job_id,
            status="completed",
            stage="completed",
            progress=100,
            message="Analysis complete. Loading eleVADR report…" + (f" It was not saved: {not_saved_reason}" if not_saved_reason else ""),
            detail=report.get("report_id"),
            elapsedSeconds=round(time.time() - started, 1),
            result=report,
        )
    except JobCancelled as exc:
        _analysis_job_update(job_id, status="canceled", stage="canceled", progress=None, message=str(exc), detail=None, error="canceled")
    except EvidenceExpired as exc:
        _analysis_job_update(job_id, status="failed", stage="failed", progress=None, message=str(exc), detail=None, error="evidence_expired")
    except EvidenceBindingMismatch as exc:
        _analysis_job_update(job_id, status="failed", stage="failed", progress=None, message=str(exc), detail=None, error="evidence_mismatch")
    except EvidenceRuntimeMismatch as exc:
        _analysis_job_update(job_id, status="failed", stage="failed", progress=None, message=str(exc), detail=None, error="evidence_runtime_mismatch")
    except InsufficientDiskSpace as exc:
        logger.warning("PCAP analysis job %s stopped for lack of disk space: %s", job_id, exc)
        _analysis_job_update(job_id, status="failed", stage="failed", progress=None, message=_public_error(exc), detail=None, error="insufficient_disk_space")
    except RuntimeError as exc:
        logger.warning("PCAP analysis job %s failed: %s", job_id, exc)
        _analysis_job_update(job_id, status="failed", stage="failed", progress=None, message=_public_error(exc), detail=None, error="zeek_unavailable")
    except Exception as exc:  # job boundary: any failure must mark the job failed, never kill the worker thread
        logger.exception("PCAP analysis job %s failed", job_id)
        _analysis_job_update(
            job_id,
            status="failed",
            stage="failed",
            progress=None,
            message=_public_error(exc),
            detail=None,
            error="pcap_analysis_failed",
        )
    finally:
        if evidence_token and evidence_leased:
            _release_evidence(evidence_token)
        _cleanup_upload(temp_path)

def _run_local_discovery_job(job_id: str, source: Path, job_dir: Path, filename: str, owner_id: str | None = None, owner_username: str | None = None) -> None:
    """Make the chosen capture available to a discovery job (a hard link on the same drive, otherwise a copy), then run it.

    The original file is never changed or moved. The link or copy lives in the job's private folder and is deleted
    with it when the job ends."""
    suffix = ".pcapng" if filename.lower().endswith(".pcapng") else ".pcap"
    temp_path = job_dir / f"upload{suffix}"
    try:
        _job_update(job_id, status="running", stage="preparing", progress=1, message="Preparing the capture from this computer…", detail=filename)
        link_or_copy(source, temp_path)
    except OSError as exc:
        logger.warning("Could not prepare local capture for job %s: %s", job_id, exc)
        _job_update(job_id, status="failed", stage="failed", progress=None, message="The capture could not be read. Check that the file is still there and that you can open it.", detail=None, error="local_file_unreadable")
        shutil.rmtree(job_dir, ignore_errors=True)
        return
    _run_discovery_job(job_id, temp_path, filename, owner_id, owner_username)


def _run_discovery_job(job_id: str, temp_path: Path, filename: str, owner_id: str | None = None, owner_username: str | None = None) -> None:
    started = time.time()
    evidence_dir = Path(tempfile.mkdtemp(prefix="evidence-", dir=_ensure_evidence_cache_root()))
    evidence_registered = False

    def progress(stage: str, value: int | None, message: str, detail: str | None = None) -> None:
        _raise_if_discovery_canceled(job_id)
        _job_update(
            job_id,
            status="running",
            stage=stage,
            progress=value,
            message=message,
            detail=detail,
            elapsedSeconds=round(time.time() - started, 1),
        )

    try:
        progress("preparing", 1, "Preparing packet capture…", filename)
        pcap_sha256 = _sha256_file(temp_path)
        result = discover_context_with_retained_evidence(
            temp_path,
            evidence_dir,
            source_filename=filename,
            progress=progress,
        )
        _raise_if_discovery_canceled(job_id)
        token, evidence = _register_evidence(evidence_dir, filename, pcap_sha256, owner_id=owner_id)
        evidence_registered = True
        result["evidenceToken"] = token
        result["sourceFilename"] = filename
        if _CAPTURE_STORE is not None and owner_id and owner_username:
            try:
                retained = _CAPTURE_STORE.save_file(owner_id, owner_username, filename, temp_path)
                result["captureId"] = retained.get("captureId")
            except StorageQuotaExceeded as exc:
                # The evidence is valid and the analysis can continue; only keeping the PCAP is refused.
                result["captureNotRetained"] = str(exc)
        result["evidence"] = {
            "reusable": True,
            "pcapSha256": evidence.get("pcap_sha256"),
            "zeekPolicySha256": evidence.get("zeek_policy_sha256"),
            "ttlSeconds": EVIDENCE_TTL_SECONDS,
        }
        _raise_if_discovery_canceled(job_id)
        _job_update(
            job_id,
            status="completed",
            stage="completed",
            progress=100,
            message="Zeek evidence extraction and Detection Context discovery complete.",
            detail=f"{len(result.get('assets', []))} assets · {len(result.get('segments', []))} segments · {len(result.get('pairs', []))} communication pairs · evidence retained for analysis",
            elapsedSeconds=round(time.time() - started, 1),
            result=result,
        )
    except JobCancelled as exc:
        _job_update(job_id, status="canceled", stage="canceled", progress=None, message=str(exc), detail=None, error="canceled")
    except InsufficientDiskSpace as exc:
        logger.warning("Context discovery job %s stopped for lack of disk space: %s", job_id, exc)
        _job_update(job_id, status="failed", stage="failed", progress=None, message=_public_error(exc), detail=None, error="insufficient_disk_space")
    except RuntimeError as exc:
        logger.warning("Context discovery job %s failed: %s", job_id, exc)
        _job_update(job_id, status="failed", stage="failed", progress=None, message=_public_error(exc), detail=None, error="zeek_unavailable")
    except Exception as exc:  # job boundary: any failure must mark the job failed, never kill the worker thread
        logger.exception("Context discovery job %s failed", job_id)
        _job_update(
            job_id,
            status="failed",
            stage="failed",
            progress=None,
            message=_public_error(exc),
            detail=None,
            error="context_discovery_failed",
        )
    finally:
        if not evidence_registered:
            shutil.rmtree(evidence_dir, ignore_errors=True)
        _cleanup_upload(temp_path)


def _discard_rejected_job(lock: Any, registry: dict[str, dict[str, Any]], job_id: str, temp_path: Path | None) -> None:
    """Undo the bookkeeping of a job the pool refused: no registry entry, no leftover upload."""
    with lock:
        registry.pop(job_id, None)
    _cleanup_upload(temp_path)


def public_health_payload() -> dict[str, Any]:
    """What an unauthenticated caller may learn: that the server is up."""
    return {"status": "ok"}


def health_payload() -> dict[str, Any]:
    """Return operator-visible runtime/contract diagnostics without mutating state."""
    from backend.integration.api_contract import REQUEST_CONTRACT_VERSION, RESPONSE_CONTRACT_VERSION
    from backend.runtime.zeek_runtime import describe_zeek_runtime

    _context_type, modules, _module_file = ensure_detector_package()
    return {
        "status": "ok",
        "detectorModules": len(modules),
        "requestContractVersion": REQUEST_CONTRACT_VERSION,
        "responseContractVersion": RESPONSE_CONTRACT_VERSION,
        "zeekRuntime": describe_zeek_runtime(),
        "evidenceTtlSeconds": EVIDENCE_TTL_SECONDS,
        # What the web interface checks a capture against before uploading it, so an oversized one gets a clear message.
        "limits": {"maxPcapUploadBytes": MAX_PCAP_UPLOAD_BYTES},
        "jobs": _JOB_POOL.stats(),
        "authentication": {
            "enabled": bool(_AUTH_SERVICE and _AUTH_SERVICE.config.enabled),
            "mode": "required" if _AUTH_SERVICE and _AUTH_SERVICE.config.enabled else "anonymous",
        },
    }


def _failed_login_audit_fields(username: str) -> tuple[str, dict[str, Any]]:
    """Audit target and metadata for a failed login without recording typed secrets.

    People sometimes type their password into the username box. A name that matches a real account is
    recorded as is (useful for spotting attacks on that account); anything else is recorded only as a
    short hash and a length, which still lets repeated attempts be correlated.
    """
    digest = hashlib.sha256(username.strip().lower().encode("utf-8")).hexdigest()[:16]
    try:
        known = bool(_AUTH_SERVICE is not None and _AUTH_SERVICE.account_exists(username))
    except Exception:  # auditing must never break or slow down the login response
        logger.warning("Could not check whether the attempted username is a real account", exc_info=True)
        known = False
    if known:
        return username, {"username": username}
    return f"unknown:{digest}", {"usernameSha256": digest, "usernameLength": len(username)}


_DENIED_AUDIT_LOCK = threading.Lock()
_DENIED_AUDIT_TIMES: dict[str, list[float]] = {}
DENIED_AUDIT_PER_MINUTE = 20
DENIED_AUDIT_MAX_KEYS = 1000


def _denied_audit_allowed(principal: Any) -> bool:
    """Bound ``access.denied`` records per account: a user who keeps hitting 403 must not be able to write
    unlimited audit rows (they are retained for 180 days)."""
    key = str(getattr(principal, "user_id", None) or "anonymous")
    now = time.time()
    with _DENIED_AUDIT_LOCK:
        recent = [t for t in _DENIED_AUDIT_TIMES.get(key, []) if now - t < 60]
        if len(recent) >= DENIED_AUDIT_PER_MINUTE:
            _DENIED_AUDIT_TIMES[key] = recent
            return False
        recent.append(now)
        _DENIED_AUDIT_TIMES.pop(key, None)
        _DENIED_AUDIT_TIMES[key] = recent
        while len(_DENIED_AUDIT_TIMES) > DENIED_AUDIT_MAX_KEYS:
            del _DENIED_AUDIT_TIMES[next(iter(_DENIED_AUDIT_TIMES))]
        return True


def _audit(action: str, result: str, principal: Any = None, target_type: str | None = None, target_id: str | None = None, metadata: dict[str, Any] | None = None) -> None:
    if _AUDIT_STORE is None: return
    if result == "denied" and not _denied_audit_allowed(principal): return
    try:
        _AUDIT_STORE.record(action=action, result=result, actor_id=getattr(principal, "user_id", None), actor_username=getattr(principal, "username", None), target_type=target_type, target_id=target_id, metadata=metadata)
    except Exception:  # audit failure must not corrupt the primary operation
        logger.warning("Audit record %s/%s could not be written", action, result, exc_info=True)
        return


class Handler(BaseHTTPRequestHandler):
    server_version = "eleVADR"
    timeout = SOCKET_TIMEOUT_SECONDS
    sys_version = ""

    # Sent on every response (see end_headers). The API only returns JSON or
    # opaque downloads, so a locked-down policy is safe and prevents caching of
    # authenticated data, MIME sniffing, and framing.
    _SECURITY_HEADERS = (
        ("X-Content-Type-Options", "nosniff"),
        ("Cache-Control", "no-store"),
        ("X-Frame-Options", "DENY"),
        ("Referrer-Policy", "no-referrer"),
        ("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"),
    )

    def version_string(self) -> str:
        # Do not advertise the Python/http.server version in the Server header.
        return self.server_version

    def end_headers(self) -> None:
        for name, value in self._SECURITY_HEADERS:
            self.send_header(name, value)
        super().end_headers()

    def parse_request(self) -> bool:
        """Reject requests whose Host or (for state-changing methods) Origin is not ours, before routing."""
        if not super().parse_request():
            return False
        self._body_consumed = False
        if not _host_allowed(self.headers.get("Host")):
            self.send_error(403, "Request host is not allowed")
            self._discard_request_body(give_up_above=EARLY_REPLY_DRAIN_BYTES)  # after the reply, before closing
            return False
        if self.command in _STATE_CHANGING_METHODS:
            origin = self.headers.get("Origin")
            if origin is not None and origin.strip().rstrip("/") not in _allowed_origins():
                self.send_error(403, "Request origin is not allowed")
                self._discard_request_body(give_up_above=EARLY_REPLY_DRAIN_BYTES)  # after the reply, before closing
                return False
        return True

    def _job_owner(self) -> str | None:
        principal = self._current_principal()
        return principal.user_id if principal and principal.authenticated else None

    def _busy(self, refusal: JobQueueFull) -> None:
        self._json(
            429,
            {"error": refusal.code, "message": str(refusal), "retryAfterSeconds": 15},
            {"Retry-After": "15"},
        )
        self._discard_request_body()

    def _discard_request_body(self, give_up_above: int | None = None) -> None:
        """Read and drop whatever the client is still sending, without storing it.

        If the server answers and closes while a browser is mid-upload, the browser often reports a network
        error instead of showing the answer. Draining keeps the refusal readable; nothing is kept in memory.
        With ``give_up_above``, a body declared larger than that is not drained at all; the connection is closed
        after the reply instead, so a refused request cannot make the server read a large upload.
        """
        if getattr(self, "_body_consumed", False) or getattr(self, "rfile", None) is None:
            return
        self._body_consumed = True
        try:
            declared = int(self.headers.get("Content-Length", "0") or 0)
        except (TypeError, ValueError):
            return
        if give_up_above is not None and declared > give_up_above:
            self.close_connection = True
            return
        remaining = min(declared, MAX_PCAP_UPLOAD_BYTES)
        try:
            while remaining > 0:
                chunk = self.rfile.read(min(1024 * 1024, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
        except OSError:
            pass  # includes the socket timeout for a client that stopped sending

    def _reserve_job_slot(self, owner: Any = None) -> bool:
        """Claim a job slot before an upload is read; refuse with 429 when there is none.

        The claim is atomic, so simultaneous uploads cannot all pass a check and then each buffer a large
        body. The caller must hand the slot to ``submit(reserved=True)`` or call ``_JOB_POOL.release``.
        """
        try:
            _JOB_POOL.reserve(owner)
        except JobQueueFull as refusal:
            self._busy(refusal)
            return False
        return True

    def _saved_report_capacity_ok(self) -> bool:
        """Refuse a new analysis (409) when the user cannot store another report, before any work is done."""
        principal = self._current_principal()
        if _REPORT_STORE is None or principal is None or not principal.authenticated:
            return True
        try:
            _REPORT_STORE.check_capacity(principal.user_id)
        except SavedItemLimitError as exc:
            self._json(409, {"error": "saved_report_limit_reached", "message": str(exc)})
            return False
        return True

    def _cors_headers(self) -> None:
        origin = (self.headers.get("Origin") or "").rstrip("/")
        allowed = _allowed_origins()
        if origin and origin in allowed:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")

    def _json(self, status: int, payload: Any, extra_headers: dict[str, str] | None = None) -> None:
        try:
            body = json.dumps(payload, separators=(",", ":"), default=_json_fallback).encode("utf-8")
        except Exception:
            # A value that cannot be written as JSON used to escape here and drop the connection, which the browser
            # reports only as "Failed to fetch". Log the cause and send a readable error instead.
            logger.exception("Could not write the JSON response for %s", self.path)
            payload = {"error": "response_not_serializable", "message": "The server could not prepare this response. See the eleVADR backend console for details."}
            status = 500
            body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self._send_json_bytes(status, body, extra_headers)

    def _send_json_bytes(self, status: int, body: bytes, extra_headers: dict[str, str] | None = None) -> None:
        """Send JSON that is already text, compressed when the browser accepts it (a saved report is sent this way as it is)."""
        raw_size = len(body)
        body, compressed = _encode_json_body(body, self.headers.get("Accept-Encoding"))
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        if compressed:
            self.send_header("Content-Encoding", "gzip")
        if raw_size >= RESPONSE_GZIP_MIN_BYTES and RESPONSE_GZIP_LEVEL > 0:
            self.send_header("Vary", "Accept-Encoding")
        self.send_header("Content-Length", str(len(body)))
        for name, value in (extra_headers or {}).items():
            self.send_header(name, value)
        self._cors_headers()
        self.end_headers()
        if compressed and raw_size >= LARGE_RESPONSE_LOG_BYTES:
            logger.info("Compressed the %s response: %.1f MB -> %.1f MB", self.path, raw_size / 1e6, len(body) / 1e6)
        self._write_body(body)

    def _write_body(self, body: bytes) -> None:
        """Send a response body in pieces, each with its own socket timeout.

        ``sendall`` applies the socket timeout to the whole call, so one write of a large report (tens of MB) had to be
        fully consumed within the 30-second limit. A browser that reads in bursts, or is busy for a moment, could be cut
        off partway, which the browser reports as "Failed to fetch". Sending in pieces keeps the safeguard that matters:
        a client that stops reading for the full timeout is still dropped.
        """
        view = memoryview(body)
        sent = 0
        try:
            while sent < len(body):
                end = min(sent + RESPONSE_WRITE_CHUNK_BYTES, len(body))
                self.wfile.write(view[sent:end])
                sent = end
        except OSError as exc:
            if len(body) >= LARGE_RESPONSE_LOG_BYTES:
                logger.warning(
                    "Sending a %.1f MB response for %s stopped after %.1f MB: %s",
                    len(body) / 1e6, self.path, sent / 1e6, exc,
                )
            raise

    def _require_authenticated_request(self) -> bool:
        """Fail closed on protected APIs whenever authentication is enabled."""
        if _AUTH_SERVICE is None:
            self._json(503, {"error": "auth_unavailable", "message": "Authentication service is not initialized."})
            return False
        if not _AUTH_SERVICE.config.enabled:
            return True
        try:
            _AUTH_SERVICE.current_principal(self.headers.get("Authorization"))
        except (PermissionError, ValueError):
            self._json(401, {"error": "authentication_required", "message": "A valid bearer token is required."})
            return False
        return True

    def _current_principal(self):
        if _AUTH_SERVICE is None:
            return None
        try:
            return _AUTH_SERVICE.current_principal(self.headers.get("Authorization"))
        except (PermissionError, ValueError):
            return None

    def _require_write_access(self) -> bool:
        """Allow mutations/analysis only to admin and analyst accounts when auth is enabled."""
        if _AUTH_SERVICE is None:
            self._json(503, {"error": "auth_unavailable", "message": "Authentication service is not initialized."})
            return False
        if not _AUTH_SERVICE.config.enabled:
            return True
        principal = self._current_principal()
        if principal is None or not principal.authenticated:
            self._json(401, {"error": "authentication_required", "message": "A valid bearer token is required."})
            return False
        if not can_write(principal.role):
            _audit(
                "access.denied", "denied", principal, "request", None,
                {"method": getattr(self, "command", ""), "path": str(getattr(self, "path", ""))[:128], "reason": "read_only"},
            )
            self._json(403, {"error": "read_only_forbidden", "message": "This account is read only."})
            return False
        return True

    def _dispatch(self, verb: str) -> None:
        """Split the query string off the path, then run the verb handler behind one error boundary.

        Routing and every id lookup use the bare path; before this a query string became part of an id and
        a malformed id raised out of the handler, which dropped the connection instead of answering.
        """
        raw = getattr(self, "path", "") or ""
        path, _sep, query = raw.partition("?")
        self.path = path.split("#", 1)[0]
        self._query = query.split("#", 1)[0]
        try:
            try:
                getattr(self, f"_do_{verb}")()
            finally:
                # Whatever was answered, do not leave the client's body unread when the connection closes.
                self._discard_request_body(give_up_above=EARLY_REPLY_DRAIN_BYTES)
        except (BrokenPipeError, ConnectionError, TimeoutError):
            return  # the client went away; nothing to answer
        except (ValueError, UnicodeDecodeError) as exc:
            logger.info("Rejected %s %s: %s", verb, self.path, exc)
            self._respond_failure(400, "invalid_request", _public_error(exc, "The request was not valid."))
        except Exception:
            logger.exception("Unhandled error in %s %s", verb, self.path)
            self._respond_failure(500, "internal_error", GENERIC_FAILURE)

    def _respond_failure(self, status: int, code: str, message: str) -> None:
        try:
            self._json(status, {"error": code, "message": message})
        except OSError:
            pass

    def do_GET(self) -> None:  # noqa: N802
        self._dispatch("GET")

    def do_PATCH(self) -> None:  # noqa: N802
        self._dispatch("PATCH")

    def do_DELETE(self) -> None:  # noqa: N802
        self._dispatch("DELETE")

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch("POST")

    def _deny_admin(self, principal: Any) -> None:
        """Answer 403 for an administrator-only route and leave an audit record of the attempt."""
        _audit(
            "access.denied", "denied", principal, "request", None,
            {"method": getattr(self, "command", ""), "path": str(getattr(self, "path", ""))[:128], "reason": "admin_required"},
        )
        self._json(403, {"error": "admin_required", "message": "Administrator access required"})

    def do_OPTIONS(self) -> None:  # noqa: N802
        if (
            self.path not in {ANALYSIS_PATH, PCAP_PATH, DISCOVERY_PATH, HEALTH_PATH, AUTH_LOGIN_PATH, AUTH_LOGOUT_PATH, AUTH_ME_PATH, AUTH_RENEW_PATH, AUTH_PASSWORD_PATH, REPORTS_PATH, USERS_PATH}
            and not self.path.startswith(f"{DISCOVERY_PATH}/")
            and not self.path.startswith(f"{PCAP_PATH}/")
            and not self.path.startswith(f"{REPORTS_PATH}/")
            and self.path.split("?", 1)[0] != AUDIT_PATH
            and self.path.split("?", 1)[0] != STORAGE_PATH
            and self.path != f"{STORAGE_PATH}/cleanup"
            and self.path != CONTEXT_PROFILES_PATH
            and not self.path.startswith(f"{CONTEXT_PROFILES_PATH}/")
            and self.path != TOPOLOGY_QUERIES_PATH
            and not self.path.startswith(f"{TOPOLOGY_QUERIES_PATH}/")
            and self.path != CAPTURES_PATH
            and self.path.split("?", 1)[0] != LOCAL_FILES_PATH
            and self.path != LOCAL_PICK_PATH
            and self.path != LOCAL_REPORT_PATH
            and not self.path.startswith(f"{CAPTURES_PATH}/")
        ):
            self._json(404, {"error": "not_found"})
            return
        self.send_response(204)
        self._cors_headers()
        self.end_headers()

    def _do_GET(self) -> None:
        if self.path == HEALTH_PATH:
            # Detector, contract and Zeek runtime details are for signed-in users (or anyone, when
            # authentication is disabled); an unauthenticated caller only learns that the server is up.
            principal = self._current_principal()
            open_access = _AUTH_SERVICE is None or not _AUTH_SERVICE.config.enabled
            detailed = open_access or (principal is not None and principal.authenticated)
            self._json(200, health_payload() if detailed else public_health_payload())
            return

        if self.path == AUTH_ME_PATH:
            if _AUTH_SERVICE is None:
                self._json(503, {"error": "auth_unavailable", "message": "Authentication service is not initialized."})
                return
            try:
                principal = _AUTH_SERVICE.current_principal(self.headers.get("Authorization"))
            except (PermissionError, ValueError) as exc:
                self._json(401, {"error": "authentication_required", "message": str(exc)})
                return
            self._json(200, {"user": principal.as_dict(), "authEnabled": _AUTH_SERVICE.config.enabled})
            return

        if not self._require_authenticated_request():
            return

        if self.path.split("?", 1)[0] == AUDIT_PATH:
            principal = self._current_principal()
            if principal is None or not principal.authenticated or _AUDIT_STORE is None:
                self._json(503, {"error": "audit_store_unavailable"}); return
            query = parse_qs(getattr(self, "_query", "")); scope = (query.get("scope") or ["mine"])[0]
            try: limit = int((query.get("limit") or ["50"])[0])
            except ValueError: limit = 50
            if scope == "all":
                if principal.role != "admin": self._deny_admin(principal); return
                events = _AUDIT_STORE.list_all(limit)
            else: events = _AUDIT_STORE.list_for_actor(principal.user_id, limit)
            self._json(200, {"events": events}); return

        if self.path.split("?", 1)[0] == STORAGE_PATH:
            principal = self._current_principal()
            if principal is None or not principal.authenticated or _CAPTURE_STORE is None or _REPORT_STORE is None:
                self._json(503, {"error":"storage_unavailable"}); return
            query=parse_qs(getattr(self, "_query", "")); scope=(query.get("scope") or ["mine"])[0]
            if scope == "all":
                if principal.role != "admin": self._deny_admin(principal); return
                report_usage=_REPORT_STORE.usage_all(); users=[]
                capture_rows=_CAPTURE_STORE.usage_all(); seen=set()
                for row in capture_rows:
                    oid=row["ownerId"]; seen.add(oid); ru=report_usage.get(oid,{"reportCount":0,"reportBytes":0}); users.append({**row,**ru,"totalBytes":row["captureBytes"]+ru["reportBytes"]})
                for oid,ru in report_usage.items():
                    if oid not in seen: users.append({"ownerId":oid,"username":"","captureCount":0,"captureBytes":0,"limitBytes":_AUTH_SERVICE.config.pcap_storage_limit_bytes,"remainingBytes":_AUTH_SERVICE.config.pcap_storage_limit_bytes or None,"retentionDays":_AUTH_SERVICE.config.pcap_retention_days,**ru,"totalBytes":ru["reportBytes"]})
                totals = {
                    field: sum(int(user.get(field, 0)) for user in users)
                    for field in ("captureCount", "captureBytes", "reportCount", "reportBytes", "totalBytes")
                }
                self._json(200, {"scope": "all", **totals, "users": users, "orphanFiles": len(_CAPTURE_STORE.find_orphans())}); return
            cu=_CAPTURE_STORE.usage_for_owner(principal.user_id); ru=_REPORT_STORE.usage_for_owner(principal.user_id)
            self._json(200,{"scope":"mine",**cu,**ru,"totalBytes":cu["captureBytes"]+ru["reportBytes"]}); return

        if self.path == CONTEXT_PROFILES_PATH:
            principal = self._current_principal()
            if principal is None or not principal.authenticated or _CONTEXT_PROFILE_STORE is None:
                self._json(503, {"error":"context_profile_store_unavailable"}); return
            self._json(200, {"profiles": _CONTEXT_PROFILE_STORE.list_for_owner(principal.user_id)}); return

        if self.path == REPORTS_PATH or self.path.startswith(f"{REPORTS_PATH}/"):
            principal = self._current_principal()
            if principal is None or not principal.authenticated or _REPORT_STORE is None:
                self._json(503, {"error": "report_store_unavailable", "message": "Saved reports require authenticated platform storage."})
                return
            suffix = self.path[len(REPORTS_PATH):].strip("/")
            if not suffix:
                self._json(200, {"reports": _REPORT_STORE.list_for_owner(principal.user_id)})
                return
            report = _REPORT_STORE.load(principal.user_id, suffix)
            if report is None:
                self._json(404, {"error": "report_not_found", "message": "Saved report was not found."})
                return
            _audit("report.open", "success", principal, "report", suffix)
            self._json(200, {"report": report})
            return

        if self.path == USERS_PATH:
            principal = self._current_principal()
            if principal is None or not principal.authenticated:
                self._json(401, {"error": "authentication_required"}); return
            try:
                users = _AUTH_SERVICE.list_users(principal)
            except PermissionError as exc:
                self._deny_admin(principal); return
            self._json(200, {"users": users}); return

        download_prefix = f"{CAPTURES_PATH}/"
        if self.path.startswith(download_prefix) and self.path.endswith("/download"):
            principal = self._current_principal()
            if principal is None or not principal.authenticated or _CAPTURE_STORE is None:
                self._json(401, {"error": "authentication_required"})
                return
            capture_id = self.path[len(download_prefix):-len("/download")].strip("/")
            try:
                capture = _CAPTURE_STORE.get(principal.user_id, capture_id)
                path = _CAPTURE_STORE.path_for_owner(principal.user_id, capture_id)
            except ValueError:
                self._json(
                    404,
                    {
                        "error": "capture_not_found",
                        "message": "Retained capture was not found.",
                    },
                )
                return

            if not capture:
                self._json(
                    404,
                    {
                        "error": "capture_not_found",
                        "message": "Capture record not found for this account.",
                    },
                )
                return

            if path is None:
                self._json(
                    404,
                    {
                        "error": "capture_file_missing",
                        "message": "Capture record exists, but its retained PCAP file is unavailable.",
                    },
                )
                return
            _audit("capture.download", "success", principal, "capture", capture_id)
            filename = _sanitize_upload_filename(capture.get("filename"), "capture.pcap")
            # Use an ASCII filename parameter to prevent header injection.
            filename = "".join(ch if 32 <= ord(ch) < 127 and ch not in '\"\\' else "_" for ch in filename)
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            self.send_header("Content-Length", str(path.stat().st_size))
            self._cors_headers()
            self.end_headers()
            with path.open("rb") as capture_file:
                shutil.copyfileobj(capture_file, self.wfile)
            return

        if self.path.split("?", 1)[0] == LOCAL_FILES_PATH:
            self._get_local_files(); return

        if self.path == CAPTURES_PATH:
            principal = self._current_principal()
            if principal is None or not principal.authenticated or _CAPTURE_STORE is None:
                self._json(503, {"error": "capture_store_unavailable"}); return
            self._json(200, {"captures": _CAPTURE_STORE.list_for_owner(principal.user_id)})
            return

        if self.path == TOPOLOGY_COMPARISONS_PATH:
            principal = self._current_principal()
            if principal is None or not principal.authenticated:
                self._json(401, {"error": "authentication_required"}); return
            if _TOPOLOGY_COMPARISON_STORE is None:
                self._json(503, {"error": "comparison_store_unavailable"}); return
            self._json(200, {"comparisons": _TOPOLOGY_COMPARISON_STORE.list_for_owner(principal.user_id)})
            return

        if self.path == TOPOLOGY_QUERIES_PATH:
            principal = self._current_principal()
            if principal is None or not principal.authenticated:
                self._json(401, {"error":"authentication_required"}); return
            if _TOPOLOGY_QUERY_STORE is None:
                self._json(503, {"error":"query_store_unavailable"}); return
            self._json(200, {"queries": _TOPOLOGY_QUERY_STORE.list_for_owner(principal.user_id)})
            return

        if self.path == "/api/v1/processing-jobs":
            principal = self._current_principal()
            if principal is None or not principal.authenticated:
                self._json(401, {"error": "authentication_required"}); return
            _prune_finished_jobs()
            with _DISCOVERY_LOCK:
                discovery = [dict(job) for job in _DISCOVERY_JOBS.values() if job.get("ownerId") == principal.user_id]
            with _ANALYSIS_LOCK:
                analysis = [dict(job) for job in _ANALYSIS_JOBS.values() if job.get("ownerId") == principal.user_id]
            jobs = []
            for kind, group in (("evidence", discovery), ("modules", analysis)):
                for job in group:
                    jobs.append({key: value for key, value in job.items()
                                 if key in {"jobId", "status", "stage", "progress", "message", "detail", "elapsedSeconds", "sourceFilename"}} | {"phase": kind})
            # Most recently updated jobs first, so the client resumes the latest workflow.
            jobs.sort(key=lambda item: next((j.get("updatedAt", 0) for j in discovery + analysis if j.get("jobId") == item["jobId"]), 0), reverse=True)
            self._json(200, {"jobs": jobs})
            return

        discovery_prefix = f"{DISCOVERY_PATH}/"
        if self.path.startswith(discovery_prefix):
            job_id = self.path[len(discovery_prefix):].strip("/")
            job = _job_snapshot(job_id)
            if job is None:
                self._json(404, {"error": "job_not_found", "message": "Unknown context-discovery job."})
                return
            principal = self._current_principal()
            if _AUTH_SERVICE and _AUTH_SERVICE.config.enabled and (principal is None or job.get("ownerId") != principal.user_id):
                self._json(404, {"error": "job_not_found", "message": "Unknown context-discovery job."})
                return
            payload = {key: value for key, value in job.items() if key not in {"createdAt", "updatedAt", "ownerId"}}
            self._json(200, payload)
            return

        analysis_prefix = f"{PCAP_PATH}/"
        if self.path.startswith(analysis_prefix):
            job_id = self.path[len(analysis_prefix):].strip("/")
            job = _analysis_job_snapshot(job_id)
            if job is None:
                self._json(404, {"error": "job_not_found", "message": "Unknown PCAP-analysis job."})
                return
            principal = self._current_principal()
            if _AUTH_SERVICE and _AUTH_SERVICE.config.enabled and (principal is None or job.get("ownerId") != principal.user_id):
                self._json(404, {"error": "job_not_found", "message": "Unknown PCAP-analysis job."})
                return
            payload = {key: value for key, value in job.items() if key not in {"createdAt", "updatedAt", "ownerId"}}
            self._json(200, payload)
            return
        self._json(404, {"error": "not_found"})

    def _read_json(self) -> Any:
        limit = getattr(self, "_json_body_limit", MAX_JSON_REQUEST_BYTES)
        length = _validated_content_length(self.headers, limit, "JSON request")
        self._body_consumed = True
        try:
            raw = self.rfile.read(length)
        except OSError as exc:  # includes socket timeouts from a stalled client
            raise ValueError("Request body was not received in time") from exc
        return _strict_json_loads(raw)

    def _upload_dir(self) -> Path:
        """The private per-job directory that holds this request's upload (see ``_post_*``)."""
        return self._job_dir

    def _multipart(self) -> tuple[Path | None, str, dict[str, Any], str | None, str | None, str | None]:
        """Stream the analysis form to disk. Returns (upload path or None, filename, profile, token, sha, captureId)."""
        content_type = self.headers.get("Content-Type", "")
        if "multipart/form-data" not in content_type:
            raise ValueError("PCAP analysis requires multipart/form-data")
        length = _validated_content_length(self.headers, MAX_PCAP_UPLOAD_BYTES, "PCAP upload")
        self._body_consumed = True
        parts = parse_multipart(
            self.rfile, length, content_type, file_dir=self._upload_dir(),
            file_fields=frozenset({"file"}), max_field_bytes=MAX_JSON_REQUEST_BYTES,
            sanitize_filename=_sanitize_upload_filename, max_seconds=_upload_deadline_seconds(),
        )

        def text(name: str) -> str | None:
            part = parts.get(name)
            if part is None or part.value is None:
                return None
            return part.value.decode("utf-8", errors="strict").strip() or None

        filename = "capture.pcap"
        upload = parts.get("file")
        upload_path: Path | None = upload.path if upload is not None else None
        if upload is not None:
            filename = _sanitize_upload_filename(upload.filename, filename)
        profile: Any = None
        if "profile" in parts:
            profile = _strict_json_loads(parts["profile"].value or b"{}")
        evidence_token = text("evidenceToken")
        evidence_pcap_sha256 = (text("evidencePcapSha256") or "").lower() or None
        capture_id = text("captureId")
        source_filename = text("sourceFilename")
        if source_filename is not None:
            filename = _sanitize_upload_filename(source_filename, filename)
        if upload_path is None and not evidence_token:
            raise ValueError("Missing PCAP upload or retained Zeek evidence token")
        if not isinstance(profile, dict):
            raise ValueError("Missing or invalid multipart field 'profile'")
        if evidence_pcap_sha256 and (len(evidence_pcap_sha256) != 64 or any(ch not in "0123456789abcdef" for ch in evidence_pcap_sha256)):
            raise ValueError("Invalid retained-evidence PCAP SHA-256")
        return upload_path, filename, profile, evidence_token, evidence_pcap_sha256, capture_id

    def _multipart_file(self) -> tuple[Path, str]:
        """Stream a discovery upload to disk. Returns (path, sanitized filename)."""
        content_type = self.headers.get("Content-Type", "")
        if "multipart/form-data" not in content_type:
            raise ValueError("PCAP context discovery requires multipart/form-data")
        length = _validated_content_length(self.headers, MAX_PCAP_UPLOAD_BYTES, "PCAP upload")
        self._body_consumed = True
        parts = parse_multipart(
            self.rfile, length, content_type, file_dir=self._upload_dir(),
            file_fields=frozenset({"file"}), max_field_bytes=1024 * 1024,
            sanitize_filename=_sanitize_upload_filename, max_seconds=_upload_deadline_seconds(),
        )
        upload = parts.get("file")
        if upload is None or upload.path is None:
            raise ValueError("Missing multipart field 'file'")
        return upload.path, _sanitize_upload_filename(upload.filename, "capture.pcap")

    def _do_PATCH(self) -> None:
        self._json_body_limit = _json_body_limit_for(self.path)
        if not self._require_authenticated_request(): return
        if self.path.startswith(f"{USERS_PATH}/"):
            principal = self._current_principal(); user_id = self.path[len(USERS_PATH):].strip("/")
            try:
                payload = self._read_json()
                if not isinstance(payload, dict): raise ValueError("User update must be a JSON object")
                role = payload.get("role") if "role" in payload else None
                if role is not None and not isinstance(role, str): raise ValueError("role must be text")
                disabled = payload.get("disabled") if "disabled" in payload else None
                if disabled is not None and not isinstance(disabled, bool): raise ValueError("disabled must be boolean")
                updated = _AUTH_SERVICE.update_user(principal, user_id, role=role, disabled=disabled)
            except PermissionError as exc:
                self._deny_admin(principal); return
            except ValueError as exc:
                self._json(400, {"error":"invalid_user_update","message":str(exc)}); return
            if updated is None: self._json(404, {"error":"user_not_found"}); return
            _audit("user.update", "success", principal, "user", user_id, {"role": role, "disabled": disabled})
            self._json(200, {"user":updated}); return
        if self.path.startswith(f"{REPORTS_PATH}/") and self.path.rstrip("/").endswith("/notes"):
            if not self._require_write_access(): return
            principal = self._current_principal()
            report_id = self.path[len(REPORTS_PATH):].strip("/")[: -len("notes")].strip("/")
            if principal is None or not principal.authenticated or _REPORT_STORE is None:
                self._json(503, {"error": "report_store_unavailable"}); return
            try:
                payload = self._read_json()
                if not isinstance(payload, dict): raise ValueError("Notes update must be a JSON object")
                section_notes = payload.get("sectionNotes", {})
                entity_notes = payload.get("entityNotes", {})
                entity_overrides = payload.get("entityOverrides", {})
                report = _REPORT_STORE.update_notes(
                    principal.user_id, report_id, section_notes, entity_notes, entity_overrides
                )
            except ValueError as exc:
                self._json(400, {"error": "invalid_report_notes", "message": str(exc)}); return
            if report is None:
                self._json(404, {"error": "report_not_found", "message": "Saved report was not found."}); return
            _audit("report.notes.update", "success", principal, "report", report_id)
            self._json(200, {"report": report}); return
        if self.path.startswith(f"{REPORTS_PATH}/"):
            if not self._require_write_access(): return
            principal = self._current_principal(); report_id = self.path[len(REPORTS_PATH):].strip("/")
            if principal is None or not principal.authenticated or _REPORT_STORE is None:
                self._json(503, {"error": "report_store_unavailable"}); return
            try:
                payload = self._read_json(); title = payload.get("title") if isinstance(payload, dict) else None
                if not isinstance(title, str): raise ValueError("Report title is required")
                report = _REPORT_STORE.rename(principal.user_id, report_id, title)
            except ValueError as exc:
                self._json(400, {"error": "invalid_report_title", "message": str(exc)}); return
            if report is None:
                self._json(404, {"error": "report_not_found", "message": "Saved report was not found."}); return
            _audit("report.rename", "success", principal, "report", report_id, {"title": title})
            self._json(200, {"report": report}); return
        self._json(404, {"error": "not_found"})

    def _do_DELETE(self) -> None:
        if not self._require_authenticated_request():
            return
        if not self._require_write_access():
            return
        if self.path.startswith(f"{TOPOLOGY_COMPARISONS_PATH}/"):
            principal = self._current_principal()
            if principal is None or not principal.authenticated or _TOPOLOGY_COMPARISON_STORE is None:
                self._json(503, {"error": "comparison_store_unavailable"}); return
            comparison_id = self.path[len(TOPOLOGY_COMPARISONS_PATH)+1:].strip("/")
            if not _TOPOLOGY_COMPARISON_STORE.delete(principal.user_id, comparison_id):
                self._json(404, {"error": "comparison_not_found"}); return
            _audit("topology.comparison.delete", "success", principal, "comparison", comparison_id)
            self._json(200, {"status": "deleted"}); return
        if self.path.startswith(f"{TOPOLOGY_QUERIES_PATH}/"):
            principal=self._current_principal()
            if principal is None or not principal.authenticated or _TOPOLOGY_QUERY_STORE is None:
                self._json(503,{"error":"query_store_unavailable"}); return
            query_id=self.path[len(TOPOLOGY_QUERIES_PATH)+1:].strip("/")
            if not _TOPOLOGY_QUERY_STORE.delete(principal.user_id,query_id):
                self._json(404,{"error":"query_not_found"}); return
            _audit("topology.query.delete", "success", principal, "query", query_id)
            self._json(200,{"status":"deleted"}); return
        if self.path.startswith(f"{CONTEXT_PROFILES_PATH}/"):
            principal=self._current_principal(); profile_id=self.path[len(CONTEXT_PROFILES_PATH):].strip("/")
            if principal is None or not principal.authenticated or _CONTEXT_PROFILE_STORE is None:
                self._json(503,{"error":"context_profile_store_unavailable"}); return
            if not _CONTEXT_PROFILE_STORE.delete(principal.user_id, profile_id): self._json(404,{"error":"context_profile_not_found"}); return
            _audit("context_profile.delete", "success", principal, "context_profile", profile_id)
            self._json(200,{"status":"deleted","profileId":profile_id}); return
        if self.path.startswith(f"{REPORTS_PATH}/"):
            principal = self._current_principal()
            report_id = self.path[len(REPORTS_PATH):].strip("/")
            if principal is None or not principal.authenticated or _REPORT_STORE is None:
                self._json(503, {"error": "report_store_unavailable"})
                return
            if not report_id or not _REPORT_STORE.delete(principal.user_id, report_id):
                self._json(404, {"error": "report_not_found", "message": "Saved report was not found."})
                return
            _audit("report.delete", "success", principal, "report", report_id)
            self._json(200, {"status": "deleted", "reportId": report_id})
            return
        if self.path.startswith(f"{CAPTURES_PATH}/"):
            principal = self._current_principal(); capture_id = self.path[len(CAPTURES_PATH):].strip("/")
            if principal is None or not principal.authenticated or _CAPTURE_STORE is None:
                self._json(503, {"error": "capture_store_unavailable"}); return
            if not capture_id or not _CAPTURE_STORE.delete(principal.user_id, capture_id):
                self._json(404, {"error": "capture_not_found", "message": "Retained capture was not found."}); return
            _audit("capture.delete", "success", principal, "capture", capture_id)
            self._json(200, {"status": "deleted", "captureId": capture_id, "reportsPreserved": True}); return
        discovery_prefix = f"{DISCOVERY_PATH}/"
        if self.path.startswith(discovery_prefix):
            job_id = self.path[len(discovery_prefix):].strip("/")
            snapshot = _job_snapshot(job_id)
            principal = self._current_principal()
            if _AUTH_SERVICE and _AUTH_SERVICE.config.enabled and (snapshot is None or principal is None or snapshot.get("ownerId") != principal.user_id):
                self._json(404, {"error": "job_not_found", "message": "Unknown context-discovery job."})
                return
            if not _cancel_discovery_job(job_id):
                self._json(404, {"error": "job_not_found", "message": "Unknown context-discovery job."})
                return
            self._json(202, {"jobId": job_id, "status": "canceling"})
            return
        analysis_prefix = f"{PCAP_PATH}/"
        if self.path.startswith(analysis_prefix):
            job_id = self.path[len(analysis_prefix):].strip("/")
            snapshot = _analysis_job_snapshot(job_id)
            principal = self._current_principal()
            if _AUTH_SERVICE and _AUTH_SERVICE.config.enabled and (snapshot is None or principal is None or snapshot.get("ownerId") != principal.user_id):
                self._json(404, {"error": "job_not_found", "message": "Unknown PCAP-analysis job."})
                return
            if not _cancel_analysis_job(job_id):
                self._json(404, {"error": "job_not_found", "message": "Unknown PCAP-analysis job."})
                return
            self._json(202, {"jobId": job_id, "status": "canceling"})
            return
        self._json(404, {"error": "not_found"})

    def _do_POST(self) -> None:
        self._json_body_limit = _json_body_limit_for(self.path)
        if self.path == TOPOLOGY_COMPARISONS_PATH:
            if not self._require_write_access(): return
            principal = self._current_principal()
            if principal is None or not principal.authenticated or _TOPOLOGY_COMPARISON_STORE is None:
                self._json(503, {"error": "comparison_store_unavailable"}); return
            try:
                saved = _TOPOLOGY_COMPARISON_STORE.save(principal.user_id, self._read_json())
            except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                self._json(400, {"error": "invalid_comparison", "message": str(exc)}); return
            _audit("topology.comparison.save", "success", principal, "comparison", saved.get("id"))
            self._json(200, {"comparison": saved}); return
        if self.path == TOPOLOGY_QUERIES_PATH:
            if not self._require_write_access(): return
            principal=self._current_principal()
            if principal is None or not principal.authenticated or _TOPOLOGY_QUERY_STORE is None:
                self._json(503,{"error":"query_store_unavailable"}); return
            try:
                payload=self._read_json()
                saved=_TOPOLOGY_QUERY_STORE.save(principal.user_id,payload)
            except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                self._json(400,{"error":"invalid_query","message":str(exc)}); return
            _audit("topology.query.save", "success", principal, "query", saved.get("id"))
            self._json(200,{"query":saved}); return
        if self.path == f"{STORAGE_PATH}/cleanup":
            if not self._require_authenticated_request(): return
            principal=self._current_principal()
            if principal is None or principal.role != "admin": self._deny_admin(principal); return
            try: payload=self._read_json()
            except (ValueError, UnicodeDecodeError, OSError): payload={}
            expired=_CAPTURE_STORE.cleanup_expired() if _CAPTURE_STORE is not None else {"expiredCaptures":0,"bytesFreed":0}
            orphans=_CAPTURE_STORE.remove_orphans() if _CAPTURE_STORE is not None and isinstance(payload,dict) and payload.get("removeOrphans") is True else {"orphanFiles":0,"bytesFreed":0}
            _audit("storage.cleanup","success",principal,"storage",None,{"expiredCaptures":expired["expiredCaptures"],"orphanFiles":orphans["orphanFiles"]})
            self._json(200,{"expired":expired,"orphans":orphans}); return
        if self.path == AUTH_LOGIN_PATH:
            if _AUTH_SERVICE is None:
                self._json(503, {"error": "auth_unavailable", "message": "Authentication service is not initialized."})
                return
            if not _AUTH_SERVICE.config.enabled:
                self._json(409, {"error": "auth_disabled", "message": "Authentication is disabled for this eleVADR instance."})
                return
            try:
                request = self._read_json()
                if not isinstance(request, dict):
                    raise ValueError("Login request must be a JSON object")
                username = str(request.get("username", "")).strip()
                password = str(request.get("password", ""))
                if not username or not password:
                    raise ValueError("Username and password are required")
                if len(username) > 128 or len(password) > 1024:
                    raise ValueError("Username or password exceeds the allowed length")
                client_address = getattr(self, "client_address", None)
                client_ip = client_address[0] if client_address else "unknown"
                retry_after = _login_retry_after(client_ip, username)
                if retry_after:
                    self._json(
                        429,
                        {"error": "login_throttled", "message": "Too many failed login attempts. Try again later."},
                        {"Retry-After": str(retry_after)},
                    )
                    return
                principal, token = _AUTH_SERVICE.login(username, password)
            except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                self._json(400, {"error": "invalid_request", "message": str(exc)})
                return
            except PermissionError as exc:
                _record_login_failure(client_ip, username)
                audit_target, audit_metadata = _failed_login_audit_fields(username)
                _audit("auth.login", "failure", None, "user", audit_target, audit_metadata)
                self._json(401, {"error": "invalid_credentials", "message": str(exc)})
                return
            _clear_login_failures(client_ip, username)
            _audit("auth.login", "success", principal, "user", principal.user_id)
            expires_in = _AUTH_SERVICE.config.jwt_expire_minutes * 60
            self._json(200, {
                # Canonical Stage 1 API contract used by CLI tests and the upcoming frontend.
                "access_token": token,
                "token_type": "bearer",
                "expires_in": expires_in,
                "user": principal.as_dict(),
                # Temporary compatibility aliases for any client built against the
                # initial Stage 1 candidate before the response contract was corrected.
                "accessToken": token,
                "tokenType": "bearer",
                "expiresIn": expires_in,
            })
            return

        if self.path == AUTH_RENEW_PATH:
            # Renewal is permitted only for an existing, valid login with a
            # processing job; it never resurrects an expired/revoked token.
            if not self._require_authenticated_request(): return
            principal = self._current_principal()
            if principal is None or not principal.authenticated:
                self._json(401, {"error": "authentication_required"}); return
            from backend.auth.security import create_access_token
            import jwt
            try:
                raw = self.headers.get("Authorization", "")
                claims = jwt.decode(raw[7:].strip(), _AUTH_SERVICE.config.jwt_secret,
                                    algorithms=[_AUTH_SERVICE.config.jwt_algorithm], issuer="elevadr",
                                    options={"require": ["exp", "iat", "sub", "iss"]})
                deadline = int(claims.get("renew_until", 0))
            except (ValueError, jwt.PyJWTError):
                self._json(401, {"error": "authentication_required"}); return
            if deadline <= int(time.time()):
                self._json(403, {"error": "renewal_limit", "message": "Processing session renewal limit reached. Sign in again."}); return
            with _DISCOVERY_LOCK:
                discovery_active = any(j.get("ownerId") == principal.user_id and j.get("status") in {"queued", "running", "completed"} for j in _DISCOVERY_JOBS.values())
            with _ANALYSIS_LOCK:
                analysis_active = any(j.get("ownerId") == principal.user_id and j.get("status") in {"queued", "running"} for j in _ANALYSIS_JOBS.values())
            if not (discovery_active or analysis_active):
                self._json(409, {"error": "no_processing_job", "message": "No active PCAP workflow requires renewal."}); return
            token = create_access_token(principal, _AUTH_SERVICE.config, renew_until=deadline)
            _audit("auth.renew", "success", principal)
            self._json(200, {"access_token": token, "token_type": "bearer", "expires_in": _AUTH_SERVICE.config.jwt_expire_minutes * 60})
            return

        if self.path == AUTH_LOGOUT_PATH:
            principal = self._current_principal()
            if principal is not None and principal.authenticated:
                _AUTH_SERVICE.logout(principal)
            _audit("auth.logout", "success", principal)
            self._json(200, {"status": "ok", "message": "Session revoked and client access token should be discarded."})
            return

        if self.path == AUTH_PASSWORD_PATH:
            if not self._require_authenticated_request(): return
            principal = self._current_principal()
            # Guessing the current password with a stolen token is throttled like a login.
            throttle_keys = (f"pw:{principal.user_id}",) if principal is not None and principal.authenticated else ()
            retry_after = _retry_after_keys(throttle_keys) if throttle_keys else 0
            if retry_after:
                self._json(429, {"error": "login_throttled", "message": "Too many failed attempts. Try again later."}, {"Retry-After": str(retry_after)}); return
            try:
                payload = self._read_json()
                if not isinstance(payload, dict): raise ValueError("Password change must be a JSON object")
                current_password = str(payload.get("currentPassword", "")); new_password = str(payload.get("newPassword", ""))
                if not current_password or not new_password: raise ValueError("Current and new passwords are required")
                _AUTH_SERVICE.change_password(principal, current_password, new_password)
            except PermissionError as exc:
                if throttle_keys: _record_failure_keys(throttle_keys)
                _audit("auth.password_change", "failure", principal, "user", getattr(principal, "user_id", None))
                self._json(401, {"error":"invalid_current_password","message":str(exc)}); return
            except ValueError as exc:
                self._json(400, {"error":"invalid_password","message":str(exc)}); return
            if throttle_keys: _clear_failure_keys(throttle_keys)
            _audit("auth.password_change", "success", principal, "user", principal.user_id)
            self._json(200, {"status":"password_changed"}); return

        if self.path == USERS_PATH:
            if not self._require_authenticated_request(): return
            principal = self._current_principal()
            try:
                payload = self._read_json()
                if not isinstance(payload, dict): raise ValueError("User creation must be a JSON object")
                user = _AUTH_SERVICE.create_user(principal, str(payload.get("username", "")), str(payload.get("password", "")), str(payload.get("role", "analyst")), str(payload.get("email", "")))
            except PermissionError as exc:
                self._deny_admin(principal); return
            except ValueError as exc:
                self._json(400, {"error":"invalid_user","message":str(exc)}); return
            _audit("user.create", "success", principal, "user", str(user.get("id","")), {"role": user.get("role")})
            self._json(201, {"user":user}); return

        if not self._require_authenticated_request():
            return
        if self.path == CONTEXT_PROFILES_PATH:
            if not self._require_write_access(): return
            principal=self._current_principal()
            if principal is None or not principal.authenticated or _CONTEXT_PROFILE_STORE is None:
                self._json(503,{"error":"context_profile_store_unavailable"}); return
            try:
                payload=self._read_json(); profile=payload.get("profile") if isinstance(payload,dict) else None
                if not isinstance(profile,dict): raise ValueError("Profile is required")
                saved=_CONTEXT_PROFILE_STORE.save(principal.user_id,principal.username,profile)
            except ValueError as exc:
                self._json(400,{"error":"invalid_context_profile","message":str(exc)}); return
            _audit("context_profile.save", "success", principal, "context_profile", saved.get("id"))
            self._json(200,{"profile":saved}); return
        if not self._require_write_access():
            return

        if self.path.startswith(f"{CAPTURES_PATH}/") and self.path.endswith("/analyze"):
            self._post_reanalyze(); return
        if self.path == ANALYSIS_PATH:
            self._post_detection_analysis(); return
        if self.path == DISCOVERY_PATH:
            self._post_discovery(); return
        if self.path == DISCOVERY_LOCAL_PATH:
            self._post_discovery_local(); return
        if self.path == LOCAL_PICK_PATH:
            self._post_local_pick(); return
        if self.path == LOCAL_REPORT_PATH:
            self._post_local_report(); return
        if self.path == PCAP_PATH:
            self._post_pcap(); return

        self._json(404, {"error": "not_found"})

    # ---- job-starting endpoints -------------------------------------------------------------------------
    # Each one reserves a pool slot first, streams the upload into a private directory, and releases the
    # slot and deletes the directory on every path that does not hand the job to the pool.

    def _post_reanalyze(self) -> None:
        principal = self._current_principal()
        capture_id = self.path[len(CAPTURES_PATH):].strip("/").removesuffix("/analyze").strip("/")
        if principal is None or not principal.authenticated or _CAPTURE_STORE is None:
            self._json(503, {"error": "capture_store_unavailable"}); return
        if not self._saved_report_capacity_ok():
            return
        owner = principal.user_id
        if not self._reserve_job_slot(owner):
            return
        slot_held, handed_off, job_id = True, False, None
        job_dir: Path | None = None
        try:
            path = _CAPTURE_STORE.path_for_owner(owner, capture_id)
            meta = _CAPTURE_STORE.get(owner, capture_id)
            if path is None or meta is None:
                self._json(404, {"error": "capture_not_found", "message": "Retained capture was not found."}); return
            try:
                payload = self._read_json(); profile = payload.get("profile") if isinstance(payload, dict) else None
                if not isinstance(profile, dict): raise ValueError("Analysis Context profile is required")
            except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                self._json(400, {"error": "invalid_request", "message": _public_error(exc, "The request was not valid.")}); return
            job_dir = Path(tempfile.mkdtemp(prefix=JOB_DIR_PREFIX))
            suffix = ".pcapng" if str(meta["filename"]).lower().endswith(".pcapng") else ".pcap"
            temp_path = job_dir / f"upload{suffix}"
            link_or_copy(path, temp_path)  # a hard link when possible: a retained capture can be gigabytes
            job_id = uuid.uuid4().hex
            with _ANALYSIS_LOCK:
                _ANALYSIS_JOBS[job_id] = {"ownerId": owner, "jobId": job_id, "status":"queued", "stage":"queued", "progress":0, "message":"Retained PCAP analysis queued.", "detail":meta["filename"], "elapsedSeconds":0, "createdAt":time.time(), "updatedAt":time.time()}
            _JOB_POOL.submit(_run_analysis_job, (job_id,temp_path,str(meta["filename"]),profile,None,None,owner,principal.username,capture_id), owner=owner, reserved=True)
            handed_off, slot_held = True, False
            _audit("capture.reanalyze", "success", principal, "capture", capture_id, {"jobId": job_id})
            self._json(202, {"jobId":job_id,"status":"queued","statusUrl":f"{PCAP_PATH}/{job_id}","captureId":capture_id})
        finally:
            if slot_held:
                _JOB_POOL.release(owner)
            if not handed_off:
                if job_id is not None:
                    with _ANALYSIS_LOCK:
                        _ANALYSIS_JOBS.pop(job_id, None)
                if job_dir is not None:
                    shutil.rmtree(job_dir, ignore_errors=True)

    def _post_detection_analysis(self) -> None:
        # Runs on the request thread, so it is bounded by its own small concurrency limit.
        if not _INLINE_ANALYSES.acquire(blocking=False):
            self._busy(JobQueueFull("eleVADR is busy running other analyses. Try again in a few minutes.", "server_busy"))
            return
        try:
            try:
                request = self._read_json()
            except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                self._json(400, {"error": "invalid_json", "message": _public_error(exc, "The request body was not valid JSON.")})
                return
            response = analyze_detection_request(request)
            status = 200 if response.get("status") in {"completed", "partial"} else 400
            self._json(status, response)
        finally:
            _INLINE_ANALYSES.release()

    def _get_local_files(self) -> None:
        """List the folders and captures on this computer (only when the backend listens on this computer only)."""
        if not _LOCAL_FILES_ENABLED:
            self._json(404, {"error": "local_files_disabled", "message": "Opening a capture from this computer is not enabled."}); return
        if not self._require_write_access():
            return
        requested = (parse_qs(getattr(self, "_query", "")).get("path") or [""])[0]
        try:
            if not requested:
                self._json(200, {"enabled": True, "scope": _local_files_scope(), "nativeDialog": _native_dialog_usable(), "path": None, "parent": None,
                                 "roots": list_roots(_LOCAL_FILES_FOLDERS), "entries": []}); return
            listing = list_directory(requested, _LOCAL_FILES_FOLDERS)
        except LocalFileError as exc:
            self._json(400, {"error": exc.code, "message": str(exc)}); return
        self._json(200, {"enabled": True, "scope": _local_files_scope(), "roots": [], **listing})

    def _post_local_pick(self) -> None:
        """Show the system's own "Open file" dialog on this computer and answer with the file chosen (or that none was)."""
        if not _LOCAL_FILES_ENABLED:
            self._json(404, {"error": "local_files_disabled", "message": "Opening a capture from this computer is not enabled."}); return
        if not _native_dialog_usable():
            self._json(501, {"error": "native_dialog_unavailable", "message": "This computer cannot show a file dialog from eleVADR; use the folder browser instead."}); return
        try:
            payload = self._read_json()
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
            payload = {}
        reports_only = isinstance(payload, dict) and payload.get("reportsOnly") is True
        try:
            chosen_path = native_dialog.pick_capture_file(reports_only=reports_only)
        except native_dialog.NativeDialogBusy as exc:
            self._json(409, {"error": "native_dialog_busy", "message": str(exc)}); return
        except native_dialog.NativeDialogUnavailable as exc:
            logger.warning("Native file dialog failed: %s", exc)
            self._json(501, {"error": "native_dialog_unavailable", "message": str(exc)}); return
        if chosen_path is None:
            self._json(200, {"cancelled": True}); return
        kind = kind_of(chosen_path)
        try:
            if kind == "report":
                chosen = validate_report_file(chosen_path)
            elif kind == "capture" and not reports_only:
                chosen = validate_capture(chosen_path)
            elif kind == "capture":
                raise LocalFileError("capture_in_progress", "A capture is being processed. Choose a saved report (.json) now, or open the capture when it has finished.")
            else:
                raise LocalFileError("unsupported_file", "Choose a packet capture (.pcap or .pcapng) or a saved report (.json).")
        except LocalFileError as exc:
            self._json(400, {"error": exc.code, "message": str(exc)}); return
        self._json(200, {"kind": kind, "path": str(chosen.path), "filename": chosen.filename, "sizeBytes": chosen.size_bytes})

    def _post_local_report(self) -> None:
        """Send a saved report from this computer to the browser, which opens it as if it had been uploaded."""
        if not _LOCAL_FILES_ENABLED:
            self._json(404, {"error": "local_files_disabled", "message": "Opening a file from this computer is not enabled."}); return
        principal = self._current_principal()
        try:
            payload = self._read_json()
            chosen = validate_report_file(payload.get("path") if isinstance(payload, dict) else None, _LOCAL_FILES_FOLDERS)
            raw = chosen.path.read_bytes()
        except LocalFileError as exc:
            self._json(400, {"error": exc.code, "message": str(exc)}); return
        except OSError:
            self._json(400, {"error": "unreadable", "message": "That file cannot be read."}); return
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            self._json(400, {"error": "invalid_request", "message": _public_error(exc, "The request was not valid.")}); return
        _audit("report.open_local", "success", principal if principal and principal.authenticated else None, "file", None,
               {"filename": chosen.filename, "path": str(chosen.path)[:512], "sizeBytes": chosen.size_bytes})
        self._send_json_bytes(200, raw)

    def _post_discovery_local(self) -> None:
        """Start context discovery on a capture that is already on this computer, without uploading it."""
        if not _LOCAL_FILES_ENABLED:
            self._json(404, {"error": "local_files_disabled", "message": "Opening a capture from this computer is not enabled."}); return
        principal = self._current_principal()
        authed = bool(principal and principal.authenticated)
        owner = principal.user_id if authed else None
        try:
            payload = self._read_json()
            chosen = validate_capture(payload.get("path") if isinstance(payload, dict) else None, _LOCAL_FILES_FOLDERS)
        except LocalFileError as exc:
            self._json(400, {"error": exc.code, "message": str(exc)}); return
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            self._json(400, {"error": "invalid_request", "message": _public_error(exc, "The request was not valid.")}); return
        if not self._reserve_job_slot(owner):
            return
        slot_held = True
        job_dir = Path(tempfile.mkdtemp(prefix=JOB_DIR_PREFIX))
        try:
            filename = _sanitize_upload_filename(chosen.filename, "capture.pcap")
            job_id = uuid.uuid4().hex
            self._register_discovery_job(job_id, owner, filename, "Preparing the capture from this computer…")
            _JOB_POOL.submit(
                _run_local_discovery_job,
                (job_id, chosen.path, job_dir, filename, owner, principal.username if authed else None),
                owner=owner, reserved=True,
            )
            slot_held = False
            _audit("pcap.discovery.start", "success", principal if authed else None, "job", job_id,
                   {"filename": filename, "source": "local-file", "path": str(chosen.path)[:512], "sizeBytes": chosen.size_bytes})
            self._json(202, {"jobId": job_id, "status": "queued", "statusUrl": f"{DISCOVERY_PATH}/{job_id}", "sourceFilename": filename, "sizeBytes": chosen.size_bytes})
        except Exception:  # request boundary: report a structured 500 instead of dropping the connection
            logger.exception("Local-file context discovery request failed")
            shutil.rmtree(job_dir, ignore_errors=True)
            self._json(500, {"error": "context_discovery_failed", "message": GENERIC_FAILURE})
        finally:
            if slot_held:
                _JOB_POOL.release(owner)

    def _register_discovery_job(self, job_id: str, owner: str | None, filename: str, message: str) -> None:
        with _DISCOVERY_LOCK:
            _DISCOVERY_JOBS[job_id] = {
                "ownerId": owner,
                "jobId": job_id,
                "status": "queued",
                "stage": "queued",
                "progress": 0,
                "message": message,
                "detail": filename,
                "sourceFilename": filename,
                "elapsedSeconds": 0,
                "createdAt": time.time(),
                "updatedAt": time.time(),
            }

    def _post_discovery(self) -> None:
        principal = self._current_principal()
        authed = bool(principal and principal.authenticated)
        owner = principal.user_id if authed else None
        if not self._reserve_job_slot(owner):
            return
        slot_held, handed_off, job_id = True, False, None
        self._job_dir = job_dir = Path(tempfile.mkdtemp(prefix=JOB_DIR_PREFIX))
        try:
            temp_path, filename = self._multipart_file()
            job_id = uuid.uuid4().hex
            self._register_discovery_job(job_id, owner, filename, "Context discovery queued.")
            _JOB_POOL.submit(
                _run_discovery_job,
                (job_id, temp_path, filename, owner, principal.username if authed else None),
                owner=owner, reserved=True,
            )
            handed_off, slot_held = True, False
            _audit("pcap.discovery.start", "success", principal if authed else None, "job", job_id, {"filename": filename})
            self._json(202, {"jobId": job_id, "status": "queued", "statusUrl": f"{DISCOVERY_PATH}/{job_id}"})
        except (ValueError, json.JSONDecodeError) as exc:
            self._json(400, {"error": "invalid_request", "message": _public_error(exc, "The upload was not valid.")})
        except Exception:  # request boundary: report a structured 500 instead of dropping the connection
            logger.exception("Context discovery request failed")
            self._json(500, {"error": "context_discovery_failed", "message": GENERIC_FAILURE})
        finally:
            if slot_held:
                _JOB_POOL.release(owner)
            if not handed_off:
                if job_id is not None:
                    with _DISCOVERY_LOCK:
                        _DISCOVERY_JOBS.pop(job_id, None)
                shutil.rmtree(job_dir, ignore_errors=True)

    def _post_pcap(self) -> None:
        principal = self._current_principal()
        authed = bool(principal and principal.authenticated)
        owner = principal.user_id if authed else None
        owner_username = principal.username if authed else None
        if not self._reserve_job_slot(owner):
            return
        slot_held, handed_off, submitted, job_id = True, False, False, None
        self._job_dir = job_dir = Path(tempfile.mkdtemp(prefix=JOB_DIR_PREFIX))
        try:
            temp_path, filename, profile, evidence_token, evidence_pcap_sha256, capture_id = self._multipart()
            if not self._saved_report_capacity_ok():
                return
            if evidence_token:
                snapshot = _evidence_snapshot(evidence_token, owner_id=owner)
                if snapshot is None:
                    self._json(410, {"error": "evidence_expired", "message": "Retained Zeek evidence is unavailable. Re-open the PCAP to extract evidence again."})
                    return
                filename = _sanitize_upload_filename(filename if filename != "capture.pcap" else str(snapshot.get("filename", filename)), filename)
                try:
                    _acquire_evidence(
                        evidence_token,
                        expected_filename=filename,
                        expected_pcap_sha256=evidence_pcap_sha256,
                        owner_id=owner,
                    )
                except EvidenceExpired as exc:
                    self._json(410, {"error": "evidence_expired", "message": str(exc)})
                    return
                except EvidenceBindingMismatch as exc:
                    self._json(409, {"error": "evidence_mismatch", "message": str(exc)})
                    return
                except EvidenceRuntimeMismatch as exc:
                    self._json(409, {"error": "evidence_runtime_mismatch", "message": str(exc)})
                    return
                else:
                    _release_evidence(evidence_token)
                temp_path = None  # evidence reuse needs no upload
            else:
                if temp_path is None:
                    raise ValueError("Missing PCAP upload or retained Zeek evidence token")
                if _CAPTURE_STORE is not None and authed:
                    try:
                        capture_id = _CAPTURE_STORE.save_file(owner, owner_username, filename, temp_path).get("captureId")
                    except StorageQuotaExceeded as exc:
                        self._json(413, {"error": "storage_quota_exceeded", "message": str(exc)})
                        return
            # A client-supplied captureId must belong to this account before any job exists.
            if capture_id and _CAPTURE_STORE is not None and authed and _CAPTURE_STORE.get(owner, capture_id) is None:
                self._json(404, {"error": "capture_not_found", "message": "Retained capture was not found."})
                return
            job_id = uuid.uuid4().hex
            with _ANALYSIS_LOCK:
                _ANALYSIS_JOBS[job_id] = {
                    "ownerId": owner,
                    "jobId": job_id,
                    "status": "queued",
                    "stage": "queued",
                    "progress": 0,
                    "message": "Analysis queued using retained Zeek evidence." if evidence_token else "PCAP analysis queued.",
                    "detail": filename,
                    "elapsedSeconds": 0,
                    "createdAt": time.time(),
                    "updatedAt": time.time(),
                }
            _JOB_POOL.submit(
                _run_analysis_job,
                (job_id, temp_path, filename, profile, evidence_token, evidence_pcap_sha256, owner, owner_username, capture_id),
                owner=owner, reserved=True,
            )
            submitted, slot_held = True, False
            handed_off = temp_path is not None  # the job now owns (and deletes) the upload directory
            _audit("pcap.analysis.start", "success", principal if authed else None, "job", job_id, {"filename": filename, "evidenceReused": bool(evidence_token)})
            self._json(202, {"jobId": job_id, "status": "queued", "statusUrl": f"{PCAP_PATH}/{job_id}", "zeekEvidenceReused": bool(evidence_token)})
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            self._json(400, {"error": "invalid_request", "message": _public_error(exc, "The upload was not valid.")})
        except RuntimeError as exc:  # e.g. no Zeek runtime is available to validate retained evidence
            logger.warning("PCAP analysis request could not start: %s", exc)
            self._json(503, {"error": "zeek_unavailable", "message": _public_error(exc)})
        except Exception:  # request boundary: report a structured 500 instead of dropping the connection
            logger.exception("PCAP analysis request failed")
            self._json(500, {"error": "pcap_analysis_failed", "message": GENERIC_FAILURE})
        finally:
            if slot_held:
                _JOB_POOL.release(owner)
            if job_id is not None and not submitted:
                with _ANALYSIS_LOCK:
                    _ANALYSIS_JOBS.pop(job_id, None)
            if not handed_off:
                shutil.rmtree(job_dir, ignore_errors=True)

    def log_message(self, format: str, *args: object) -> None:
        return


MAX_CONNECTIONS = 64


class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer with a ceiling on simultaneously open connections.

    The stock server starts a thread for every connection, so a few thousand idle sockets exhaust memory
    long before any request is validated. Over the ceiling a connection is refused with 503.
    """

    daemon_threads = True

    def __init__(self, *args: Any, max_connections: int = MAX_CONNECTIONS, **kwargs: Any) -> None:
        self._connection_slots = threading.BoundedSemaphore(max(1, max_connections))
        super().__init__(*args, **kwargs)

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._connection_slots.acquire(blocking=False):
            try:
                request.sendall(b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\nRetry-After: 5\r\n\r\n")
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._connection_slots.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._connection_slots.release()


MIN_PYTHON = (3, 12)


def _python_version_error(version_info: tuple[int, ...] | Any = None) -> str | None:
    """Return a startup error message when Python is too old, else None."""
    current = tuple((version_info if version_info is not None else sys.version_info)[:2])
    if current < MIN_PYTHON:
        return (
            f"eleVADR requires Python {MIN_PYTHON[0]}.{MIN_PYTHON[1]} or newer "
            f"(found {current[0]}.{current[1]})."
        )
    return None


def _is_loopback_host(host: str) -> bool:
    if host.strip().lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip().strip("[]")).is_loopback
    except ValueError:
        return False


def main() -> int:
    global _AUTH_SERVICE, _REPORT_STORE, _CAPTURE_STORE, _AUDIT_STORE, _CONTEXT_PROFILE_STORE, _TOPOLOGY_QUERY_STORE, _TOPOLOGY_COMPARISON_STORE
    parser = argparse.ArgumentParser(description="Run isolated eleVADR analysis reference server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument(
        "--allow-non-loopback",
        action="store_true",
        help="Permit binding to a non-loopback address. The server uses plain HTTP; only do this on a trusted network.",
    )
    parser.add_argument("--tls-cert", help="PEM certificate (chain) file; with --tls-key serves HTTPS instead of plain HTTP.")
    parser.add_argument("--tls-key", help="PEM private key file for --tls-cert.")
    args = parser.parse_args()
    if bool(args.tls_cert) != bool(args.tls_key):
        print("ERROR: --tls-cert and --tls-key must be given together.")
        return 2
    version_error = _python_version_error()
    if version_error:
        print(f"ERROR: {version_error}")
        return 2
    global _LOCAL_FILES_ENABLED, _LOCAL_FILES_FOLDERS, _BOUND_TO_LOOPBACK
    _BOUND_TO_LOOPBACK = _is_loopback_host(args.host)
    try:
        _LOCAL_FILES_FOLDERS = parse_allowed_folders(os.environ.get("ELEVADR_LOCAL_FILES_FOLDERS"))
    except ValueError as exc:
        print(f"ERROR: {exc}")
        return 2
    _LOCAL_FILES_ENABLED = local_files_enabled(os.environ.get("ELEVADR_LOCAL_FILES"), _is_loopback_host(args.host), _LOCAL_FILES_FOLDERS)
    if not _is_loopback_host(args.host):
        if not args.allow_non_loopback:
            print(
                f"ERROR: refusing to bind to non-loopback address {args.host!r}. "
                "This server uses plain HTTP and is intended for localhost only. "
                "Pass --allow-non-loopback to override."
            )
            return 2
        if args.tls_cert:
            print(f"WARNING: listening on non-loopback address {args.host} over HTTPS.")
        else:
            print(
                f"WARNING: listening on non-loopback address {args.host} over plain HTTP: bearer tokens and "
                "PCAPs are readable on the network. Use --tls-cert/--tls-key."
            )
    from backend.auth.local_runtime import sync_warnings

    for line in sync_warnings():
        print(f"WARNING: {line}")
    allowed_hosts = _configure_allowed_hosts(args.host, os.environ.get("ELEVADR_ALLOWED_HOSTS", ""))
    print(f"Accepted Host headers: {', '.join(sorted(allowed_hosts))} (plus any 127.x address)")
    try:
        _context_type, modules, module_file = ensure_detector_package()
    except ImportError as exc:
        print(f"ERROR: detector package startup check failed: {exc}")
        return 2
    print(f"Detector package: {module_file}")
    print(f"Detector modules: {len(modules)}")
    from backend.runtime.zeek_runtime import describe_zeek_runtime
    print(f"Zeek runtime: {describe_zeek_runtime()}")
    from backend.auth.runtime import build_auth_service
    try:
        _AUTH_SERVICE = build_auth_service()
    except (RuntimeError, ValueError) as exc:
        print(f"ERROR: authentication startup failed: {exc}")
        return 3
    print(f"Authentication: {'enabled (MongoDB + JWT)' if _AUTH_SERVICE.config.enabled else 'disabled (anonymous mode)'}")
    if not _AUTH_SERVICE.config.enabled:
        print(_ANONYMOUS_MODE_WARNING)
    if _AUTH_SERVICE.config.enabled:
        from backend.auth.report_store import MongoReportStore
        from backend.auth.capture_store import MongoCaptureStore
        from backend.auth.audit_store import MongoAuditStore
        from backend.auth.context_profile_store import MongoContextProfileStore
        from backend.auth.topology_query_store import MongoTopologyQueryStore
        from backend.auth.topology_comparison_store import MongoTopologyComparisonStore
        try:
            _REPORT_STORE = MongoReportStore(_AUTH_SERVICE.config); _REPORT_STORE.connect()
            _CAPTURE_STORE = MongoCaptureStore(_AUTH_SERVICE.config); _CAPTURE_STORE.connect()
            _AUDIT_STORE = MongoAuditStore(_AUTH_SERVICE.config); _AUDIT_STORE.connect()
            _CONTEXT_PROFILE_STORE = MongoContextProfileStore(_AUTH_SERVICE.config); _CONTEXT_PROFILE_STORE.connect()
            _TOPOLOGY_QUERY_STORE = MongoTopologyQueryStore(_AUTH_SERVICE.config); _TOPOLOGY_QUERY_STORE.connect()
            _TOPOLOGY_COMPARISON_STORE = MongoTopologyComparisonStore(_AUTH_SERVICE.config); _TOPOLOGY_COMPARISON_STORE.connect()
        except (RuntimeError, ValueError) as exc:
            print(f"ERROR: platform persistence startup failed: {exc}")
            if _REPORT_STORE is not None: _REPORT_STORE.close()
            _AUTH_SERVICE.close()
            return 4
        print(f"Report persistence: enabled ({_REPORT_STORE.root})")
        cleanup=_CAPTURE_STORE.cleanup_expired()
        print(f"PCAP retention: enabled ({_CAPTURE_STORE.root})")
        print(f"Storage policy: retention={_AUTH_SERVICE.config.pcap_retention_days or 'disabled'} day(s), per-user limit={_AUTH_SERVICE.config.pcap_storage_limit_bytes or 'unlimited'} bytes; expired cleanup={cleanup['expiredCaptures']}")
        print("Audit history: enabled (180-day MongoDB retention)")
        print("Analysis Context profiles: authenticated MongoDB persistence enabled")
    _cleanup_restart_orphans()
    server = BoundedThreadingHTTPServer((args.host, args.port), Handler)
    scheme = "http"
    if args.tls_cert:
        import ssl

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(args.tls_cert, args.tls_key)
        # Handshake in the per-request thread, not the accept loop, so one stalled client cannot block accepts.
        server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
        scheme = "https"
    print(f"Analysis API: {scheme}://{args.host}:{args.port}{ANALYSIS_PATH}")
    print(f"PCAP API:     {scheme}://{args.host}:{args.port}{PCAP_PATH}")
    print(f"Context API:  {scheme}://{args.host}:{args.port}{DISCOVERY_PATH}")
    if _LOCAL_FILES_ENABLED:
        if _LOCAL_FILES_FOLDERS:
            print("Open from folders: " + "; ".join(str(folder) for folder in _LOCAL_FILES_FOLDERS))
            for folder in _LOCAL_FILES_FOLDERS:
                if not folder.is_dir():
                    print(f"WARNING: allowed folder {folder} does not exist yet or is not a folder.")
        else:
            print("Open from folders: any folder on this computer (backend listens on this computer only)")
            if not _BOUND_TO_LOOPBACK:
                print("Native file dialog: not used (the backend is not local)")
            else:
                print(f"Native file dialog: {native_dialog.describe()}")
    else:
        print("Open from folders: off")
    print(f"Auth API:     {scheme}://{args.host}:{args.port}/auth/*")
    print("Context discovery progress: job polling enabled")
    print("PCAP analysis progress:     job polling enabled")
    try:
        server.serve_forever()
    finally:
        if _TOPOLOGY_COMPARISON_STORE is not None:
            _TOPOLOGY_COMPARISON_STORE.close()
        if _TOPOLOGY_QUERY_STORE is not None:
            _TOPOLOGY_QUERY_STORE.close()
        if _CONTEXT_PROFILE_STORE is not None:
            _CONTEXT_PROFILE_STORE.close()
        if _AUDIT_STORE is not None:
            _AUDIT_STORE.close()
        if _CAPTURE_STORE is not None:
            _CAPTURE_STORE.close()
        if _REPORT_STORE is not None:
            _REPORT_STORE.close()
        if _AUTH_SERVICE is not None:
            _AUTH_SERVICE.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
