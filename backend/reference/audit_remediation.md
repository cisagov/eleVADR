# Backend audit remediation

Changes made in response to the backend audit (all findings except the deliberate inclusion of local secrets
in the shared archive).

| Finding | Change |
| --- | --- |
| M-1 shared temp mounted into Zeek | Each upload lives in its own `elevadr-job-*` directory; the Docker runtime never mounts the shared temp directory (it stages a single hard link/copy if it is handed a file there). Stale job directories are removed at startup. |
| M-2 leaked jobs / temp files | A client-supplied `captureId` is validated before any job is registered; every exit path releases the pool slot, drops the registry entry and deletes the job directory. |
| M-3 concurrent uploads | `JobPool.reserve()` claims a slot atomically before the body is read. Uploads are streamed to disk by `integration/multipart_stream.py` (no whole-body buffering); captures are retained with `save_file`, not from memory. |
| M-4 inline analysis | `/api/v1/detection-analysis` is limited by `ELEVADR_MAX_INLINE_ANALYSES` (default 2); extra callers get 429. |
| M-5 capture handling | A retained capture is only written once a slot is reserved. Quota refusal is 413 (`storage_quota_exceeded`); during discovery it no longer fails the job (`captureNotRetained` is returned instead). |
| M-6 unhandled errors | One error boundary per request: bad input is 400, anything unexpected is a generic 500 and is logged. Routing uses the bare path (query strings are not part of ids). Roles must be text. |
| M-7 lockout | An address is throttled after 8 failures; an account only after 30 failures summed across addresses, so one caller cannot lock the administrator out. Password changes are throttled per account. |
| L-1 audit | `access.denied` (403s), upload/discovery starts, capture download, profile and topology saves/deletes, failed password changes. 401s are deliberately not recorded (unauthenticated noise). |
| L-2 error text | Clients get first-line messages from our own errors with paths removed; other exceptions become a generic message. Full detail goes to the server log. |
| L-3 notes | Notes must be text maps (one level of overrides); read-modify-write is serialised. |
| L-4 races | One lock around "check cap, then write" for reports, profiles and topology items; administrator changes are serialised. |
| L-5 Zeek output | `ELEVADR_ZEEK_MAX_LOG_MB` (default 2048) stops Zeek when its logs grow too large. The native (non-Docker) runtime is still not sandboxed. |
| L-6 credentials | The whole of every finding (not only `flows` and provenance) is passed through central redaction; the evidence cache directory is owner-only. |
| L-7 Windows ACLs | `backend/fs_permissions.py` applies owner-only ACLs with `icacls` to the env file, storage root, backups folder and evidence cache. Data at rest is still not encrypted: use BitLocker. |
| L-8 TLS | `--tls-cert` / `--tls-key` serve HTTPS (TLS 1.2+). |
| L-9 dependencies | `cryptography>=44.0.1,<46` (lock: 44.0.3); passwords are limited to 1024 characters. Regenerate the lock with `freeze_platform_requirements.py` on a machine that can run the suite. |
