# Operator Guide

This guide covers the supported local Windows workflow for the current eleVADR platform: first-run setup, authenticated PCAP analysis, saved reports and retained captures, user administration, storage, audit history, backup/restore, and health checks.

## 1. Prerequisites and first run

Install the supported prerequisites before extracting the eleVADR package:

- Python 3.12 or newer.
- Node.js 22.22.3 or newer in the Node 22 line, with npm.
- Docker Desktop with the Docker engine running.

From the repository/package root, run:

```powershell
.\first_run_elevadr.bat
```

The helper checks the deployment package and prerequisites, installs the platform Python requirements and locked frontend dependencies, starts the localhost-only MongoDB runtime, creates the first administrator when no users exist, enables authentication, and reruns deployment preflight. It is safe to run again on an initialized installation; existing users are detected and first-admin bootstrap is skipped.

Validate an initialized workstation with:

```powershell
.\validate_clean_install.bat
```

## 2. Start and sign in

Start the application with:

```powershell
.\start_elevadr.bat
```

The launcher starts the local backend on `127.0.0.1:8765` and the Vite frontend on `127.0.0.1:5173`. The backend loads `.elevadr-platform.env`, reports the Zeek runtime, and reports whether authentication, report persistence, and PCAP retention are enabled.

Open `http://127.0.0.1:5173/` and sign in with an eleVADR account.

Do not commit or share `.elevadr-platform.env`. It contains local MongoDB credentials and the JWT signing secret.

## 3. Roles

The backend enforces the role boundary; hiding a frontend control is not the security boundary.

| Capability | Admin | Analyst | Read Only |
| --- | :---: | :---: | :---: |
| View/open own saved reports | Yes | Yes | Yes |
| View retained PCAP metadata | Yes | Yes | Yes |
| Upload/analyze PCAP | Yes | Yes | No |
| Re-analyze retained PCAP | Yes | Yes | No |
| Change Analysis Context/modules | Yes | Yes | No |
| Rename/delete own reports | Yes | Yes | No |
| Delete retained PCAP | Yes | Yes | No |
| Change own password | Yes | Yes | Yes |
| Manage users/roles | Yes | No | No |

New accounts and password changes require passwords of at least 12 characters. Existing accounts created under the older minimum remain able to authenticate until their password is changed.

## 4. Analyze a PCAP

Use the Dashboard/PCAP workflow to choose a packet capture. eleVADR performs context discovery, lets the analyst review Detection Context and module choices, and then runs the analysis. Zeek evidence from discovery is reused for the analysis path rather than deliberately rerunning Zeek for the same evidence lifecycle.

A completed authenticated analysis produces an immutable report and associates it with the retained capture when applicable.

The default PCAP upload ceiling is 256 MiB. Operators can change it with `ELEVADR_MAX_PCAP_UPLOAD_MB` in `.elevadr-platform.env` when a site requires a different bound.

## 5. Detection Context profiles

Detection Context profiles preserve reusable analyst configuration separately from immutable report snapshots.

Authenticated profiles are owner-scoped and persisted with the user's platform data. Existing browser-local profiles are migrated when appropriate. Saving, applying, or deleting a profile does not rewrite the Detection Context snapshot already embedded in a completed report.

Read-only users can view/apply permitted profile data but cannot perform protected profile mutations.

## 6. Saved reports

The Reports workspace lists the signed-in user's persisted reports. Operators can search, sort, open, rename, and (when their role permits) delete reports.

Report JSON is stored under:

```text
storage/users/<user-id>/reports/
```

MongoDB stores the owner-scoped metadata/index. Cross-user object access is not disclosed.

Deleting or expiring a retained PCAP does not delete its saved reports.

## 7. Retained PCAPs, history, and comparison

Retained captures are stored under:

```text
storage/users/<user-id>/pcaps/
```

Identical captures are deduplicated per user by SHA-256. The PCAP workspace can re-analyze a retained capture without another browser upload.

Analysis History groups reports associated with a retained capture. When two reports from the same history are selected, Report Comparison can show new/resolved/changed findings, severity/confidence transitions, Analysis Context differences, module configuration changes, inventory differences, and relevant runtime metadata without modifying either source report.

## 8. Dashboard and activity

The signed-in workspace is organized around Dashboard, Reports, PCAPs, Activity/Audit, Storage, and Account/Users views.

Audit history records security and platform actions using bounded, sanitized metadata. Password-, token-, secret-, authorization-, credential-, and raw-PCAP-like fields are redacted. Normal users see their own recent activity; administrators can access the broader audit view.

Audit events are retained in MongoDB according to the platform's audit retention policy.

## 9. Storage and retention

The Storage view reports retained-PCAP and saved-report usage. Administrators can inspect per-user storage and run cleanup operations.

Important settings include:

```text
ELEVADR_PCAP_RETENTION_DAYS=0
ELEVADR_PCAP_STORAGE_LIMIT_GB=0
```

A value of `0` disables automatic expiry or quota enforcement respectively. Expiring or deleting a PCAP never deletes its saved reports. Orphan cleanup is constrained to retained-PCAP storage and does not remove report JSON.

Each account can hold a limited number of saved reports (1000), context profiles (100), topology queries (100) and topology comparisons (100); when a user is at the report limit, a new analysis is refused before it starts. The limits are adjustable with `ELEVADR_MAX_SAVED_REPORTS`, `ELEVADR_MAX_CONTEXT_PROFILES`, `ELEVADR_MAX_TOPOLOGY_QUERIES` and `ELEVADR_MAX_TOPOLOGY_COMPARISONS` (`0` removes a limit); see the storage reference for details.

## 10. User administration

Administrators can create users, assign Admin/Analyst/Read Only roles, and enable or disable accounts. Administrators cannot disable their own currently authenticated account through the normal administration path.

Password changes invalidate existing sessions for that account. Disabled accounts and role changes are resolved against MongoDB rather than trusting an old JWT until expiration.

Login failures are throttled with bounded per-account/per-client windows; eleVADR does not use permanent automatic account lockout.

## 11. Backup and restore

Create a platform backup with:

```powershell
.\backup_elevadr.bat
```

Backups include MongoDB platform documents and `storage/users/` so metadata and retained files move together. JWT/MongoDB secrets, browser sessions, Docker internals, and temporary analysis files are excluded.

Backups contain every user's retained PCAPs, reports, audit history and password hashes, so they are **encrypted by default**: set `ELEVADR_BACKUP_PASSPHRASE` (at least 12 characters) in the process/environment used for backup, otherwise `backup_elevadr.bat` stops with an explanatory error. Encrypted backups use authenticated, chunked AES-GCM encryption, so tampering or truncation is detected, and they require the same passphrase for validation and restore. Keep the passphrase somewhere other than the backup itself; without it the archive cannot be recovered.

For example, in the PowerShell window you use for backups:

```powershell
$env:ELEVADR_BACKUP_PASSPHRASE = "a long passphrase you will not lose"
.\backup_elevadr.bat
```

To write a plain archive anyway, run `.\backup_elevadr.bat --allow-unencrypted`. A plain archive is only integrity-checked, not authenticated, so restoring one needs `--allow-unencrypted` as well: `.\restore_elevadr.bat <backup-file> --yes --allow-unencrypted`. Archives are written to `backups\` (override with `ELEVADR_BACKUP_ROOT`), which is excluded from git.

Keep the project out of cloud-synced folders such as OneDrive, Dropbox or Google Drive. `.elevadr-platform.env` (database and signing secrets), `storage\` (retained PCAPs and saved reports) and `backups\` would otherwise be copied to the cloud. eleVADR warns at startup and in the deployment preflight when it finds this. If you cannot move the whole project, point `ELEVADR_STORAGE_ROOT` and `ELEVADR_BACKUP_ROOT` at unsynced folders; the secrets file always stays in the project folder. Backups follow `ELEVADR_STORAGE_ROOT`.

Validate a backup without changing local state:

```powershell
.\validate_elevadr_backup.bat <backup-file>
```

Before restore, stop the eleVADR backend so users cannot mutate platform state, but leave MongoDB running. Restore is destructive and requires explicit acknowledgement:

```powershell
.\restore_elevadr.bat <backup-file> --yes
```

After restore, restart eleVADR and run the platform regression gate.

## 12. Health and regression checks

For a quick platform/security check:

```powershell
.\run_platform_regression_tests.bat
```

For the complete detector, PCAP, UI, compatibility, performance, and platform regression gate:

```powershell
.\run_regression_tests.bat
```

For deployment validation on an initialized workstation:

```powershell
.\validate_clean_install.bat
```

The backend also exposes a local health endpoint at `http://127.0.0.1:8765/health`. Without a sign-in token it only answers `{"status": "ok"}`; with a valid bearer token (or when authentication is disabled) it adds the detector count, contract versions and the Zeek runtime in use. To see the Zeek runtime without a token, run `python -m backend.runtime.zeek_runtime describe`.

## 13. Common troubleshooting

### MongoDB is unavailable

Run the database health helper and ensure Docker Desktop is running:

```powershell
.\check_elevadr_database.bat
```

If needed, start the local database with `start_elevadr_database.bat` or rerun `setup_elevadr_database.bat`. Do not use `docker compose down -v` unless the intent is to destroy the MongoDB volume.

### Authentication reports disabled or missing secrets

Confirm `.elevadr-platform.env` exists and restart through `start_elevadr.bat` so the backend environment loader reads it. Do not paste the JWT or MongoDB secrets into support logs.

### PCAP analysis cannot run

Confirm Docker is running and that the Zeek image/runtime reported by startup is available. JSON report viewing can still work when Zeek is unavailable, but PCAP discovery/analysis cannot.

When Zeek runs in Docker it is isolated because it parses untrusted capture files: no network, all Linux capabilities dropped except `DAC_OVERRIDE`, no privilege escalation, and limits of 4 GB memory, 2 CPUs and 512 processes (`ELEVADR_ZEEK_MEMORY`, `ELEVADR_ZEEK_CPUS`, `ELEVADR_ZEEK_PIDS`; `0` removes a limit). A run is stopped after one hour (`ELEVADR_ZEEK_TIMEOUT_SECONDS`, `0` disables it). If a very large capture fails with an out-of-memory or time-limit message, raise the matching setting. To check whether the isolation is the cause of a failure, set `ELEVADR_ZEEK_DOCKER_HARDENING=off` temporarily and retry; please report the failure rather than leaving it off. To guard against the image changing, run `python -m backend.runtime.zeek_runtime digest` and add the printed `ELEVADR_ZEEK_IMAGE_DIGEST=sha256:...` line to `.elevadr-platform.env`.

### "eleVADR is busy" or "You already have N analyses in progress"

PCAP analysis and context discovery run through a small pool so several large captures cannot exhaust the workstation. By default 2 jobs run at once, up to 8 more may wait, and one account may have 3 running or waiting; beyond that the request is refused with HTTP 429 and this message. Wait for a job to finish (or cancel one) and try again. A queued job shows as "queued" until a worker is free. The limits are `ELEVADR_JOB_WORKERS`, `ELEVADR_JOB_QUEUE` and `ELEVADR_MAX_JOBS_PER_USER` (`0` removes the per-user limit); more workers need more memory, since each running analysis holds its Zeek logs in memory. Signed-in users can see the pool state in the `jobs` section of `/health`.

### Browser reports `Failed to fetch`

Confirm the backend is running on port 8765 and the frontend on 5173. The default CORS allowlist permits the local frontend origins `http://127.0.0.1:5173` and `http://localhost:5173`; custom deployments must set `ELEVADR_CORS_ORIGINS` accordingly.

The backend also rejects, with HTTP 403, any request whose `Host` header is not a loopback name (`localhost`, `127.x.x.x`, `[::1]`) or an address listed in `ELEVADR_ALLOWED_HOSTS`, and any `POST`, `PATCH` or `DELETE` that carries an `Origin` outside the CORS allowlist. These checks stop other web sites from driving your local eleVADR through your browser. If you reach the backend by another name, for example after starting it with `--allow-non-loopback`, add that name to `ELEVADR_ALLOWED_HOSTS` (comma separated) and its web origin to `ELEVADR_CORS_ORIGINS`.

### A PCAP is rejected as too large

The default limit is 256 MiB. Adjust `ELEVADR_MAX_PCAP_UPLOAD_MB` deliberately rather than removing the bound.

### Backup validation fails

Do not restore the archive. A validation failure can indicate a missing/modified member, invalid manifest, unsafe path, wrong encryption passphrase, or corrupted BSON/storage payload. Create a new backup or investigate the failed archive first.

## 14. Security-sensitive configuration

The example platform configuration documents supported settings without real secrets. Common settings include:

```text
ELEVADR_AUTH_ENABLED=true
ELEVADR_JWT_EXPIRE_MINUTES=60
ELEVADR_CORS_ORIGINS=http://127.0.0.1:5173,http://localhost:5173
ELEVADR_MAX_PCAP_UPLOAD_MB=256
ELEVADR_PCAP_RETENTION_DAYS=0
ELEVADR_PCAP_STORAGE_LIMIT_GB=0
ELEVADR_BACKUP_PASSPHRASE=
```

Keep real secrets out of source control, release packages, screenshots, logs, and support transcripts.

## Filling in the Detection Context ##

Everything in the Detection Context is optional. You can run an analysis with it empty. Each item lets
specific detectors draw stronger conclusions, so fill in what you know and skip what does not apply to your
network.

- **Capture Scope** has three yes/no questions about what your capture point can see. Tick a box only if it is
  definitely true. An unticked box means "not stated": nothing is assumed.
- **Complete Context** lists the optional items you have not filled in yet. Each entry names the tab where you add it
  and has a button that opens that tab. Items that do not apply, such as Control Authorization when you run no
  control protocols, can be skipped. The percentage shows how many optional items you have filled in; it is not a
  grade or a readiness score.
- The Capture Scope tab and the second step of Complete Context ask the same three questions, and your answers are
  shared between them.
- **Finding gaps in a long Observed Communications table:** use the **Show** menu to list only communications with a
  missing port, protocol or service, an invalid value, or duplicates. Each choice shows its count. "Missing port" does
  not count ICMP and similar protocols, which have no ports. A row you edit stays listed even after the edit stops it
  matching, so you can finish typing; use **Refresh list** to drop the rows you have fixed. "Invalid port" lists ports that are present but outside
  1 to 65535, including 0. A port of 0 on ICMP is not an error: the Zeek scan leaves the port blank for ICMP. The table notes how many rows are shown and has a
  **Show all** button.
- **Invalid values** are listed at the top of Complete Context, and again in the dialog that appears when a save is
  refused. Each entry names the segment, asset or other item, shows the value you entered, and has a button that
  opens the tab where you fix it. Identical problems are grouped, so 30 segments with the same bad value appear as
  one line followed by the first few segments. A profile cannot be saved while any invalid value remains.

## Reviewing results ##

eleVADR is a screening aid. It processes one passive capture and reports what it observed and what the
selected detectors flagged. It does not produce a security score, and its output is not a verdict on your
security. You are expected to judge every result against what you expect on your network.

- **Enable any module you are even remotely concerned about.** Only the modules you select run. A module for a
  protocol your network does not use simply reports no relevant traffic.
- **Check the Review required panel first.** The Summary opens with it. It lists every OT/ICS protocol seen in the
  capture. If it shows one you did not expect, for example BACnet on a network you believe does not use it, find
  out which devices are producing that traffic before relying on any other result.
- **Treat findings as leads.** A finding means a detector saw something worth checking. It does not by itself
  mean something is wrong. Some findings need corroboration from other records, such as controller logs.
- **No findings is not an all-clear.** A passive capture shows only what crossed the sensor, during the capture
  window, at the capture point.
- **Unexpected activity is the signal that matters most.** Anything you did not expect, whether or not a detector
  flagged it, is a reason for additional review or a more thorough security evaluation.

## Reading detector coverage ##

eleVADR assumes you know which protocols and services your network uses and that you select the
detection modules that apply. A module that reports no findings has either looked at relevant traffic and
seen nothing, or seen no relevant traffic at all. The second case is normal when you selected a module for
something you do not run (for example, EtherNet/IP modules on a network with no EtherNet/IP). Each module
result in a PCAP-generated report carries a `coverage` block, and the report carries an
`arch_insights.coverage_summary`, so you can tell the two cases apart and check them against what you expect.

In the report, the Findings section ends with a **Detector Coverage** panel. It shows how many selected
modules saw relevant traffic and how many produced findings, and lists the selected modules that saw no
relevant traffic in this capture. Confirm that list matches what you expect: if it names a protocol you do use,
the capture point or the Zeek packages may be missing it. The Prioritized Evidence table marks findings that
describe the same underlying event across modules with a **Related** badge, and the **Group related findings**
option shows one row per underlying event. The module detail dialog shows each module's **Value rating**.

Per-module `coverage.status` is one of:

- `findings`: the module produced at least one finding.
- `no_findings`: every log the module requires had rows, and it found nothing.
- `insufficient_inputs`: a required log (or every log of a required one-of set) had no rows in this capture. This is expected for protocols you do not use; `coverage.inputs_missing` names the logs that were absent.

Modules that were not selected, or that are disabled by default (`kerberos_asrep_roastable_accounts`
and `smb_signing_disabled_ntlmv1`), are listed in the summary and have no `coverage` block.

The summary reports `sufficient_inputs_over_completed` (selected modules that saw relevant traffic) and
`fired_over_completed` (modules that produced findings) separately because they answer different questions.
Some modules declare no required logs; `coverage.inputs_declared` is `false` for those and they are listed in
`modules_without_declared_inputs`, because their "no findings" cannot be tied to an input.

`no_findings` means relevant logs were present, not that the behavior was absent. The summary's `not_assessed`
list states what is not yet checked: whether a present log held any traffic the check applies to, field-level
availability inside a log, and Detection Context policy dependencies.
