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
  1 to 65535, including 0. A port of 0 on ICMP is not an error: the Zeek scan leaves the port blank for ICMP, and a saved Context that still has ICMP rows with port 0 is cleaned up when it loads. The table notes how many rows are shown and has a
  **Show all** button.
- **Invalid values** are listed at the top of Complete Context, and again in the dialog that appears when a save is
  refused. Each entry names the segment, asset or other item, shows the value you entered, and has a button that
  opens the tab where you fix it. For communications, the button also applies the matching filter, so the table opens
  showing only the entries with that problem (for example only the invalid ports). Identical problems are grouped, so 30 segments with the same bad value appear as
  one line followed by the first few segments. A profile cannot be saved while any invalid value remains.

### Where Contexts are stored, and very large captures ###

Saved Contexts are kept in your browser's IndexedDB, which can hold far more than the roughly 5 MB that browser local
storage allows. A Context that carries tens of thousands of observed hosts is no longer a problem. The first time you
start a version with this storage, Contexts saved in local storage are moved across and the old copy is removed once the
move is confirmed. Contexts are saved in the background a moment after each change.

- **If IndexedDB is not available** (for example some private-browsing modes, or a browser policy that blocks it),
  eleVADR keeps using local storage as before. In that case the 5 MB limit applies and the behavior below applies too.
- **If a background save fails,** the choose-Context dialog says so. Your Contexts stay available until the page is closed,
  so export them or free disk space.
- **Local-storage limit.** When Contexts are in local storage and a capture does not fit, saving keeps what fits (OT
  devices first, then hosts with identified services, then the busiest; anything you added or edited is always kept) and
  the dialog says how many were kept. Analyze always runs with the complete Context in memory, and if the Context could not
  be saved at all a note says so afterwards. Edit still opens the Context as stored.
- **Discovery limits.** To keep discovery fast and results small, a capture's Context lists at most 10,000 hosts and 2,000
  subnets: OT devices first, then hosts with identified services, then the busiest. The report says how many were observed.
  Detectors read the capture itself, so analysis covers everything in it.
- **Freeing space.** Once saved Contexts grow large, the choose-Context dialog shows what each uses, with a **Remove
  observed data** button beside each large Context. It removes the observed segments, hosts, infrastructure and
  communications (entries still marked as coming from Zeek) and keeps everything you added or edited and all policy
  settings; observed entries return the next time you analyze a capture with that Context. You can also delete a Context with
  the × next to its name.
- **More than one browser tab.** Each Context is saved separately, so the most recent save of a Context wins. A tab that was
  already open does not see Contexts saved in another tab until you reload it.

### Watching a long analysis ###

Large captures can take a while, and a detector that is working through hundreds of thousands of connections reports
nothing of its own. While one runs, the progress line under "Running detector modules N/total" shows which module it is,
how long it has been on that module, and how many connections the capture holds, for example
`polling_cadence_disruption · 42s on this module · 912,345 connections in the capture`. The time keeps counting up while
the detector works. A module that takes longer than 30 seconds is also written to the server log with its name and the
number of connections.

A counter that keeps changing means the server is working. The line does not say how far through that module it is. Cancel
takes effect when the current module finishes, so on a slow module it can take a moment.

### Very large captures and memory ###

A capture with millions of connections would need tens of gigabytes of memory if every parsed Zeek row were kept in
memory, because each row costs about 3 KB. eleVADR reads the Zeek logs as a stream instead. Up to
`ELEVADR_ZEEK_RESIDENT_ROWS` rows (default 50,000) of each log stay in memory. A larger log is written to a temporary
file in the system temporary folder (set `TMPDIR` to use another disk) and read back in chunks while the detectors run,
and the report is built in one pass without making a second copy of the connections. Results are identical to those
from an all-in-memory run. In a test with two million connections the peak memory was about 300 MB, and the temporary
file was about twice the size of the connection log. Allow free disk space for it. The file is deleted when the analysis
ends, and folders left behind by a killed process are removed after a day.

The extra cost is time: reading rows back from disk makes the detector stage roughly a quarter slower on a log that does
not fit in memory.

### Very large reports ###

A flood or scan capture can involve hundreds of thousands of connections and tens of thousands of distinct hosts. The report
for one such capture was about 77 MB, which is sent to the browser in a single response and held in memory by both ends, and
it could fail to load with "Failed to fetch". To keep reports usable, these lists are limited when a capture exceeds them,
keeping the most relevant entries first:

- **Connections:** 20,000. Connections involving a host named in a finding, or an OT/ICS service, are kept first, then the
  busiest by traffic volume, in their original time order.
- **Hosts:** 5,000. Hosts named in findings come first, then OT hosts, then hosts in your asset inventory, then the busiest.
- **Outbound and cross-segment paths:** 2,000 each, the ones with the most connections.
- **Findings:** 8 MB of findings (a flood can make a module report thousands). The most severe are kept first, spread across
  modules; each module still shows how many it produced. Change it with `ELEVADR_REPORT_MAX_FINDINGS_MB`.

Totals, counts, summaries and detector coverage always cover the whole capture. When anything was limited, the Summary says so
under "Review required", for example "20,000 of 186,742 connections · 5,000 of 90,001 hosts". The limits can be changed with
the environment variables `ELEVADR_REPORT_MAX_CONNECTIONS`, `ELEVADR_REPORT_MAX_DEVICES` and `ELEVADR_REPORT_MAX_PATHS`
(`0` removes a limit; a very large report may then fail to load).

JSON responses of 8 KB or more are gzip-compressed when the browser accepts it (all current browsers do), which shrinks a large
report several times over the wire and speeds up loading it. Set `ELEVADR_RESPONSE_GZIP_LEVEL` to `0` to turn this off or to
`1`-`9` to trade CPU for size (default `5`). In the browser, a report of 256 KB or more is also parsed in a background worker so
the page keeps responding while it loads; if a worker cannot start, the browser parses it directly as before.

The numbers in the sidebar and the Summary follow the same rule. Connections and Topology show the unique
host-pair and protocol connections across the whole capture, not just the listed rows (a report that does not
carry that total counts the listed rows and says so). Services is the number of distinct services: named ones
(for example `modbus`) plus those Zeek could not name (such as `tcp/4444`), which are listed separately as
unclassified and never counted twice. Findings is the number shown in the Findings section, with a note when
the detectors produced more than the report kept. Devices counts every host in the Detection Context asset list
as well as every host seen in the capture, so reusing a context built from a larger capture lists hosts that have
no traffic in this one; the Summary says how many (for example "5,935 have no connections in this capture"). Reports saved before this was corrected are fixed when you
open them. To refresh the counts shown in the saved-analyses library, run
`python repair_saved_analysis_activity_counts.py` to preview and add `--apply` to write them.

A capture that starts in the middle of connections has no handshake for them, and Zeek then names whichever side it
saw first as the originator, often the server. eleVADR turns those TCP connections around when the evidence is
strong (no handshake packet in Zeek's history, the originator on a service port and the responder on an ephemeral
port), so a PLC conversation is not reported as the PLC "scanning" its own client or as thousands of new services,
one per client port. The Summary says how many connections were turned around.

Some captures have had their timestamps stripped, so every packet carries the same time. eleVADR notes this in the
Summary because durations, rates and any finding based on a time window (reset surges, scans, beaconing, baselines)
are then not meaningful; analyze a capture with its original timestamps instead.

In that case each finding from a time-based detector also carries a "Timing unreliable" badge in the Findings list, so it
is not read as evidence of a real surge or scan. Findings that do not depend on time are not marked.

Zeek has no analyzer for some industrial protocols (for example S7comm and EtherNet/IP), so their traffic appears as an
unnamed service such as `tcp/102`. When an unnamed service is on a well-known industrial port, the Review required panel
lists it with the protocol usually found there, marked "by port only". It is a hint from the port number, not a
confirmed identification of the protocol.

A TCP attempt that nothing answers (a SYN with no reply, or a reject) shows that something was probed, not that a service
exists. Unnamed TCP ports that only ever received such attempts, as in a port scan, are not counted as services: the Summary
says how many there are, and Service Inventory lists them under "Unanswered probes". The database, remote-access and NetBIOS
detectors likewise ignore unanswered attempts between internal hosts, so a scan does not read as "database reachable" or
"Radmin observed". A flow whose outcome is unclear, such as one picked up mid-stream, is still reported. Set
`require_established_internal` to `false` in a detector's policy to report probes as before.

Large responses are also sent in pieces, so a browser that reads slowly is not cut off partway, and a response that does fail
to send is written to the server log with its size. If the browser loses contact with the server while it is waiting for an
analysis, it retries and then says what happened and where to look, instead of showing only "Failed to fetch".

The "eleVADR backend" console window prints a line for every finished analysis with the report's size, and a warning when lists
were limited (for example `Analysis … finished for capture.pcap: the report is 7.2 MB; long lists limited: connections 20,000 of
186,742`). If a finished analysis still fails to load, that window is the first place to look: it shows that line, and any error
if the server stopped. After installing an update, close both console windows ("eleVADR backend" and the frontend) and start the
app again with `start_elevadr.bat`, then reload the page. The backend is not reloaded automatically, and an open browser tab
keeps running the old page until it is reloaded.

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
