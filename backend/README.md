# eleVADR backend

This directory is the backend for the local eleVADR platform, implementing the Detection Context architecture: Detection Context v3 compilation, the 75-module detector registry, Zeek evidence extraction, auth, and the local reference HTTP API the frontend talks to.

## Ownership boundary

- `eleVADR/frontend/` — Detection Context UI, Zeek scanner, profile schema/migration, validation, readiness, and request serialization.
- `eleVADR/backend/` — authoritative Detection Context v3 -> `AnalysisContext.metadata` compiler, the detector registry and its HTTP boundary, auth, and regression tests.
- `backend/vendor/elevadr_modules/` — bundled standalone detector package used for local test/runtime dependency; no system-wide install is required.

## Simplified runtime contract

```text
Frontend Detection Context v3
        |
        | DetectionAnalysisRequest
        | elevadr.detection-context.analysis.v1
        v
Backend request validator
        v
Authoritative Python adapter
        v
AnalysisContext.metadata
        v
75 detector modules
        v
Findings / report JSON
```

The frontend no longer contains an authoritative detector metadata compiler. It sends one normalized v3 profile. Detector aliases and policy namespaces are backend-owned.

## Important files

- `adapters/detection_context_adapter.py` — the **single authoritative reference compiler** from Detection Context v3 to detector metadata.
- `integration/analysis_request.py` — validates the versioned frontend request, compiles metadata, builds `AnalysisContext`, and provides reference module execution.
- `integration/analysis_context_integration_example.py` — example of the compiler -> `AnalysisContext` boundary used by file-based integrations.
- `integration/build_frontend_analysis_request.cjs` — contract test helper that executes the real frontend request builder.
- `integration/verify_detector_package.py` — runs a versioned analysis request through the standalone detector registry.
- `tests/test_detection_context_adapter.py` — backend adapter behavior/regression tests.
- `tests/test_analysis_request_contract.py` — request envelope and authoritative compiler tests.
- `tests/test_frontend_backend_contract.py` — verifies real frontend requests cross the simplified boundary and remain backend-compilable.
- `tests/test_all_detector_modules.py` — detector package contract test.
- `tests/test_real_data_e2e.py` — known-finding and Detection Context suppression tests using real Zeek row payloads.
- `examples/input_profile.json` — representative Detection Context v3 profile.
- `examples/analysis_request.json` — representative versioned frontend/backend request.
- `examples/compiled_metadata.json` — backend-compiled metadata for reference.
- `reference/frontend_backend_contract.md` — canonical ownership and request contract.
- `reference/architecture.md` — simplified architecture diagram.
- `reference/module_policy_mapping.md` — backend-owned detector policy namespace mapping.
- `reference/metadata_contract.md` — backend mapping rules and security-sensitive non-mappings.
- `reference/contract_profiles/` — representative v3 contract fixtures.
- `reference/e2e/` — real-data request fixtures with deterministic finding expectations.
- `reference/real_data_analysis.md` — browser scan → API → detector → findings workflow.

## Critical security rule

**Observed traffic is not authorization.**

Scanner-derived communications remain observations. They never create `allowed_paths`, `allowed_pairs`, S7 write authorization, Modbus/DNP3 write authorization, or CIP write authorization. Those policies originate only from explicit profile policy fields or explicit Advanced Module Overrides.

## Run the tests with unittest

From the directory containing `eleVADR/`:

```bash
PYTHONPATH=eleVADR python -m unittest discover -s eleVADR/backend/tests -v
```

## Run the real 75-detector request contract

The runtime detector package is bundled under `backend/vendor/elevadr_modules`, so no external install is required. From `eleVADR/` run:

```bash
python -m backend.integration.verify_detector_package \
  backend/examples/analysis_request.json
```

A successful run reports a registry count of 75 with zero failures.

## Compatibility target

- Analysis request: **elevadr.detection-context.analysis.v1**
- Detection Context schema: **v3**
- Detector registry snapshot: **75 modules**
- Reference detector package: bundled `backend/vendor/elevadr_modules/` from `elevadr-analysis-modules.zip`

## API contract

The backend exposes a complete request/response service boundary:

- `integration/api_contract.py` — version constants, request validation, log validation, structured contract errors.
- `integration/analysis_service.py` — transport-neutral orchestration with per-module failure isolation.
- `integration/http_reference_server.py` — the stdlib HTTP server for `POST /api/v1/detection-analysis` and the other API routes.
- `reference/api_contract/` — JSON Schema documentation for request and response.
- `reference/golden/` — completed, partial, and invalid request/response golden fixtures.

The frontend counterpart is `analysisClient.ts`, which provides one typed `submitDetectionAnalysis()` boundary without importing backend code.

## Response compression

JSON responses of 8 KB or more are gzip-compressed for clients whose `Accept-Encoding` allows it (an explicit `gzip;q=0` is honored), with `Content-Encoding: gzip`, `Vary: Accept-Encoding` and a `Content-Length` for the compressed body. File downloads are not compressed. Set `ELEVADR_RESPONSE_GZIP_LEVEL` to `0` to disable or `1`-`9` to change the zlib level (default `5`). Clients that do not send `Accept-Encoding` (scripts, `urllib`) get the plain body, so existing integrations are unaffected. The server speaks plain HTTP on loopback and keeps credentials in the `Authorization` header, not in response bodies; if it is ever placed behind TLS, weigh the BREACH class of attacks before relying on compression for responses that mix secrets with attacker-controlled text.

## Server binding and dependency lock

The HTTP server binds to `127.0.0.1` by default and exits with an error for any other address unless `--allow-non-loopback` is passed (it speaks plain HTTP). It also refuses to start on Python older than 3.12.

`python freeze_platform_requirements.py` records the exact installed versions of the platform dependencies (including transitive ones) in `backend/requirements-platform.lock.txt`; `--check` verifies an environment against that lock. Generate it on the machine where `run_regression_tests.bat` passes.

The lock also records the SHA-256 of every file PyPI publishes for each pinned version (all platforms), so it installs with `pip install --require-hashes -r backend/requirements-platform.lock.txt`; a tampered or substituted package fails the install. Generating hashes needs network access (`--no-hashes` skips them). `--check` also confirms every pin still satisfies the ranges in `backend/requirements-platform.txt`, and `--check --require-hashes` additionally fails if any pin lacks a hash. After changing `requirements-platform.txt` (or merging a Dependabot update), reinstall with `pip install -r backend/requirements-platform.txt`, run the regression gate, and regenerate the lock.

## Local frontend testing

See `reference/local_frontend_testing.md` for the opt-in Vite + reference API workflow.

## PCAP vertical slice

The backend exposes one-pass PCAP analysis for local end-to-end development. `POST /api/v1/pcap-context-discovery` uploads the PCAP, runs the comprehensive Zeek profile once, retains the resulting logs, and returns observed Detection Context suggestions plus an opaque evidence token and PCAP SHA-256. `POST /api/v1/pcap-analysis` normally receives that identity plus the reviewed Detection Context, verifies token lifetime/PCAP binding/runtime-policy compatibility, then reuses the retained Zeek logs without rerunning Zeek. Active analyses hold read leases so concurrent jobs cannot lose evidence to expiry cleanup. The 75-detector registry returns canonical eleVADR v2 JSON through the same frontend report loader used for directly selected JSON reports.

PCAP endpoints resolve Zeek in this order: `ELEVADR_ZEEK_COMMAND`, native `zeek` on PATH, then Docker using the pinned official image `zeek/zeek:9.0.0`. This keeps Windows development reproducible without requiring an unofficial native Zeek build.

## Further reading

- `reference/release_readiness.md` — release-invariant checks and regression coverage.
- `reference/test_matrix.md` — dataset and gate coverage map.
- `reference/known_limitations.md` — explicit non-goals and known gaps.
- `reference/architecture.md` — end-to-end architecture and policy/evidence boundary.
- `reference/authentication.md` — authentication, sessions, roles, and the local MongoDB runtime.
- `reference/detector_waves.md` — how the registry grew from 60 to 75 modules and how each wave is validated.

### Credential redaction

Zeek is configured to log cleartext HTTP/FTP passwords so the cleartext-credential detector can work. `integration/finding_redaction.py` masks credential-bearing fields (passwords, SNMP communities, tokens, cookies, FTP `PASS` arguments, secrets in URLs) in every finding's `flows` and provenance before a report is serialized, in both the PCAP and the JSON API pipelines. Original log rows are never modified. Reports saved before this existed can be cleaned with `python -m backend.auth.scrub_saved_reports` (dry run) and `--apply`.

### Finding calibration

Built-in findings are normalized by a versioned 75-module severity/confidence calibration policy before report serialization. Explicit policy/control violations are prioritized above derived baseline drift, while evidence strength constrains confidence. Each finding retains an auditable `metadata.calibration` record. See `reference/finding_calibration.md`.
