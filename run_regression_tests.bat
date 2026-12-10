@echo off
setlocal
set "ROOT=%~dp0"
cd /d "%ROOT%"

rem Allow Node helpers launched by pytest to resolve frontend-local dependencies.
set "NODE_PATH=%ROOT%frontend\node_modules;%NODE_PATH%"

echo ============================================================
echo eleVADR regression gate
echo ============================================================
if "%ELEVADR_ALLOW_MISSING_FROZEN%"=="1" echo NOTE: ELEVADR_ALLOW_MISSING_FROZEN=1, missing frozen captures will be waived.
echo.

rem Several backend tests and step 23 run Node scripts that need the frontend TypeScript compiler.
where node >nul 2>&1
if errorlevel 1 (
  echo ERROR: Node.js was not found on PATH. Install Node 22.22.3 or newer within the Node 22 line.
  goto :fail
)
if not exist "%ROOT%frontend\node_modules\typescript\package.json" (
  echo ERROR: Frontend dependencies are missing or incomplete: frontend\node_modules\typescript was not found.
  echo        Run first_run_elevadr.bat, or run npm ci inside the frontend folder.
  echo        If frontend\node_modules already exists, delete it first. Keep the repo outside OneDrive.
  goto :fail
)

echo [0/26] Ensuring generated regression fixtures exist
python -m backend.regression.ensure_fixtures
echo.

echo [1/26] Release-readiness preflight
python -m backend.integration.release_preflight
if errorlevel 1 goto :fail

echo.
echo [2/26] Backend unit/regression tests
python -m pytest backend\tests
if errorlevel 1 goto :fail

echo.
echo [3/26] Legacy 60-detector manifests vs saved reference reports ^(no Zeek^)
echo Datasets 01-03 originals are unrecoverable. Live Zeek coverage moved to Datasets 21-23 below.
python -m backend.regression.runner --mode fixture
if errorlevel 1 goto :fail

echo.
echo [4/26] Dataset 04 control/discovery semantics
python -m backend.regression.dataset04_runner
if errorlevel 1 goto :fail

echo.
echo [5/26] Dataset 05 parser/malformed-evidence robustness
python -m backend.regression.dataset05_runner
if errorlevel 1 goto :fail

echo.
echo [6/26] Dataset 06 detector threshold/boundary semantics
python -m backend.regression.dataset06_runner
if errorlevel 1 goto :fail

echo.
echo [7/26] Dataset 07 temporal/state-isolation semantics
python -m backend.regression.dataset07_runner
if errorlevel 1 goto :fail

echo.
echo [8/26] Dataset 08 policy-precedence/conflict semantics
python -m backend.regression.dataset08_runner
if errorlevel 1 goto :fail

echo.
echo [9/26] Dataset 09 report determinism/reproducibility
python -m backend.regression.dataset09_runner
if errorlevel 1 goto :fail

echo.
echo [10/26] Dataset 10 performance/scale behavior
python -m backend.regression.dataset10_runner
if errorlevel 1 goto :fail

echo.
echo [11/26] Dataset 11 failure-recovery/cancellation semantics
python -m backend.regression.dataset11_runner
if errorlevel 1 goto :fail

echo.
echo [12/26] Dataset 12 input/security hardening
python -m backend.regression.dataset12_runner
if errorlevel 1 goto :fail

echo.
echo [13/26] Dataset 13 UI workflow resilience
python -m backend.regression.dataset13_runner
if errorlevel 1 goto :fail

echo.
echo [14/26] Dataset 20 topology interaction regression contract
python -m backend.regression.dataset20_runner
if errorlevel 1 goto :fail

echo.
echo [15/26] Dataset 14 mixed OT acceptance scenario
python -m backend.regression.dataset14_runner
if errorlevel 1 goto :fail

echo.
echo [16/26] Wave 1 detector acceptance ^(75-module registry^)
python -m backend.regression.new_detector_acceptance_runner
if errorlevel 1 goto :fail

echo.
echo [17/26] Wave 2 detector acceptance ^(75-module registry^)
python -m backend.regression.wave2_detector_acceptance_runner
if errorlevel 1 goto :fail

echo.
echo [18/26] Wave 3 detector acceptance ^(75-module registry^)
python -m backend.regression.wave3_detector_acceptance_runner
if errorlevel 1 goto :fail

echo [19/26] Dataset 15 raw-PCAP validation for five Wave 1 detectors
python -m backend.regression.dataset15_runner
if errorlevel 1 goto :fail

echo.
echo [20/26] Dataset 16 raw-PCAP validation for five Wave 2 detectors
python -m backend.regression.dataset16_runner
if errorlevel 1 goto :fail

echo.
echo [21/26] Dataset 17 raw-PCAP validation for five Wave 3 detectors
python -m backend.regression.dataset17_runner
if errorlevel 1 goto :fail

echo.
echo [22/26] Dataset 19 four-hour site-like OT false-positive tripwire
python -m backend.regression.dataset19_runner
if errorlevel 1 goto :fail
python -m backend.regression.dataset21_runner
if errorlevel 1 goto :fail
python -m backend.regression.dataset22_runner
if errorlevel 1 goto :fail
python -m backend.regression.dataset23_runner
if errorlevel 1 goto :fail

echo.
echo [23/26] Frontend TS/TSX transpilation validation
node backend\regression\validate_frontend_ts.cjs
if errorlevel 1 goto :fail

echo.
echo [24/26] Network topology interaction component tests
pushd frontend
call npm test -- src/tests/NetworkTopologyInteraction.test.tsx
set "TOPOLOGY_TEST_RC=%ERRORLEVEL%"
popd
if not "%TOPOLOGY_TEST_RC%"=="0" goto :fail

echo.
echo [25/26] Report compatibility contract
node backend\regression\validate_report_compatibility.cjs
if errorlevel 1 goto :fail

echo.
echo [26/26] Findings explainability UX contract
node backend\regression\validate_findings_explainability.cjs
if errorlevel 1 goto :fail

set "WAIVER="
if "%ELEVADR_ALLOW_MISSING_FROZEN%"=="1" python -m backend.regression.ensure_fixtures --frozen-status
if "%ELEVADR_ALLOW_MISSING_FROZEN%"=="1" if errorlevel 1 set "WAIVER=1"

echo.
echo ============================================================
if defined WAIVER (
    echo PASS WITH WAIVER: all checks passed except frozen captures that were missing.
    echo Restore them and rerun without ELEVADR_ALLOW_MISSING_FROZEN for a full pass.
) else (
    echo PASS: eleVADR regression gate completed successfully.
)
echo ============================================================
exit /b 0

:fail
echo.
echo ============================================================
echo FAIL: eleVADR regression gate stopped on an error.
echo ============================================================
exit /b 1
