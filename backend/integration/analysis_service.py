"""Transport-neutral reference analysis service for backend handoff."""
from __future__ import annotations

import logging
from typing import Any, Mapping

from backend.adapters.detection_context_adapter import compile_detection_context_metadata
from backend.integration.detector_runtime import ensure_detector_package
from backend.integration.finding_correlation import correlate_serialized_results
from backend.integration.finding_provenance import attach_finding_provenance
from backend.integration.finding_redaction import redact_finding_flows
from backend.integration.finding_calibration import calibrate_module_result
from backend.integration.api_contract import (
    ContractError,
    RESPONSE_CONTRACT_VERSION,
    RequestValidationError,
    error_response,
    validate_api_request,
)


def _serialize_module_result(result: Any) -> dict[str, Any]:
    if hasattr(result, "to_dict"):
        value = result.to_dict()
        if isinstance(value, dict):
            return value
    if isinstance(result, Mapping):
        return dict(result)
    raise TypeError(f"Unsupported module result type: {type(result).__name__}")


def analyze_detection_request(request: Any) -> dict[str, Any]:
    """Validate, compile, execute selected modules, and return contract JSON.

    Per-module exceptions are isolated and returned as structured errors so one
    detector failure does not erase successful findings from other detectors.
    """
    try:
        profile, logs = validate_api_request(request)
    except RequestValidationError as exc:
        return error_response(exc.errors)

    try:
        AnalysisContext, MODULES, _module_file = ensure_detector_package()
    except ImportError as exc:
        return error_response(
            [ContractError("detector_package_unavailable", str(exc))]
        )

    metadata = compile_detection_context_metadata(profile)
    context = AnalysisContext(metadata=metadata, **logs)

    requested = profile.get("selectedModules", [])
    if not isinstance(requested, list):
        return error_response(
            [ContractError("invalid_profile", "selectedModules must be an array", "profile.selectedModules")]
        )

    results: list[dict[str, Any]] = []
    errors: list[ContractError] = []
    finding_count = 0

    for raw_module_id in requested:
        module_id = str(raw_module_id)
        module = MODULES.get(module_id)
        if module is None:
            errors.append(
                ContractError(
                    "unknown_module",
                    f"Unknown detector module: {module_id}",
                    "profile.selectedModules",
                    module_id,
                )
            )
            continue
        try:
            result = module.analyze(context)
            calibrate_module_result(module, result)
            attach_finding_provenance(module, result, context)
            redact_finding_flows(result)  # after provenance (needs original rows); before serialization
            serialized = _serialize_module_result(result)
            results.append(serialized)
            findings = serialized.get("findings", [])
            if isinstance(findings, list):
                finding_count += len(findings)
        except Exception as exc:  # reference boundary intentionally isolates detector failures
            logging.getLogger("elevadr.analysis").warning("Detector module %s failed", module_id, exc_info=True)
            errors.append(
                ContractError(
                    "module_execution_failed",
                    f"{type(exc).__name__}: {exc}",
                    module_id=module_id,
                )
            )

    correlate_serialized_results(results)
    finding_count = sum(len(r.get("findings", []) or []) for r in results if isinstance(r, Mapping))  # merges may drop duplicates
    completed = len(results)
    failed = len(errors)
    if failed == 0:
        status = "completed"
    elif completed > 0:
        status = "partial"
    else:
        status = "failed"

    return {
        "contractVersion": RESPONSE_CONTRACT_VERSION,
        "status": status,
        "summary": {
            "requestedModules": len(requested),
            "completedModules": completed,
            "failedModules": failed,
            "findingCount": finding_count,
        },
        "moduleResults": results,
        "errors": [error.to_dict() for error in errors],
    }
