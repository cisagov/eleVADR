"""Central redaction of credential-bearing fields in finding evidence.

Zeek is configured to log cleartext HTTP/FTP passwords (the cleartext-credential
detector needs to know they were sent). Detectors copy raw log rows into
``finding.flows``, so redaction cannot be left to each module: it is applied once
here, after provenance has matched flows back to their source rows, and before
any serialization. Original log rows are never mutated; findings receive redacted
copies.
"""
from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

SENSITIVE_FIELD_FRAGMENTS = (
    "password",
    "passwd",
    "community",
    "credential",
    "secret",
    "token",
    "authorization",
    "cookie",
)
# Short column names that carry credentials but contain none of the fragments above.
SENSITIVE_EXACT_FIELDS = frozenset({"pass", "pwd", "passphrase", "apikey", "api_key", "psk"})
REDACTED = "[REDACTED]"
_PLACEHOLDERS = {"", "-", "(empty)", "<redacted>", "[redacted]", "redacted", "<hidden>"}
# Secrets embedded in URLs or form-style strings, e.g. /login?user=a&password=b
_SECRET_QUERY = re.compile(
    r"(?i)([?&;][^=&;#\s]*(?:password|passwd|pwd|secret|token|api[-_]?key|community)[^=&;#\s]*=)[^&;#\s]*"
)


def is_sensitive_field(key: Any, row: Mapping[str, Any] | None = None) -> bool:
    """True when the field's value is credential material."""
    lowered = str(key).lower()
    if lowered in SENSITIVE_EXACT_FIELDS or any(fragment in lowered for fragment in SENSITIVE_FIELD_FRAGMENTS):
        return True
    # FTP logs the PASS command's argument, which is the password itself.
    return bool(lowered == "arg" and row is not None and str(row.get("command", "")).strip().upper() == "PASS")


def scrub_text(value: str) -> str:
    """Mask secret-looking query/form parameters inside a string."""
    return _SECRET_QUERY.sub(r"\1" + REDACTED, value) if "=" in value else value


def _is_placeholder(value: Any) -> bool:
    return value is None or isinstance(value, bool) or (isinstance(value, str) and value.strip().lower() in _PLACEHOLDERS)


def _redact(value: Any, key: str | None, row: Mapping[str, Any] | None) -> tuple[Any, int]:
    """Return ``(redacted copy, number of redactions)`` for one value."""
    if key is not None and is_sensitive_field(key, row) and not _is_placeholder(value):
        return REDACTED, 1
    if isinstance(value, Mapping):
        out: dict[Any, Any] = {}
        count = 0
        for child_key, child in value.items():
            new, n = _redact(child, str(child_key), value)
            out[child_key] = new
            count += n
        return out, count
    if isinstance(value, (list, tuple)):
        items, count = [], 0
        for child in value:
            new, n = _redact(child, None, row)
            items.append(new)
            count += n
        return items, count
    if isinstance(value, str):
        scrubbed = scrub_text(value)
        return scrubbed, int(scrubbed != value)
    return value, 0


def redact_tree(value: Any) -> tuple[Any, int]:
    """Redact any JSON-like value; return ``(redacted copy, redaction count)``."""
    return _redact(value, None, None)


def redact_flow(flow: Mapping[str, Any]) -> dict[str, Any]:
    """Return a redacted copy of one raw log row."""
    redacted, _ = _redact(flow, None, None)
    return redacted


def redact_finding_flows(result: Any) -> int:
    """Replace each finding's ``flows`` with redacted copies; return fields redacted.

    Accepts module results whose findings are ``Finding`` objects or mappings.
    """
    findings = getattr(result, "findings", None)
    if not isinstance(findings, list):
        return 0
    total = 0
    for finding in findings:
        flows = finding.get("flows") if isinstance(finding, dict) else getattr(finding, "flows", None)
        if not isinstance(flows, list):
            continue
        new_flows: list[Any] = []
        for flow in flows:
            if isinstance(flow, Mapping):
                new_flow, count = _redact(flow, None, None)
                total += count
                new_flows.append(new_flow)
            else:
                new_flows.append(flow)
        if isinstance(finding, dict):
            finding["flows"] = new_flows
        else:
            finding.flows = new_flows
    return total
