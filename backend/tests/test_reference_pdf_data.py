"""Keep the detection module reference (source of the generated PDF) in step with the registry.

The reference PDF is built in CI from docs/reference_pdf/module_reference_data.json.
These checks fail when a detector is added, removed, or renamed without updating
that file, so the published PDF cannot silently go stale.
"""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "docs" / "reference_pdf" / "module_reference_data.json"
REGISTRY = ROOT / "backend" / "reference" / "module_registry_snapshot.json"
VALUES = {"High", "Conditional", "Triage", "Unavailable on stock"}


def _load(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def test_reference_data_covers_exactly_the_registered_modules() -> None:
    documented = [module["id"] for module in _load(DATA)]
    registered = [module["id"] for module in _load(REGISTRY)]
    assert len(documented) == len(set(documented)), "duplicate module id in module_reference_data.json"
    assert sorted(set(registered) - set(documented)) == [], "registered modules missing from the PDF reference data"
    assert sorted(set(documented) - set(registered)) == [], "PDF reference data lists modules that are not registered"


def test_reference_entries_are_complete_and_numbered_in_order() -> None:
    modules = _load(DATA)
    assert [module["num"] for module in modules] == list(range(1, len(modules) + 1))
    for module in modules:
        assert module["title"].strip(), module["id"]
        assert module["plain"], module["id"]
        assert module["value"] in VALUES, (module["id"], module["value"])
