from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from backend.tests import frontend_request


def _fake_run(returncode: int, stderr: str = "", stdout: str = ""):
    def run(*args, **kwargs):
        return subprocess.CompletedProcess(args[0], returncode, stdout=stdout, stderr=stderr)

    return run


def test_missing_typescript_failure_explains_the_fix(monkeypatch) -> None:
    monkeypatch.setattr(frontend_request.subprocess, "run", _fake_run(3, stderr="TypeScript is required."))
    with pytest.raises(AssertionError) as excinfo:
        frontend_request.build_frontend_request(Path("minimal.json"))
    message = str(excinfo.value)
    assert "exit status 3" in message
    assert "TypeScript is required." in message
    assert "npm ci" in message


def test_other_failures_show_node_output_without_the_hint(monkeypatch) -> None:
    monkeypatch.setattr(frontend_request.subprocess, "run", _fake_run(1, stderr="boom"))
    with pytest.raises(AssertionError) as excinfo:
        frontend_request.build_frontend_request(Path("minimal.json"))
    assert "boom" in str(excinfo.value)
    assert "npm ci" not in str(excinfo.value)


def test_success_returns_parsed_json(monkeypatch) -> None:
    monkeypatch.setattr(frontend_request.subprocess, "run", _fake_run(0, stdout='{"ok": true}'))
    assert frontend_request.build_frontend_request(Path("minimal.json")) == {"ok": True}
