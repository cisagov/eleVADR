"""Guards for the Linux setup and launcher script (elevadr.sh).

It is the Linux counterpart of Setup_eleVADR.bat plus the Windows launcher .bat files. Its logic is exercised by
backend/tests/shell/elevadr_sh.tests.sh with every installer, sudo call and Docker call replaced by a mock.
"""
from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "elevadr.sh"
SUITE = ROOT / "backend" / "tests" / "shell" / "elevadr_sh.tests.sh"
BASH = shutil.which("bash")
posix_only = pytest.mark.skipif(sys.platform == "win32" or BASH is None, reason="needs a POSIX bash")


def test_script_exists_with_unix_line_endings_and_a_shebang() -> None:
    data = SCRIPT.read_bytes()
    assert data.startswith(b"#!/usr/bin/env bash\n")
    assert b"\r" not in data, "elevadr.sh must use LF line endings (see .gitattributes)"


def test_every_python_module_and_file_it_uses_exists() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    modules = set(re.findall(r"-m (backend(?:\.[a-z_]+)+)", text)) | set(re.findall(r"env_runner (backend(?:\.[a-z_]+)+)", text))
    assert {"backend.integration.deployment_preflight", "backend.auth.local_runtime", "backend.auth.create_user",
            "backend.auth.enable_auth", "backend.auth.has_users", "backend.integration.http_reference_server"} <= modules
    for module in modules:
        path = ROOT / (module.replace(".", "/") + ".py")
        assert path.is_file(), f"elevadr.sh runs {module}, which does not exist"
    for relative in ("docker-compose.mongodb.yml", "backend/requirements-platform.lock.txt", "frontend/package-lock.json"):
        assert relative in text.replace("${ROOT}/", "") or (ROOT / relative).is_file()
        assert (ROOT / relative).is_file()


def test_requirements_match_the_windows_script_and_the_docs() -> None:
    sh = SCRIPT.read_text(encoding="utf-8")
    ps1 = (ROOT / "Install-eleVADR.ps1").read_text(encoding="ascii")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert 'MIN_NODE="22.22.3"' in sh and "MinNode = [version]'22.22.3'" in ps1 and "Node.js 22.22.3+" in readme
    assert 'PY_VERSION="3.12"' in sh and "MinPython = [version]'3.12'" in ps1 and "Python 3.12+" in readme
    assert 'NODE_MAJOR=22' in sh


def test_downloads_are_checksum_verified_and_nothing_secret_is_embedded() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert re.search(r'UV_SHA256_X86_64="[0-9a-f]{64}"', text) and re.search(r'UV_SHA256_AARCH64="[0-9a-f]{64}"', text)
    assert text.count("failed its checksum check") >= 2  # uv and Node.js
    assert not re.search(r"(?i)password\s*=\s*['\"][^'\"]+['\"]", text)
    assert "curl | sh" not in text and "| sh" not in text and "| bash" not in text, "never pipe a download straight into a shell"


@posix_only
def test_script_has_no_bash_syntax_errors() -> None:
    for path in (SCRIPT, SUITE):
        result = subprocess.run([BASH, "-n", str(path)], capture_output=True, text=True, timeout=60)
        assert result.returncode == 0, result.stderr


@posix_only
@pytest.mark.skipif(shutil.which("shellcheck") is None, reason="shellcheck is not installed")
def test_shellcheck_is_clean() -> None:
    result = subprocess.run(["shellcheck", "-x", str(SCRIPT), str(SUITE)], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stdout + result.stderr


@posix_only
@pytest.mark.skipif(shutil.which("shfmt") is None, reason="shfmt is not installed")
def test_shfmt_formatting_matches_the_project_style() -> None:
    flags = ["--indent", "2", "--binary-next-line", "--case-indent", "--space-redirects"]
    result = subprocess.run(["shfmt", *flags, "-d", str(SCRIPT), str(SUITE)], capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stdout + result.stderr


@posix_only
@pytest.mark.skipif(shutil.which("python3") is None, reason="the port tests use python3")
def test_shell_logic_suite_passes() -> None:
    result = subprocess.run([BASH, str(SUITE)], capture_output=True, text=True, timeout=300)
    output = result.stdout + result.stderr
    assert result.returncode == 0, output[-4000:]
    assert re.search(r"RESULT: \d+ passed, 0 failed", output), output[-2000:]
