"""Guards for the one-click Windows setup (Setup_eleVADR.bat + Install-eleVADR.ps1).

The script itself only runs on Windows, but its logic is exercised here with PowerShell (pwsh) when available:
syntax, version and path helpers, checksum parsing, and the full step sequence with every Windows-only action
replaced by a mock. Set ELEVADR_TEST_NETWORK=1 to also check the real nodejs.org and python.org download sources.
"""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PS1 = ROOT / "Install-eleVADR.ps1"
BAT = ROOT / "Setup_eleVADR.bat"
TESTS = ROOT / "backend" / "tests" / "powershell"
PWSH = shutil.which("pwsh")


def test_setup_files_exist_and_are_wired_together() -> None:
    assert PS1.is_file() and BAT.is_file()
    bat = BAT.read_text(encoding="ascii")
    assert "Install-eleVADR.ps1" in bat
    assert "-ExecutionPolicy Bypass" in bat  # a double-click must work without changing system policy
    assert "pause" in bat.lower()  # the window must stay open so errors can be read


def test_script_is_plain_ascii() -> None:
    # Windows PowerShell 5.1 reads BOM-less files as ANSI; any non-ASCII character can corrupt the script.
    text = PS1.read_bytes()
    assert all(byte < 128 for byte in text), "Install-eleVADR.ps1 must contain only ASCII characters"


def test_every_script_the_installer_runs_exists() -> None:
    text = PS1.read_text(encoding="ascii")
    called = set(re.findall(r"-Name '([A-Za-z0-9_\-]+\.bat)'", text))
    assert {"first_run_elevadr.bat", "start_elevadr.bat", "prepare_zeek_runtime.bat"} <= called
    for name in called:
        assert (ROOT / name).is_file(), f"Install-eleVADR.ps1 runs {name}, which does not exist"


def test_downloads_are_checksum_verified_and_no_password_is_embedded() -> None:
    text = PS1.read_text(encoding="ascii")
    assert "Get-FileSha256" in text and "failed its checksum check" in text
    assert re.search(r"PythonFallbackSha256 = '[0-9a-f]{64}'", text)
    assert not re.search(r"(?i)password\s*=\s*['\"][^'\"]+['\"]", text)


def test_version_requirements_match_the_documented_prerequisites() -> None:
    text = PS1.read_text(encoding="ascii")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "MinNode = [version]'22.22.3'" in text and "Node.js 22.22.3+" in readme
    assert "MinPython = [version]'3.12'" in text and "Python 3.12+" in readme


needs_pwsh = pytest.mark.skipif(PWSH is None, reason="PowerShell (pwsh) is not installed")


@needs_pwsh
def test_script_has_no_powershell_syntax_errors() -> None:
    command = (
        "$e=$null;$t=$null;"
        f"[void][System.Management.Automation.Language.Parser]::ParseFile('{PS1.as_posix()}',[ref]$t,[ref]$e);"
        "if($e.Count){$e|ForEach-Object{$_.Message+' (line '+$_.Extent.StartLineNumber+')'};exit 1}"
    )
    result = subprocess.run([PWSH, "-NoProfile", "-Command", command], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stdout + result.stderr


@needs_pwsh
@pytest.mark.parametrize("suite", ["install_script_helpers.tests.ps1", "install_script_flow.tests.ps1"])
def test_powershell_logic_suites_pass(suite: str) -> None:
    result = subprocess.run([PWSH, "-NoProfile", "-File", str(TESTS / suite)], capture_output=True, text=True, timeout=300)
    output = result.stdout + result.stderr
    assert result.returncode == 0, output[-4000:]
    assert re.search(r"RESULT: \d+ passed, 0 failed", output), output[-2000:]
