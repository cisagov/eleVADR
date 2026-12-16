"""Open the operating system's own "Open file" dialog on the computer that runs the eleVADR backend.

A browser cannot tell a web page the full path of a file chosen in its file dialog, so it can only upload the file. When
the backend runs on the analyst's own computer it can show the system's dialog itself and read the file where it is. This
is used only for a backend that listens on this computer only: on a shared server the dialog would appear on the server's
screen, not the user's.

Windows uses the standard .NET dialog through PowerShell, Linux uses zenity or kdialog, and macOS uses AppleScript. Where
none of these can show a window (no desktop session, or the tool is missing) ``available()`` is false and the web
interface falls back to its own folder browser.
"""
from __future__ import annotations

import base64
import os
import shutil
import subprocess
import sys
import threading
from collections.abc import Sequence

DIALOG_TITLE = "Open a packet capture or report"
REPORT_DIALOG_TITLE = "Open a saved eleVADR report"
DEFAULT_TIMEOUT_SECONDS = 15 * 60
_dialog_lock = threading.Lock()

WINDOWS_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
# A small invisible window that stays on top, so the dialog opens in front of the browser instead of behind it.
$owner = New-Object System.Windows.Forms.Form
$owner.TopMost = $true
$owner.ShowInTaskbar = $false
$owner.StartPosition = 'Manual'
$owner.Location = New-Object System.Drawing.Point(-2000, -2000)
$owner.Size = New-Object System.Drawing.Size(1, 1)
$owner.Show()
$owner.Activate()
$dialog = New-Object System.Windows.Forms.OpenFileDialog
$dialog.Title = $env:ELEVADR_DIALOG_TITLE
$dialog.Filter = $env:ELEVADR_DIALOG_FILTER
$dialog.CheckFileExists = $true
$dialog.Multiselect = $false
$dialog.RestoreDirectory = $true
if ($dialog.ShowDialog($owner) -eq [System.Windows.Forms.DialogResult]::OK) { [Console]::Out.Write($dialog.FileName) }
$owner.Dispose()
"""


class NativeDialogUnavailable(RuntimeError):
    """The system file dialog cannot be shown here."""


# Windows filter strings: "description|patterns|description|patterns". The first one is what the dialog starts on.
WINDOWS_FILTER = "Captures and reports (*.pcap;*.pcapng;*.json)|*.pcap;*.pcapng;*.json|Packet captures (*.pcap;*.pcapng)|*.pcap;*.pcapng|eleVADR reports (*.json)|*.json|All files (*.*)|*.*"
WINDOWS_REPORT_FILTER = "eleVADR reports (*.json)|*.json|All files (*.*)|*.*"


def _windows_command() -> list[str]:
    encoded = base64.b64encode(WINDOWS_SCRIPT.encode("utf-16-le")).decode("ascii")
    return ["powershell.exe", "-NoProfile", "-NonInteractive", "-STA", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded]


def _has_display() -> bool:
    return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))


def _command(reports_only: bool = False) -> list[str] | None:
    """The command that shows the dialog on this computer, or None when there is no way to.

    ``reports_only`` is for when a capture is already being processed: only saved reports can be opened then."""
    title = REPORT_DIALOG_TITLE if reports_only else DIALOG_TITLE
    if sys.platform == "win32":
        return _windows_command() if shutil.which("powershell.exe") or shutil.which("powershell") else None
    if sys.platform == "darwin":
        if not shutil.which("osascript"):
            return None
        return ["osascript", "-e", f'POSIX path of (choose file with prompt "{title}")']
    if not _has_display():
        return None
    if shutil.which("zenity"):
        filters = ["--file-filter=eleVADR reports | *.json"] if reports_only else ["--file-filter=Captures and reports | *.pcap *.pcapng *.json", "--file-filter=Packet captures | *.pcap *.pcapng", "--file-filter=eleVADR reports | *.json"]
        return ["zenity", "--file-selection", f"--title={title}", *filters, "--file-filter=All files | *"]
    if shutil.which("kdialog"):
        pattern = "*.json|eleVADR reports\n*|All files" if reports_only else "*.pcap *.pcapng *.json|Captures and reports\n*.pcap *.pcapng|Packet captures\n*.json|eleVADR reports\n*|All files"
        return ["kdialog", "--title", title, "--getopenfilename", os.path.expanduser("~"), pattern]
    return None


def available() -> bool:
    return _command() is not None


def _interpret(returncode: int, stdout: str, stderr: str) -> str | None:
    """The chosen path, None when the person cancelled, or an error when the dialog could not be shown."""
    chosen = stdout.strip("\r\n")
    if returncode == 0:
        return chosen or None
    message = stderr.strip()
    # Cancelling is not an error: zenity and kdialog exit 1 with nothing printed, AppleScript says "User canceled".
    if returncode == 1 and (not chosen) and (not message or "cancel" in message.lower()):
        return None
    raise NativeDialogUnavailable(message.splitlines()[-1][:300] if message else f"The file dialog stopped unexpectedly (exit code {returncode}).")


def pick_capture_file(timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS, *, reports_only: bool = False, run=subprocess.run) -> str | None:
    """Show the dialog and wait for the person to choose a capture or a saved report. Returns the path, or None if they cancelled.

    Only one dialog is shown at a time; a second request while one is open raises ``NativeDialogBusy``."""
    command = _command(reports_only)
    if command is None:
        raise NativeDialogUnavailable("This computer cannot show a file dialog from eleVADR.")
    if not _dialog_lock.acquire(blocking=False):
        raise NativeDialogBusy("A file dialog is already open. Finish or close it first.")
    try:
        env = dict(os.environ, ELEVADR_DIALOG_TITLE=REPORT_DIALOG_TITLE if reports_only else DIALOG_TITLE,
                   ELEVADR_DIALOG_FILTER=WINDOWS_REPORT_FILTER if reports_only else WINDOWS_FILTER)
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            result = run(command, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout_seconds, env=env, creationflags=creationflags, check=False)
        except subprocess.TimeoutExpired:
            raise NativeDialogUnavailable("The file dialog was left open too long and was closed.") from None
        except OSError as exc:
            raise NativeDialogUnavailable(f"The file dialog could not be started: {exc.strerror or exc}") from None
        return _interpret(result.returncode, result.stdout or "", result.stderr or "")
    finally:
        _dialog_lock.release()


class NativeDialogBusy(RuntimeError):
    """A file dialog is already open."""


def describe(command: Sequence[str] | None = None) -> str:
    """Which tool would show the dialog, for the start-up log."""
    command = list(command) if command is not None else _command()
    if not command:
        return "not available (the built-in folder browser is used instead)"
    return "PowerShell" if command[0].lower().startswith("powershell") else command[0]
