"""Owner-only file permissions that also work on Windows.

``os.chmod(path, 0o600)`` only toggles the read-only flag on Windows, so secrets, retained PCAPs,
reports and backups were protected only by whatever ACL the parent folder happened to have. On Windows
this removes inherited access and grants it to the current user, SYSTEM and Administrators via
``icacls``. It is best effort: failures never stop the application.
"""
from __future__ import annotations

import getpass
import os
import shutil
import subprocess
from pathlib import Path


def restrict_to_owner(path: str | Path) -> bool:
    """Limit ``path`` to its owner. Returns True when a restriction was applied."""
    target = Path(path)
    try:
        if os.name != "nt":
            os.chmod(target, 0o700 if target.is_dir() else 0o600)
            return True
        icacls = shutil.which("icacls")
        if not icacls or not target.exists():
            return False
        user = os.environ.get("USERNAME") or getpass.getuser()
        domain = os.environ.get("USERDOMAIN")
        principal = f"{domain}\\{user}" if domain else user
        suffix = "(OI)(CI)F" if target.is_dir() else "F"
        result = subprocess.run(
            [icacls, str(target), "/inheritance:r",
             "/grant:r", f"{principal}:{suffix}",
             "/grant:r", f"*S-1-5-18:{suffix}",       # SYSTEM
             "/grant:r", f"*S-1-5-32-544:{suffix}"],  # Administrators
            capture_output=True, text=True, check=False, timeout=15,
        )
        return result.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False
