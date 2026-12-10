"""Run the real frontend request builder (a Node script) for the contract tests.

The script needs the frontend's TypeScript compiler, i.e. ``npm ci`` must have
been run in ``frontend/``. When it has not, Node exits with status 3 and prints
why; this helper surfaces that text instead of a bare ``CalledProcessError``.
"""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FRONTEND_RUNNER = ROOT / "backend" / "integration" / "build_frontend_analysis_request.cjs"
MISSING_TYPESCRIPT_EXIT = 3


def frontend_node_env() -> dict[str, str]:
    env = dict(os.environ)
    frontend_modules = ROOT / "frontend" / "node_modules"
    existing = env.get("NODE_PATH", "")
    if frontend_modules.exists():
        env["NODE_PATH"] = str(frontend_modules) + (os.pathsep + existing if existing else "")
    else:
        # CI/container fallback used by the project validation environment.
        env.setdefault("NODE_PATH", "/opt/nvm/versions/node/v22.16.0/lib/node_modules")
    return env


def build_frontend_request(profile_path: Path) -> dict:
    completed = subprocess.run(
        ["node", str(FRONTEND_RUNNER), str(profile_path)],
        capture_output=True,
        text=True,
        env=frontend_node_env(),
        check=False,
    )
    if completed.returncode != 0:
        hint = ""
        if completed.returncode == MISSING_TYPESCRIPT_EXIT:
            hint = (
                "\nThe frontend dependencies are missing or broken. From the frontend folder run `npm ci` "
                "(delete frontend/node_modules first if it exists). Keep the repo outside OneDrive-synced folders."
            )
        raise AssertionError(
            f"frontend request builder failed with exit status {completed.returncode} for {Path(profile_path).name}:\n"
            f"{(completed.stderr or completed.stdout).strip()}{hint}"
        )
    return json.loads(completed.stdout)
