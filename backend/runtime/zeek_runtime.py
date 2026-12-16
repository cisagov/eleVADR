"""Resolve and execute Zeek for the isolated eleVADR PCAP workflows.

Runtime priority:
1. ELEVADR_ZEEK_COMMAND (explicit native command/executable)
2. Native ``zeek`` available on PATH
3. Docker Desktop / Docker Engine using a pinned official Zeek image

The Docker runtime reports preparation and image-pull status through an optional
progress callback so the frontend can distinguish downloading from Zeek analysis.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Sequence

from backend.integration.detector_runtime import ensure_detector_package
from backend.runtime.capture_limits import (
    ROW_FILE_FACTOR,
    check_free_space,
    estimate_logs_bytes,
    explain_zeek_exit,
    scaled_log_cap_bytes,
    scaled_timeout_seconds,
)

DEFAULT_ZEEK_DOCKER_IMAGE = "zeek/zeek:9.0.0"
DEFAULT_ZEEK_TIMEOUT_SECONDS = 3600.0
RUNTIME_POLICY = Path(__file__).with_name("elevadr_runtime.zeek")

PASSWORD_CAPTURE_OPTIONS: tuple[str, ...] = (
    "FTP::default_capture_password=T",
    "HTTP::default_capture_password=T",
    'FTP::logged_commands+={"PASS"}',
)
ProgressCallback = Callable[[str, int | None, str, str | None], None]


@dataclass(frozen=True)
class ZeekRuntime:
    kind: str
    command: tuple[str, ...]
    docker_image: str | None = None

    @property
    def label(self) -> str:
        if self.kind == "docker":
            return f"Docker ({self.docker_image})"
        return " ".join(self.command)


def _emit(progress: ProgressCallback | None, stage: str, value: int | None, message: str, detail: str | None = None) -> None:
    if progress is not None:
        progress(stage, value, message, detail)


def _split_command(value: str) -> tuple[str, ...]:
    candidate = Path(value.strip().strip('"'))
    if candidate.exists():
        return (str(candidate),)

    # ``shlex.split(..., posix=False)`` is needed on Windows so backslashes in
    # native paths are preserved, but it also leaves surrounding quotes on each
    # token.  Strip one matching quote layer so an explicit command such as
    # ``"C:\\Program Files\\Python312\\python.exe" "C:\\tmp\\fake_zeek"``
    # resolves to an actual executable plus arguments rather than a filename that
    # literally contains quote characters.
    parts = shlex.split(value, posix=os.name != "nt")
    normalized: list[str] = []
    for part in parts:
        if len(part) >= 2 and part[0] == part[-1] and part[0] in {"\"", "'"}:
            part = part[1:-1]
        normalized.append(part)
    return tuple(normalized)


def _command_available(command: Sequence[str]) -> bool:
    if not command:
        return False
    executable = command[0]
    candidate = Path(executable)
    return candidate.exists() or shutil.which(executable) is not None


def resolve_zeek_runtime() -> ZeekRuntime:
    explicit = os.environ.get("ELEVADR_ZEEK_COMMAND", "").strip()
    if explicit:
        command = _split_command(explicit)
        if not _command_available(command):
            raise RuntimeError(
                f"ELEVADR_ZEEK_COMMAND is set to '{explicit}', but that executable could not be found."
            )
        return ZeekRuntime(kind="native", command=command)

    native = shutil.which("zeek")
    if native:
        return ZeekRuntime(kind="native", command=(native,))

    docker = shutil.which("docker")
    if docker:
        image = os.environ.get("ELEVADR_ZEEK_DOCKER_IMAGE", DEFAULT_ZEEK_DOCKER_IMAGE).strip() or DEFAULT_ZEEK_DOCKER_IMAGE
        return ZeekRuntime(kind="docker", command=(docker,), docker_image=image)

    raise RuntimeError(
        "Zeek runtime unavailable. Install Zeek on PATH, set ELEVADR_ZEEK_COMMAND, "
        "or install/start Docker Desktop so eleVADR can use the pinned official Zeek image "
        f"{DEFAULT_ZEEK_DOCKER_IMAGE}."
    )




def zeek_evidence_signature() -> dict[str, str]:
    """Return stable audit metadata for the Zeek extraction configuration."""
    runtime = resolve_zeek_runtime()
    policy_sha256 = hashlib.sha256(RUNTIME_POLICY.read_bytes()).hexdigest() if RUNTIME_POLICY.exists() else "missing"
    return {
        "zeek_runtime": runtime.label,
        "zeek_policy_sha256": policy_sha256,
        "zeek_docker_image": runtime.docker_image or "",
    }

def describe_zeek_runtime() -> str:
    try:
        runtime = resolve_zeek_runtime()
    except RuntimeError as exc:
        return f"unavailable ({exc})"
    return runtime.label


def _run_zeek_with_activity(
    command: list[str], *, output_path: Path, progress: ProgressCallback | None,
    cwd: Path | None = None, runtime_label: str = "Zeek",
    heartbeat_seconds: float = 3.0,
    docker_container: str | None = None,
    timeout_seconds: float | None = None,
    max_output_bytes: int | None = None,
    docker: bool = False,
) -> None:
    """Report observed log activity without inventing packet-based completion percentages.

    When ``timeout_seconds`` is set, a run that exceeds it is stopped (the container
    included) and reported as a ``RuntimeError``: a pathological capture must not be
    able to occupy the machine indefinitely.
    """
    started = time.monotonic()
    # A file avoids pipe deadlocks for verbose Zeek executions.
    with tempfile.TemporaryFile(mode="w+t", encoding="utf-8", errors="replace") as output:
        try:
            process = subprocess.Popen(command, cwd=cwd, stdout=output, stderr=subprocess.STDOUT, text=True)
        except FileNotFoundError as exc:
            raise RuntimeError(f"Zeek runtime command could not be started: {command[0]}") from exc
        try:
            while process.poll() is None:
                if timeout_seconds is not None and time.monotonic() - started > timeout_seconds:
                    raise ZeekTimeout(
                        f"Zeek exceeded the {timeout_seconds:g}-second time limit and was stopped. "
                        "Raise ELEVADR_ZEEK_TIMEOUT_SECONDS (0 disables the limit) if this capture is legitimately large."
                    )
                elapsed = int(time.monotonic() - started)
                logs = sorted(output_path.glob("*.log"))
                nonempty = [(log.name, log.stat().st_size) for log in logs if log.is_file()]
                bytes_written = sum(size for _, size in nonempty)
                if max_output_bytes is not None and bytes_written > max_output_bytes:
                    raise ZeekOutputTooLarge(
                        f"Zeek wrote more than {max_output_bytes // (1024 * 1024)} MiB of logs and was stopped. "
                        "Raise ELEVADR_ZEEK_MAX_LOG_MB (0 disables the limit) if this capture is legitimately large."
                    )
                names = ", ".join(name for name, _ in nonempty[:5])
                detail = (
                    f"{runtime_label} | Elapsed {elapsed // 60}m {elapsed % 60:02d}s | "
                    f"{len(nonempty)} logs, {bytes_written / (1024 * 1024):.1f} MiB written"
                    + (f" | Logs: {names}" if names else " | Waiting for Zeek to flush logs")
                )
                _emit(progress, "zeek-running", None, "Zeek processing capture (still active)…", detail)
                process.wait(timeout=heartbeat_seconds) if process.poll() is not None else time.sleep(heartbeat_seconds)
        except BaseException:
            # A terminated Docker CLI can leave its container running on Windows.
            # Stop only this invocation's uniquely named container, even if the
            # CLI has already exited. --rm handles container removal.
            if docker_container:
                _stop_zeek_container(command[0], docker_container)
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            raise
        if process.returncode != 0:
            output.seek(0)
            detail = output.read()[-4000:].strip() or f"exit code {process.returncode}"
            logging.getLogger("elevadr.zeek").warning("Zeek exited with code %s:\n%s", process.returncode, detail)
            explained = explain_zeek_exit(process.returncode, detail, docker=docker, memory_setting=os.environ.get("ELEVADR_ZEEK_MEMORY", "4g").strip() or "4g")
            raise RuntimeError(explained or f"Zeek execution failed: {detail}")
    _emit(progress, "zeek-running", None, "Zeek finished processing capture; preparing logs…", f"Elapsed {int(time.monotonic() - started)}s")


def _stop_zeek_container(docker: str, container: str) -> None:
    """Best-effort bounded cleanup for the container owned by this invocation."""
    for action in (("stop", "--time", "1"), ("kill",), ("rm", "-f")):
        try:
            result = subprocess.run(
                [docker, *action, container], capture_output=True,
                text=True, check=False, timeout=5,
            )
            if result.returncode == 0:
                return
        except (OSError, subprocess.TimeoutExpired):
            continue


class ZeekTimeout(RuntimeError):
    """Zeek ran longer than the configured limit."""


class ZeekOutputTooLarge(RuntimeError):
    """Zeek's logs grew past the configured size, which would exhaust memory when parsed."""


DEFAULT_ZEEK_MAX_LOG_MB = 2048  # the base cap; a capture larger than this raises it (see capture_limits)


def _zeek_max_output_bytes(capture_bytes: int | None = None) -> int | None:
    """``ELEVADR_ZEEK_MAX_LOG_MB``: cap on total Zeek log size; 0 disables it.

    Unset, the cap is 2048 MiB or the size of the capture when that is larger. The logs are read as a stream, so
    the cap now protects the disk from a crafted capture that makes Zeek write far more than it read.
    """
    raw = os.environ.get("ELEVADR_ZEEK_MAX_LOG_MB", "").strip()
    if not raw:
        return scaled_log_cap_bytes(capture_bytes)
    try:
        value = float(raw)
    except ValueError:
        return scaled_log_cap_bytes(capture_bytes)
    return int(value * 1024 * 1024) if value > 0 else None


def _zeek_timeout_seconds(capture_bytes: int | None = None) -> float | None:
    """``ELEVADR_ZEEK_TIMEOUT_SECONDS``: one hour, or longer for a big capture; 0 (or negative) disables the limit."""
    raw = os.environ.get("ELEVADR_ZEEK_TIMEOUT_SECONDS", "").strip()
    if not raw:
        return scaled_timeout_seconds(capture_bytes)
    try:
        value = float(raw)
    except ValueError:
        return scaled_timeout_seconds(capture_bytes)
    return value if value > 0 else None


_MEMORY_RE = re.compile(r"^\d+[bkmgBKMG]?$")
_CPUS_RE = re.compile(r"^\d+(\.\d+)?$")
_PIDS_RE = re.compile(r"^\d+$")


def _docker_hardening_args() -> list[str]:
    """Isolation flags for the Zeek container, which parses untrusted capture files.

    - no network: Zeek reads a file and needs none, so a parser exploit cannot reach out or pivot;
    - all capabilities dropped except DAC_OVERRIDE, which Linux hosts need so the container's
      root can read a 0600 capture and write the output directory;
    - no privilege escalation, a process limit, a memory limit without swap, and a CPU limit.

    ``ELEVADR_ZEEK_DOCKER_HARDENING=off`` restores the unrestricted behavior for troubleshooting only.
    Resource limits are tunable with ELEVADR_ZEEK_MEMORY (default 4g), ELEVADR_ZEEK_CPUS (default 2)
    and ELEVADR_ZEEK_PIDS (default 512); 0 or ``unlimited`` removes a limit.
    """
    if os.environ.get("ELEVADR_ZEEK_DOCKER_HARDENING", "standard").strip().lower() == "off":
        return []
    args = [
        "--network", "none",
        "--cap-drop", "ALL",
        "--cap-add", "DAC_OVERRIDE",
        "--security-opt", "no-new-privileges",
    ]

    def setting(name: str, default: str, pattern: re.Pattern[str]) -> str | None:
        value = os.environ.get(name, default).strip()
        if value.lower() in {"", "0", "unlimited"}:
            return None
        if not pattern.fullmatch(value):
            raise RuntimeError(f"Invalid {name}={value!r}; refusing to start Zeek without a valid resource limit.")
        return value

    pids = setting("ELEVADR_ZEEK_PIDS", "512", _PIDS_RE)
    if pids:
        args += ["--pids-limit", pids]
    memory = setting("ELEVADR_ZEEK_MEMORY", "4g", _MEMORY_RE)
    if memory:
        args += ["--memory", memory, "--memory-swap", memory]
    cpus = setting("ELEVADR_ZEEK_CPUS", "2", _CPUS_RE)
    if cpus:
        args += ["--cpus", cpus]
    return args


def _verify_image_digest(runtime: ZeekRuntime) -> None:
    """Refuse to run if ELEVADR_ZEEK_IMAGE_DIGEST is set and the local image differs.

    Tags can be re-pointed; a digest cannot. Find the current digest with
    ``python -m backend.runtime.zeek_runtime digest`` and pin it in the env file.
    """
    expected = os.environ.get("ELEVADR_ZEEK_IMAGE_DIGEST", "").strip().lower()
    if not expected:
        return
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", expected):
        raise RuntimeError("ELEVADR_ZEEK_IMAGE_DIGEST must look like sha256:<64 hex characters>.")
    image = _require_docker_image(runtime)
    result = subprocess.run(
        [runtime.command[0], "image", "inspect", "--format", "{{json .RepoDigests}}", image],
        capture_output=True, text=True, check=False, timeout=30,
    )
    if result.returncode != 0:
        raise RuntimeError(f"Could not inspect the Zeek image {image} to verify its pinned digest.")
    try:
        digests = [str(item).lower() for item in json.loads(result.stdout or "[]")]
    except ValueError as exc:
        raise RuntimeError(f"Could not read the digests of Zeek image {image}.") from exc
    if not any(item == expected or item.endswith("@" + expected) for item in digests):
        raise RuntimeError(
            f"Zeek image {image} does not match the pinned digest {expected}. "
            "Refusing to analyze with an image that may have changed."
        )


def _require_docker_image(runtime: ZeekRuntime) -> str:
    """Explicit check (an ``assert`` would vanish under ``python -O``)."""
    if not runtime.docker_image:
        raise RuntimeError("A Docker Zeek runtime was selected but no Zeek image is configured.")
    return runtime.docker_image


def _docker_image_available(runtime: ZeekRuntime) -> bool:
    _require_docker_image(runtime)
    completed = subprocess.run(
        [runtime.command[0], "image", "inspect", runtime.docker_image],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    return completed.returncode == 0


def _pull_docker_image(runtime: ZeekRuntime, progress: ProgressCallback | None) -> None:
    _require_docker_image(runtime)
    _emit(progress, "docker-pull", 5, f"Downloading Zeek Docker image {runtime.docker_image}…", "Starting Docker image pull")
    try:
        process = subprocess.Popen(
            [runtime.command[0], "pull", runtime.docker_image],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )
    except FileNotFoundError as exc:
        raise RuntimeError("Docker could not be started. Install or start Docker Desktop and retry.") from exc

    layers: dict[str, str] = {}
    last_line = ""
    if process.stdout is not None:
        for raw_line in process.stdout:
            line = raw_line.strip()
            if not line:
                continue
            last_line = line
            # Classic Docker CLI output starts each layer line with a 12-char layer id.
            match = re.match(r"^([0-9a-f]{6,64}):\s+(.+)$", line, re.IGNORECASE)
            if match:
                layer, status = match.groups()
                layers[layer] = status
                completed = sum(
                    1
                    for item in layers.values()
                    if any(token in item.lower() for token in ("pull complete", "already exists", "download complete"))
                )
                total = max(len(layers), 1)
                approx = min(29, 5 + int(24 * completed / total))
                _emit(
                    progress,
                    "docker-pull",
                    approx,
                    f"Downloading Zeek Docker image {runtime.docker_image}…",
                    f"{completed}/{total} observed layers complete · {line}",
                )
            else:
                _emit(progress, "docker-pull", None, f"Downloading Zeek Docker image {runtime.docker_image}…", line)

    return_code = process.wait()
    if return_code != 0:
        detail = last_line or f"docker pull exited with code {return_code}"
        raise RuntimeError(f"Unable to download Zeek Docker image {runtime.docker_image}: {detail}")
    _emit(progress, "docker-ready", 30, "Zeek Docker image is ready.", runtime.docker_image)


def _ensure_docker_image(runtime: ZeekRuntime, progress: ProgressCallback | None) -> None:
    _require_docker_image(runtime)
    _emit(progress, "docker-check", 3, "Checking Zeek Docker runtime…", runtime.docker_image)
    try:
        if _docker_image_available(runtime):
            _emit(progress, "docker-ready", 30, "Zeek Docker image is already available.", runtime.docker_image)
            return
    except OSError as exc:
        raise RuntimeError("Docker could not be started. Start Docker Desktop and retry.") from exc
    _pull_docker_image(runtime, progress)


def _size_of(path: Path) -> int | None:
    try:
        return path.stat().st_size
    except OSError:
        return None


def _runtime_policy_copy(output_path: Path) -> Path:
    if not RUNTIME_POLICY.exists():
        raise RuntimeError(f"eleVADR Zeek runtime policy is missing: {RUNTIME_POLICY}")
    target = output_path / "elevadr_runtime.zeek"
    shutil.copyfile(RUNTIME_POLICY, target)
    return target


def _run_native(runtime: ZeekRuntime, pcap_path: Path, output_path: Path, progress: ProgressCallback | None) -> None:
    policy_path = _runtime_policy_copy(output_path)
    _emit(progress, "zeek-running", None, "Analyzing PCAP with Zeek…", pcap_path.name)
    _run_zeek_with_activity(
        [*runtime.command, "-r", str(pcap_path), *PASSWORD_CAPTURE_OPTIONS, str(policy_path)],
        output_path=output_path, progress=progress, cwd=output_path, runtime_label=runtime.label,
        timeout_seconds=_zeek_timeout_seconds(_size_of(pcap_path)), max_output_bytes=_zeek_max_output_bytes(_size_of(pcap_path)),
    )


def _run_docker(runtime: ZeekRuntime, pcap_path: Path, output_path: Path, progress: ProgressCallback | None) -> None:
    _require_docker_image(runtime)
    _ensure_docker_image(runtime, progress)
    _verify_image_digest(runtime)
    input_dir = pcap_path.parent.resolve()
    staging: Path | None = None
    if input_dir == Path(tempfile.gettempdir()).resolve():
        # Never mount the shared temp directory: it holds other jobs' captures. Expose only this file.
        staging = Path(tempfile.mkdtemp(prefix="elevadr-zeek-input-"))
        staged = staging / pcap_path.name
        try:
            os.link(pcap_path, staged)
        except OSError:
            shutil.copyfile(pcap_path, staged)
        pcap_path, input_dir = staged, staging.resolve()
    output_dir = output_path.resolve()
    policy_path = _runtime_policy_copy(output_path)
    container_name = f"elevadr-zeek-{uuid.uuid4().hex}"
    command = [
        runtime.command[0],
        "run",
        "--name", container_name,
        "--label", "elevadr.managed=true",
        "--label", "elevadr.component=zeek",
        "--rm",
        *_docker_hardening_args(),
        "-v",
        f"{input_dir}:/input:ro",
        "-v",
        f"{output_dir}:/output",
        "-w",
        "/output",
        runtime.docker_image,
        "zeek",
        "-r",
        f"/input/{pcap_path.name}",
        *PASSWORD_CAPTURE_OPTIONS,
        f"/output/{policy_path.name}",
    ]
    _emit(progress, "zeek-running", None, "Analyzing PCAP with Zeek…", f"Docker image: {runtime.docker_image}")
    try:
        _run_zeek_with_activity(
            command, output_path=output_path, progress=progress, runtime_label=runtime.label,
            docker_container=container_name, timeout_seconds=_zeek_timeout_seconds(_size_of(pcap_path)),
            max_output_bytes=_zeek_max_output_bytes(_size_of(pcap_path)), docker=True,
        )
    except RuntimeError as exc:
        message = str(exc)
        if "docker daemon" in message.lower() or "cannot connect" in message.lower():
            raise RuntimeError(
                "Docker was found but is not running. Start Docker Desktop and retry PCAP analysis."
            ) from exc
        raise
    finally:
        if staging is not None:
            shutil.rmtree(staging, ignore_errors=True)


def run_zeek_on_pcap(
    pcap: str | Path,
    output_dir: str | Path | None = None,
    *,
    progress: ProgressCallback | None = None,
) -> tuple[object, Path]:
    """Run Zeek using the resolved runtime and parse the resulting Zeek directory."""
    ensure_detector_package()
    from elevadr_modules.zeek.parser import load_zeek_directory

    pcap_path = Path(pcap).resolve()
    if not pcap_path.exists():
        raise FileNotFoundError(pcap_path)

    if output_dir is None:
        output_path = Path(tempfile.mkdtemp(prefix="elevadr-zeek-"))
    else:
        output_path = Path(output_dir).resolve()
        output_path.mkdir(parents=True, exist_ok=True)

    _emit(progress, "preparing", 1, "Preparing packet capture…", pcap_path.name)
    capture_bytes = _size_of(pcap_path) or 0
    logs_estimate = estimate_logs_bytes(capture_bytes, _zeek_max_output_bytes(capture_bytes))
    check_free_space([
        ("Zeek's logs", output_path, logs_estimate),
        ("the temporary files used while detectors run", Path(tempfile.gettempdir()), int(logs_estimate * ROW_FILE_FACTOR)),
    ])
    runtime = resolve_zeek_runtime()
    if runtime.kind == "docker":
        _run_docker(runtime, pcap_path, output_path, progress)
    else:
        _emit(progress, "runtime-ready", 30, "Native Zeek runtime is ready.", runtime.label)
        _run_native(runtime, pcap_path, output_path, progress)

    _emit(progress, "parsing-zeek", 82, "Parsing Zeek logs…", str(output_path))
    context = load_zeek_directory(output_path)
    return context, output_path


def _main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Inspect the Zeek runtime eleVADR will use")
    parser.add_argument("command", choices=("describe", "digest"), help="describe the runtime, or print the local image digest to pin")
    args = parser.parse_args(argv)
    if args.command == "describe":
        print(describe_zeek_runtime())
        return 0
    try:
        runtime = resolve_zeek_runtime()
    except RuntimeError as exc:
        print(f"ERROR: {exc}")
        return 2
    if runtime.kind != "docker":
        print("The Zeek runtime is native, not Docker; there is no image digest to pin.")
        return 2
    image = _require_docker_image(runtime)
    result = subprocess.run(
        [runtime.command[0], "image", "inspect", "--format", "{{json .RepoDigests}}", image],
        capture_output=True, text=True, check=False, timeout=30,
    )
    digests = json.loads(result.stdout or "[]") if result.returncode == 0 else []
    if not digests:
        print(f"ERROR: image {image} is not available locally (or has no registry digest). Run prepare_zeek_runtime.bat first.")
        return 1
    print(digests[0])
    print("Pin it by adding this line to .elevadr-platform.env:")
    print(f"ELEVADR_ZEEK_IMAGE_DIGEST={digests[0].split('@', 1)[-1]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
