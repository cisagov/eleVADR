from __future__ import annotations

import json
import subprocess
import sys
import time
import types
from pathlib import Path

import pytest

from backend.runtime import zeek_runtime as zr

DIGEST = "sha256:" + "ab" * 32
ENV_VARS = (
    "ELEVADR_ZEEK_DOCKER_HARDENING", "ELEVADR_ZEEK_MEMORY", "ELEVADR_ZEEK_CPUS", "ELEVADR_ZEEK_PIDS",
    "ELEVADR_ZEEK_TIMEOUT_SECONDS", "ELEVADR_ZEEK_IMAGE_DIGEST",
)


@pytest.fixture(autouse=True)
def _clean_environment(monkeypatch):
    for name in ENV_VARS:
        monkeypatch.delenv(name, raising=False)


def _pairs(args: list[str]) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {}
    for index, item in enumerate(args):
        if item.startswith("--") and index + 1 < len(args):
            result.setdefault(item, []).append(args[index + 1])
    return result


# ---- container isolation ---------------------------------------------------------------

def test_default_hardening_isolates_the_container() -> None:
    args = zr._docker_hardening_args()
    pairs = _pairs(args)
    assert pairs["--network"] == ["none"]
    assert pairs["--cap-drop"] == ["ALL"]
    assert pairs["--cap-add"] == ["DAC_OVERRIDE"], "only the capability Linux hosts need may be re-added"
    assert pairs["--security-opt"] == ["no-new-privileges"]
    assert pairs["--pids-limit"] == ["512"]
    assert pairs["--memory"] == ["4g"] and pairs["--memory-swap"] == ["4g"]
    assert pairs["--cpus"] == ["2"]
    assert "--privileged" not in args and "--cap-add=ALL" not in args


def test_limits_are_tunable_and_can_be_removed(monkeypatch) -> None:
    monkeypatch.setenv("ELEVADR_ZEEK_MEMORY", "8g")
    monkeypatch.setenv("ELEVADR_ZEEK_CPUS", "0")
    monkeypatch.setenv("ELEVADR_ZEEK_PIDS", "unlimited")
    pairs = _pairs(zr._docker_hardening_args())
    assert pairs["--memory"] == ["8g"] and "--cpus" not in pairs and "--pids-limit" not in pairs
    assert pairs["--network"] == ["none"], "isolation flags are not affected by tuning the limits"


@pytest.mark.parametrize("name,value", [
    ("ELEVADR_ZEEK_MEMORY", "4g --privileged"),
    ("ELEVADR_ZEEK_MEMORY", "--privileged"),
    ("ELEVADR_ZEEK_CPUS", "-1"),
    ("ELEVADR_ZEEK_CPUS", "two"),
    ("ELEVADR_ZEEK_PIDS", "5; rm"),
])
def test_invalid_limits_fail_closed(monkeypatch, name, value) -> None:
    monkeypatch.setenv(name, value)
    with pytest.raises(RuntimeError, match="Invalid"):
        zr._docker_hardening_args()


def test_hardening_can_be_switched_off_for_troubleshooting(monkeypatch) -> None:
    monkeypatch.setenv("ELEVADR_ZEEK_DOCKER_HARDENING", "off")
    assert zr._docker_hardening_args() == []


def test_docker_command_places_every_flag_before_the_image(tmp_path, monkeypatch) -> None:
    """Flags after the image name would be handed to Zeek instead of Docker."""
    captured: dict = {}
    monkeypatch.setattr(zr, "_ensure_docker_image", lambda *_a, **_k: None)
    monkeypatch.setattr(zr, "_run_zeek_with_activity", lambda command, **kwargs: captured.update(command=command, **kwargs))
    runtime = zr.ZeekRuntime(kind="docker", command=("docker",), docker_image="zeek/zeek:9.0.0")
    pcap = tmp_path / "capture.pcap"
    pcap.write_bytes(b"x")
    out = tmp_path / "out"
    out.mkdir()

    zr._run_docker(runtime, pcap, out, None)

    command = captured["command"]
    image_at = command.index("zeek/zeek:9.0.0")
    assert command[:2] == ["docker", "run"]
    for flag in ("--network", "--cap-drop", "--security-opt", "--memory", "--pids-limit", "--rm", "--name"):
        assert command.index(flag) < image_at, flag
    assert command[image_at + 1:image_at + 3] == ["zeek", "-r"]
    assert not any(item.startswith("--") and item not in ("--rm",) for item in command[image_at + 1:])
    assert captured["timeout_seconds"] == zr.DEFAULT_ZEEK_TIMEOUT_SECONDS
    assert captured["docker_container"].startswith("elevadr-zeek-")


# ---- run-time deadline ----------------------------------------------------------------------

def test_timeout_setting_parsing(monkeypatch) -> None:
    assert zr._zeek_timeout_seconds() == 3600.0
    for raw, expected in (("120", 120.0), ("0", None), ("-5", None), ("garbage", 3600.0), (" 2.5 ", 2.5)):
        monkeypatch.setenv("ELEVADR_ZEEK_TIMEOUT_SECONDS", raw)
        assert zr._zeek_timeout_seconds() == expected, raw


def test_a_run_that_exceeds_the_deadline_is_stopped(tmp_path, monkeypatch) -> None:
    stopped: list[tuple] = []
    monkeypatch.setattr(zr, "_stop_zeek_container", lambda docker, name: stopped.append((docker, name)))
    started = time.monotonic()
    with pytest.raises(zr.ZeekTimeout, match="time limit"):
        zr._run_zeek_with_activity(
            [sys.executable, "-c", "import time; time.sleep(60)"],
            output_path=tmp_path, progress=None, cwd=tmp_path, heartbeat_seconds=0.05,
            docker_container="elevadr-zeek-test", timeout_seconds=0.3,
        )
    assert time.monotonic() - started < 20, "the child process must be terminated, not waited for"
    assert stopped and stopped[0][1] == "elevadr-zeek-test", "the container must be stopped too"


def test_a_run_within_the_deadline_is_unaffected(tmp_path) -> None:
    zr._run_zeek_with_activity(
        [sys.executable, "-c", "pass"], output_path=tmp_path, progress=None, cwd=tmp_path,
        heartbeat_seconds=0.05, timeout_seconds=30,
    )


def test_timeout_is_a_runtime_error_so_existing_job_handling_applies() -> None:
    assert issubclass(zr.ZeekTimeout, RuntimeError)


# ---- image digest pinning -----------------------------------------------------------------------

def _fake_inspect(monkeypatch, *, digests: list[str], returncode: int = 0) -> list[list[str]]:
    calls: list[list[str]] = []

    def run(command, **_kwargs):
        calls.append(list(command))
        return types.SimpleNamespace(returncode=returncode, stdout=json.dumps(digests), stderr="")

    monkeypatch.setattr(subprocess, "run", run)
    return calls


def _runtime() -> zr.ZeekRuntime:
    return zr.ZeekRuntime(kind="docker", command=("docker",), docker_image="zeek/zeek:9.0.0")


def test_no_digest_configured_means_no_extra_docker_call(monkeypatch) -> None:
    calls = _fake_inspect(monkeypatch, digests=[])
    zr._verify_image_digest(_runtime())
    assert calls == []


def test_matching_digest_passes(monkeypatch) -> None:
    monkeypatch.setenv("ELEVADR_ZEEK_IMAGE_DIGEST", DIGEST)
    calls = _fake_inspect(monkeypatch, digests=["zeek/zeek@" + DIGEST])
    zr._verify_image_digest(_runtime())
    assert calls[0][:3] == ["docker", "image", "inspect"]


def test_changed_image_is_refused(monkeypatch) -> None:
    monkeypatch.setenv("ELEVADR_ZEEK_IMAGE_DIGEST", DIGEST)
    _fake_inspect(monkeypatch, digests=["zeek/zeek@sha256:" + "cd" * 32])
    with pytest.raises(RuntimeError, match="does not match the pinned digest"):
        zr._verify_image_digest(_runtime())


def test_locally_built_image_without_a_registry_digest_is_refused(monkeypatch) -> None:
    monkeypatch.setenv("ELEVADR_ZEEK_IMAGE_DIGEST", DIGEST)
    _fake_inspect(monkeypatch, digests=[])
    with pytest.raises(RuntimeError, match="does not match"):
        zr._verify_image_digest(_runtime())


def test_malformed_digest_setting_and_inspect_failure_are_errors(monkeypatch) -> None:
    monkeypatch.setenv("ELEVADR_ZEEK_IMAGE_DIGEST", "latest")
    with pytest.raises(RuntimeError, match="sha256"):
        zr._verify_image_digest(_runtime())
    monkeypatch.setenv("ELEVADR_ZEEK_IMAGE_DIGEST", DIGEST)
    _fake_inspect(monkeypatch, digests=[], returncode=1)
    with pytest.raises(RuntimeError, match="Could not inspect"):
        zr._verify_image_digest(_runtime())


def test_digest_is_verified_before_zeek_is_started(tmp_path, monkeypatch) -> None:
    order: list[str] = []
    monkeypatch.setattr(zr, "_ensure_docker_image", lambda *_a, **_k: order.append("ensure"))
    monkeypatch.setattr(zr, "_verify_image_digest", lambda *_a, **_k: order.append("verify"))
    monkeypatch.setattr(zr, "_run_zeek_with_activity", lambda *_a, **_k: order.append("run"))
    pcap = tmp_path / "c.pcap"
    pcap.write_bytes(b"x")
    zr._run_docker(_runtime(), pcap, tmp_path, None)
    assert order == ["ensure", "verify", "run"]


def test_policy_file_is_still_mounted_and_pcap_is_read_only(tmp_path, monkeypatch) -> None:
    captured: dict = {}
    monkeypatch.setattr(zr, "_ensure_docker_image", lambda *_a, **_k: None)
    monkeypatch.setattr(zr, "_run_zeek_with_activity", lambda command, **_k: captured.update(command=command))
    pcap = tmp_path / "c.pcap"
    pcap.write_bytes(b"x")
    zr._run_docker(_runtime(), pcap, tmp_path, None)
    command = captured["command"]
    assert any(item.endswith(":/input:ro") for item in command)
    assert any(item.endswith(":/output") for item in command)
    assert Path(zr.RUNTIME_POLICY).name in command[-1]
