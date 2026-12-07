from __future__ import annotations

import logging
import sys
import threading
import time
from functools import partial

import pytest

from backend.integration import detector_heartbeat as hb
from backend.integration import pcap_analysis
from backend.integration.detector_heartbeat import DetectorHeartbeat, format_elapsed
from backend.integration.pcap_analysis import analyze_pcap_to_report
from backend.tests.test_pcap_analysis_progress import _fake_zeek


def test_elapsed_time_is_readable() -> None:
    assert format_elapsed(0) == "0s"
    assert format_elapsed(42.9) == "42s"
    assert format_elapsed(60) == "1m 00s"
    assert format_elapsed(125) == "2m 05s"


def _collect():
    events: list[tuple[str, int | None, str, str | None]] = []
    return events, lambda *args: events.append(args)


def test_reports_the_running_module_its_elapsed_time_and_the_size_of_the_capture() -> None:
    events, emit = _collect()
    with DetectorHeartbeat(emit, interval=0.05) as heartbeat:
        heartbeat.begin(17, 70, "polling_cadence_disruption", 88, 912_345)
        time.sleep(0.3)
        heartbeat.end()
    assert events, "a module running longer than the interval must be reported"
    stage, value, message, detail = events[-1]
    assert (stage, value, message) == ("detectors", 88, "Running detector modules 17/70…")
    assert detail.startswith("polling_cadence_disruption · ")
    assert "s on this module" in detail
    assert "912,345 connections in the capture" in detail


def test_stays_quiet_for_modules_that_finish_quickly_and_between_modules() -> None:
    events, emit = _collect()
    with DetectorHeartbeat(emit, interval=0.2) as heartbeat:
        for index in range(1, 6):
            heartbeat.begin(index, 5, f"m{index}", 90, 100)
            time.sleep(0.01)
            heartbeat.end()
        time.sleep(0.5)  # nothing is running now
    assert events == []


def test_stops_reporting_when_the_module_ends_and_when_the_stage_exits() -> None:
    events, emit = _collect()
    with DetectorHeartbeat(emit, interval=0.05) as heartbeat:
        heartbeat.begin(1, 2, "slow", 90, 5)
        time.sleep(0.2)
        heartbeat.end()
        seen = len(events)
        time.sleep(0.25)
        assert len(events) == seen
    assert not [t for t in threading.enumerate() if t.name == "detector-heartbeat"], "the thread must not outlive the stage"


def test_a_cancellation_raised_on_the_heartbeat_thread_only_silences_it() -> None:
    calls = []

    def emit(*args):
        calls.append(args)
        raise RuntimeError("analysis canceled")  # what the server's progress callback does after a cancel request

    with DetectorHeartbeat(emit, interval=0.05) as heartbeat:
        heartbeat.begin(1, 2, "slow", 90, 5)
        time.sleep(0.4)  # the analysis thread is unaffected and keeps working
        heartbeat.end()
    assert len(calls) == 1, "after a cancellation the heartbeat must not report again"


def test_logs_a_slow_module(monkeypatch, caplog) -> None:
    clock = iter([100.0, 100.0 + 95.0])
    heartbeat = DetectorHeartbeat(lambda *a: None, clock=lambda: next(clock))
    heartbeat.begin(8, 70, "control_system_enterprise_non_dmz", 87, 1_200_000)
    with caplog.at_level(logging.WARNING, logger="elevadr.analysis"):
        elapsed = heartbeat.end()
    assert elapsed == 95.0
    assert "control_system_enterprise_non_dmz took 1m 35s on 1,200,000 connection(s)" in caplog.text


def test_does_not_log_fast_modules_and_end_without_begin_is_harmless(caplog) -> None:
    heartbeat = DetectorHeartbeat(lambda *a: None)
    assert heartbeat.end() == 0.0
    heartbeat.begin(1, 1, "quick", 90, 10)
    with caplog.at_level(logging.WARNING, logger="elevadr.analysis"):
        heartbeat.end()
    assert caplog.text == ""


# ---- through the real analysis pipeline -------------------------------------------------------------

def _run(tmp_path, monkeypatch, progress):
    fake = _fake_zeek(tmp_path)
    pcap = tmp_path / "capture.pcap"
    pcap.write_bytes(b"fake pcap")
    monkeypatch.setenv("ELEVADR_ZEEK_COMMAND", f'"{sys.executable}" "{fake}"')
    from backend.reference_fixture import representative_profile

    return analyze_pcap_to_report(pcap, representative_profile(), source_filename="capture.pcap", progress=progress)


def _slow_down(monkeypatch, module_id: str, seconds: float) -> None:
    from backend.integration.detector_runtime import ensure_detector_package

    _, modules, _ = ensure_detector_package()
    original = modules[module_id].analyze

    def slow(context):
        time.sleep(seconds)
        return original(context)

    monkeypatch.setattr(modules[module_id], "analyze", slow)


def test_a_slow_detector_is_visibly_working_in_a_real_analysis(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(pcap_analysis, "DetectorHeartbeat", partial(DetectorHeartbeat, interval=0.05))
    _slow_down(monkeypatch, "beaconing_c2_communication", 0.5)
    events: list[tuple[str, int | None, str, str | None]] = []
    report = _run(tmp_path, monkeypatch, lambda *args: events.append(args))
    beats = [e for e in events if e[0] == "detectors" and e[3] and "on this module" in e[3]]
    assert beats, "the slow detector should have been reported while it ran"
    assert all(e[3].startswith("beaconing_c2_communication · ") for e in beats)
    assert "1 connections in the capture" in beats[-1][3]
    assert report["arch_insights"]["analysis_provenance"]["detector_modules_completed"] == 75  # unaffected


def test_cancelling_during_the_stage_still_stops_the_analysis_and_leaves_no_thread(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(pcap_analysis, "DetectorHeartbeat", partial(DetectorHeartbeat, interval=0.05))
    _slow_down(monkeypatch, "beaconing_c2_communication", 0.3)

    class Canceled(RuntimeError):
        pass

    seen = {"detectors": 0}

    def progress(stage, value, message, detail):
        if stage == "detectors" and detail and "on this module" not in detail:
            seen["detectors"] += 1
            if seen["detectors"] > 6:  # the user cancels a few modules in
                raise Canceled("canceled")

    with pytest.raises(Canceled):
        _run(tmp_path, monkeypatch, progress)
    time.sleep(0.2)
    assert not [t for t in threading.enumerate() if t.name == "detector-heartbeat"]
