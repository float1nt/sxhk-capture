from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

from pydantic import ValidationError

from app.pcap import (
    PcapConflictError,
    PcapError,
    PcapTaskManager,
    _counter_delta,
    _build_tcpdump_command,
    _inspect_pcap,
    _parse_tcpdump_stats,
    _pid_matches_task,
    _resolve_capture_path,
    _request_hash,
    _target_hash,
    _validate_run_id,
)


def _write_pcap(path: Path, packet_count: int = 2) -> bytes:
    header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    body = bytearray(header)
    for index in range(packet_count):
        payload = bytes([index + 1, 2, 3, 4])
        body.extend(struct.pack("<IIII", 1, index, len(payload), len(payload)))
        body.extend(payload)
    raw = bytes(body)
    path.write_bytes(raw)
    return raw


def test_inspect_pcap_counts_packets_and_hashes_file(tmp_path: Path) -> None:
    path = tmp_path / "capture.pcap"
    raw = _write_pcap(path, packet_count=2)

    valid, count, digest = _inspect_pcap(path)

    assert valid is True
    assert count == 2
    assert digest == hashlib.sha256(raw).hexdigest()


def test_inspect_pcap_accepts_complete_records_before_truncated_tail(tmp_path: Path) -> None:
    path = tmp_path / "capture.pcap"
    raw = _write_pcap(path, packet_count=2)
    path.write_bytes(raw[:-1])

    valid, count, digest = _inspect_pcap(path)

    assert valid is True
    assert count == 1
    first_packet_end = 24 + 16 + 4
    assert path.stat().st_size == first_packet_end
    assert digest == hashlib.sha256(raw[:first_packet_end]).hexdigest()


def test_tcpdump_command_sets_receive_buffer() -> None:
    command = _build_tcpdump_command(
        "tcpdump",
        "ens35",
        Path("/var/lib/trident/pcap/tr-1/capture.pcap"),
        65536,
        100,
        "10.200.200.213",
    )

    assert command[:8] == [
        "tcpdump",
        "-i",
        "ens35",
        "-s",
        "0",
        "-B",
        "65536",
        "-U",
    ]
    assert command[-4:] == ["-c", "100", "host", "10.200.200.213"]


def test_tcpdump_duration_uses_native_single_window_stop() -> None:
    command = _build_tcpdump_command(
        "tcpdump",
        "ens35",
        Path("/var/lib/trident/pcap/tr-1/capture.pcap"),
        65536,
        100,
        "10.200.200.213",
        duration_sec=120,
    )

    assert ["-G", "120", "-W", "1"] == command[8:12]
    assert any("capture-%Y%m%d%H%M%S.pcap" in item for item in command)


def test_tcpdump_command_combines_multiple_ipv4_targets() -> None:
    command = _build_tcpdump_command(
        "tcpdump",
        "ens35",
        Path("/var/lib/trident/pcap/pcb-1/capture.pcap"),
        65536,
        None,
        ["10.0.0.1", "10.0.0.2"],
        duration_sec=60,
    )

    assert command[-5:] == ["host", "10.0.0.1", "or", "host", "10.0.0.2"]
    assert _target_hash(["10.0.0.1", "10.0.0.2"]) == _target_hash(["10.0.0.1", "10.0.0.2"])


def test_agent_rejects_ipv6_with_structured_error(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("SURICATA_AGENT_TOKEN", "test-token")
    monkeypatch.setenv("PCAP_ROOT", str(tmp_path / "pcap"))
    monkeypatch.setenv("PCAP_STATE_PATH", str(tmp_path / "tasks.json"))
    from app.main import PcapTaskCreateBody, _pcap_validation_error_content

    try:
        PcapTaskCreateBody.model_validate(
            {"run_id": "pcb-1", "target_ips": ["2001:db8::1"], "duration_sec": 60}
        )
    except ValidationError as exc:
        content = _pcap_validation_error_content(exc.errors())
    else:
        raise AssertionError("IPv6 target unexpectedly passed IPv4 validation")

    assert content["error_code"] == "invalid_target_ip"


def test_create_is_idempotent_for_same_run_and_rejects_changed_request(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("PCAP_ROOT", str(tmp_path / "pcap"))
    monkeypatch.setenv("PCAP_STATE_PATH", str(tmp_path / "tasks.json"))
    monkeypatch.setattr("app.pcap._iface_exists", lambda _iface: True)
    monkeypatch.setattr("app.pcap._iface_up", lambda _iface: True)
    manager = PcapTaskManager()
    request = {
        "run_id": "pcb-1",
        "target_ips": ["10.0.0.1", "10.0.0.2"],
        "iface": "ens35",
        "duration_sec": 60,
        "packet_limit": None,
        "max_file_bytes": manager.max_file_bytes,
    }
    manager._tasks["pcap-existing"] = {
        "task_id": "pcap-existing",
        "run_id": "pcb-1",
        "state": "running",
        "request_hash": _request_hash(request),
    }

    assert manager.create({**request, "max_file_bytes": None})["task_id"] == "pcap-existing"

    try:
        manager.create({**request, "duration_sec": 61, "max_file_bytes": None})
    except PcapConflictError as exc:
        assert exc.error_code == "idempotency_conflict"
    else:
        raise AssertionError("changed parameters for the same run_id must be rejected")


def test_resolve_native_duration_output_to_stable_capture_name(tmp_path: Path) -> None:
    task_dir = tmp_path / "run-1"
    task_dir.mkdir()
    generated = task_dir / "capture-20260817120000.pcap"
    generated.write_bytes(b"pcap")

    resolved = _resolve_capture_path(task_dir, task_dir / "capture.pcap")

    assert resolved.name == "capture.pcap"
    assert resolved.read_bytes() == b"pcap"


def test_pid_match_accepts_native_duration_output_template(monkeypatch) -> None:
    task = {
        "pid": 123,
        "file_path": "/var/lib/trident/pcap/tr-1/capture.pcap",
        "command": [
            "tcpdump",
            "-w",
            "/var/lib/trident/pcap/tr-1/capture-%Y%m%d%H%M%S.pcap",
        ],
    }
    monkeypatch.setattr(
        "app.pcap.Path.read_bytes",
        lambda _path: b"/usr/sbin/tcpdump\x00-w\x00/var/lib/trident/pcap/tr-1/capture-%Y%m%d%H%M%S.pcap\x00",
    )

    assert _pid_matches_task(task) is True


def test_pid_match_does_not_match_a_similar_run_directory(monkeypatch) -> None:
    task = {
        "pid": 123,
        "file_path": "/var/lib/trident/pcap/tr-1/capture.pcap",
        "command": ["tcpdump", "-w", "/var/lib/trident/pcap/tr-1/capture.pcap"],
    }
    monkeypatch.setattr(
        "app.pcap.Path.read_bytes",
        lambda _path: b"/usr/sbin/tcpdump\x00-w\x00/var/lib/trident/pcap/tr-10/capture.pcap\x00",
    )

    assert _pid_matches_task(task) is False


def test_tcpdump_buffer_setting_is_bounded(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("PCAP_ROOT", str(tmp_path / "pcap"))
    monkeypatch.setenv("PCAP_STATE_PATH", str(tmp_path / "tasks.json"))
    monkeypatch.setenv("PCAP_TCPDUMP_BUFFER_KB", "999999999")

    manager = PcapTaskManager()

    assert manager.tcpdump_buffer_kb == 262144


def test_parse_tcpdump_stats_keeps_drop_counters_without_raw_log(tmp_path: Path) -> None:
    stderr = tmp_path / "tcpdump.stderr.log"
    stderr.write_text(
        "21092072 packets captured\n"
        "21092255 packets received by filter\n"
        "5 packets dropped by kernel\n",
        encoding="utf-8",
    )

    assert _parse_tcpdump_stats(stderr) == {
        "packets_captured": 21092072,
        "packets_received_by_filter": 21092255,
        "packets_dropped_by_kernel": 5,
        "packets_dropped_by_interface": None,
        "summary_available": True,
    }


def test_counter_delta_marks_interface_counter_reset_as_unknown() -> None:
    assert _counter_delta(
        {"rx_packets": 100, "rx_dropped": 4},
        {"rx_packets": 250, "rx_dropped": 1},
    ) == {"rx_dropped": None, "rx_packets": 150}


def test_restart_marks_active_task_as_agent_lost_and_cleans_process(monkeypatch, tmp_path: Path) -> None:
    state_path = tmp_path / "tasks.json"
    pcap_root = tmp_path / "pcap"
    stale_dir = pcap_root / "run-1"
    stale_dir.mkdir(parents=True)
    (stale_dir / "capture.pcap").write_bytes(b"stale")
    state_path.write_text(
        json.dumps(
            [
                {
                    "task_id": "pcap-1",
                    "run_id": "run-1",
                    "state": "running",
                    "pid": 123,
                    "pgid": 123,
                    "command": ["tcpdump"],
                    "file_path": str(stale_dir / "capture.pcap"),
                }
            ]
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("PCAP_ROOT", str(pcap_root))
    monkeypatch.setenv("PCAP_STATE_PATH", str(state_path))
    monkeypatch.setattr("app.pcap._terminate_orphan_task", lambda task: True)

    manager = PcapTaskManager()
    task = manager.get("pcap-1")

    assert task is not None
    assert task["state"] == "failed"
    assert task["stop_reason"] == "agent_lost"
    assert task["orphan_process_cleaned"] is True
    assert task["orphan_files_cleaned"] is True
    assert not stale_dir.exists()


def test_download_path_rejects_non_successful_task(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("PCAP_ROOT", str(tmp_path / "pcap"))
    monkeypatch.setenv("PCAP_STATE_PATH", str(tmp_path / "tasks.json"))
    manager = PcapTaskManager()
    manager._tasks["pcap-1"] = {
        "task_id": "pcap-1",
        "state": "running",
        "file_path": str(tmp_path / "pcap" / "run-1" / "capture.pcap"),
    }

    try:
        manager.download_path("pcap-1")
    except PcapError as exc:
        assert "not completed" in str(exc)
    else:
        raise AssertionError("running PCAP task must not be downloadable")


def test_run_id_rejects_path_traversal_and_absolute_paths() -> None:
    for run_id in ("../escape", "a/b", "/tmp/escape", "C:\\temp\\escape", ".."):
        try:
            _validate_run_id(run_id)
        except PcapError:
            continue
        raise AssertionError(f"unsafe run_id was accepted: {run_id}")

    assert _validate_run_id("tr-20260814T123456-abcd1234") == "tr-20260814T123456-abcd1234"
    try:
        _validate_run_id("")
    except PcapError:
        return
    raise AssertionError("empty run_id must be rejected")
