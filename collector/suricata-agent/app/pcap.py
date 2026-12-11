from __future__ import annotations

import json
import hashlib
import os
import re
import shutil
import signal
import struct
import subprocess
import threading
import time
import uuid
from datetime import datetime, timezone
from ipaddress import IPv4Address
from pathlib import Path
from typing import Any


_PCAP_MAGIC = {
    bytes.fromhex("d4c3b2a1"),
    bytes.fromhex("a1b2c3d4"),
    bytes.fromhex("4d3cb2a1"),
    bytes.fromhex("a1b23c4d"),
}
_SAFE_RUN_ID = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
_TCPDUMP_STAT_PATTERNS = {
    "packets_captured": re.compile(r"(?im)^\s*(\d+)\s+packets captured\s*$"),
    "packets_received_by_filter": re.compile(r"(?im)^\s*(\d+)\s+packets received by filter\s*$"),
    "packets_dropped_by_kernel": re.compile(r"(?im)^\s*(\d+)\s+packets dropped by kernel\s*$"),
    "packets_dropped_by_interface": re.compile(r"(?im)^\s*(\d+)\s+packets dropped by interface\s*$"),
}
_INTERFACE_COUNTER_NAMES = (
    "rx_packets",
    "rx_bytes",
    "rx_dropped",
    "rx_errors",
    "rx_missed_errors",
    "tx_packets",
    "tx_bytes",
    "tx_dropped",
    "tx_errors",
)


class PcapError(RuntimeError):
    pass


class PcapConflictError(PcapError):
    def __init__(self, message: str, *, error_code: str) -> None:
        super().__init__(message)
        self.error_code = error_code


class PcapBusyError(PcapConflictError):
    def __init__(self, message: str) -> None:
        super().__init__(message, error_code="resource_busy")


def _validate_run_id(run_id: str) -> str:
    if not _SAFE_RUN_ID.fullmatch(run_id):
        raise PcapError("run_id must contain only letters, numbers, '_' or '-' and be at most 128 characters")
    return run_id


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _int_env(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


def _iface_exists(iface: str) -> bool:
    return (Path("/sys/class/net") / iface).exists()


def _iface_up(iface: str) -> bool:
    try:
        return (Path("/sys/class/net") / iface / "operstate").read_text(encoding="ascii").strip().lower() == "up"
    except OSError:
        return False


def _build_tcpdump_command(
    tcpdump_bin: str,
    iface: str,
    pcap_path: Path,
    buffer_kb: int,
    packet_limit: int | None,
    target_ips: list[str] | str,
    duration_sec: int | None = None,
) -> list[str]:
    """Build a bounded-buffer tcpdump command for live PCAP capture."""
    output_path = pcap_path
    command = [
        tcpdump_bin,
        "-i",
        iface,
        "-s",
        "0",
        "-B",
        str(buffer_kb),
        "-U",
    ]
    # Let tcpdump own the duration stop when possible. With -W 1 it closes
    # the time-window file and exits normally instead of breaking libpcap's
    # loop from the outside, giving the capture loop a clean final batch.
    if duration_sec is not None:
        output_path = pcap_path.with_name("capture-%Y%m%d%H%M%S.pcap")
        command.extend(["-G", str(duration_sec), "-W", "1"])
    command.extend(["-w", str(output_path)])
    if packet_limit is not None:
        command.extend(["-c", str(packet_limit)])
    ips = [target_ips] if isinstance(target_ips, str) else list(target_ips)
    for index, ip in enumerate(ips):
        if index:
            command.append("or")
        command.extend(["host", ip])
    return command


def _target_hash(target_ips: list[str]) -> str:
    payload = "ipv4-host-set-v1\n" + "\n".join(target_ips)
    return hashlib.sha256(payload.encode("ascii")).hexdigest()


def _request_hash(payload: dict[str, Any]) -> str:
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _capture_file_bytes(task_dir: Path) -> int:
    total = 0
    for path in task_dir.glob("capture*.pcap"):
        try:
            total += path.stat().st_size
        except OSError:
            continue
    return total


def _resolve_capture_path(task_dir: Path, final_path: Path) -> Path:
    """Normalize a native duration capture file to capture.pcap."""
    if final_path.exists():
        return final_path
    candidates = sorted(
        task_dir.glob("capture-*.pcap"),
        key=lambda item: item.stat().st_mtime_ns if item.exists() else 0,
    )
    if not candidates:
        return final_path
    selected = candidates[-1]
    selected.replace(final_path)
    for extra in candidates[:-1]:
        extra.unlink(missing_ok=True)
    return final_path


def _parse_tcpdump_stats(path: Path) -> dict[str, Any]:
    """Extract compact counters from tcpdump's final stderr summary.

    The raw stderr file is intentionally disposable.  These counters are the
    durable diagnostic record needed to distinguish a clean capture from a
    capture-buffer drop.
    """
    stats: dict[str, Any] = {
        "packets_captured": None,
        "packets_received_by_filter": None,
        "packets_dropped_by_kernel": None,
        "packets_dropped_by_interface": None,
        "summary_available": False,
    }
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return stats
    for name, pattern in _TCPDUMP_STAT_PATTERNS.items():
        match = pattern.search(text)
        if match:
            stats[name] = int(match.group(1))
    stats["summary_available"] = any(value is not None for key, value in stats.items() if key != "summary_available")
    return stats


def _read_interface_counters(iface: str) -> dict[str, int]:
    """Read best-effort Linux interface counters without invoking ethtool."""
    statistics_dir = Path("/sys/class/net") / iface / "statistics"
    counters: dict[str, int] = {}
    for name in _INTERFACE_COUNTER_NAMES:
        try:
            counters[name] = int((statistics_dir / name).read_text(encoding="ascii").strip())
        except (OSError, ValueError):
            continue
    return counters


def _counter_delta(start: dict[str, int], end: dict[str, int]) -> dict[str, int | None]:
    """Calculate counter deltas, preserving resets as unknown instead of negative."""
    keys = set(start) | set(end)
    return {
        key: (end[key] - start[key] if key in start and key in end and end[key] >= start[key] else None)
        for key in sorted(keys)
    }


def _inspect_pcap(path: Path) -> tuple[bool, int, str | None]:
    """Inspect classic libpcap records and remove a truncated final record.

    tcpdump may leave a short final record header/payload after SIGINT.  The
    complete records before that point are still readable.  Truncate the
    incomplete tail so the on-disk file, packet count, and SHA-256 all refer
    to the same durable PCAP bytes before the file is archived.
    """
    digest = hashlib.sha256()
    try:
        with path.open("r+b") as stream:
            header = stream.read(24)
            if len(header) != 24 or header[:4] not in _PCAP_MAGIC:
                return False, 0, None
            little_endian = header[:4] in {
                bytes.fromhex("d4c3b2a1"),
                bytes.fromhex("4d3cb2a1"),
            }
            endian = "<" if little_endian else ">"
            version_major, version_minor = struct.unpack_from(f"{endian}HH", header, 4)
            if version_major != 2 or version_minor < 0:
                return False, 0, None
            digest.update(header)
            packet_count = 0
            valid_offset = stream.tell()
            while True:
                record_header = stream.read(16)
                if not record_header:
                    break
                if len(record_header) != 16:
                    break
                included_length = struct.unpack_from(f"{endian}I", record_header, 8)[0]
                payload = stream.read(included_length)
                if len(payload) != included_length:
                    break
                digest.update(record_header)
                digest.update(payload)
                packet_count += 1
                valid_offset = stream.tell()
            if stream.tell() != valid_offset:
                stream.truncate(valid_offset)
            return True, packet_count, digest.hexdigest()
    except OSError:
        return False, 0, None


def _pid_matches_task(task: dict[str, Any]) -> bool:
    """Avoid signalling a reused PID that is not the original tcpdump."""
    try:
        pid = int(task.get("pid") or 0)
    except (TypeError, ValueError):
        return False
    if pid <= 0:
        return False
    try:
        raw_argv = [
            item.decode("utf-8", errors="replace")
            for item in Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\x00")
            if item
        ]
    except OSError:
        return False
    command = task.get("command") or []
    binary = Path(str(command[0])).name if command else "tcpdump"
    file_path = str(task.get("file_path") or "")
    if not file_path:
        return False
    if not raw_argv:
        return False
    binary_matches = Path(raw_argv[0]).name == binary

    def argument_after_w(arguments: list[Any]) -> str | None:
        for index, argument in enumerate(arguments):
            if str(argument) == "-w" and index + 1 < len(arguments):
                return str(arguments[index + 1])
        return None

    # Prefer an exact -w argument. This handles duration templates without
    # allowing a task directory such as tr-1 to match tr-10 by substring.
    expected_output = argument_after_w(command)
    actual_output = argument_after_w(raw_argv)
    if expected_output and actual_output:
        return binary_matches and actual_output == expected_output

    # Compatibility fallback for old persisted tasks without -w metadata:
    # compare path components rather than raw substrings.
    expected_dir = Path(file_path).parent
    for argument in raw_argv:
        try:
            candidate = Path(argument)
            if candidate.parent == expected_dir:
                return binary_matches
        except (OSError, ValueError):
            continue
    return False


def _terminate_orphan_task(task: dict[str, Any]) -> bool:
    if os.name == "nt" or not _pid_matches_task(task):
        return False
    try:
        pid = int(task.get("pid") or 0)
        pgid = int(task.get("pgid") or os.getpgid(pid))
    except (OSError, TypeError, ValueError):
        return False
    try:
        current_pgid = os.getpgrp()
    except OSError:
        current_pgid = -1
    target_group = pgid > 1 and pgid != current_pgid
    for sig, wait_sec in ((signal.SIGINT, 5), (signal.SIGTERM, 2), (signal.SIGKILL, 2)):
        try:
            if target_group:
                os.killpg(pgid, sig)
            else:
                os.kill(pid, sig)
        except OSError:
            pass
        deadline = time.monotonic() + wait_sec
        while time.monotonic() < deadline:
            try:
                os.kill(pid, 0)
            except OSError:
                return True
            time.sleep(0.1)
    try:
        os.kill(pid, 0)
    except OSError:
        return True
    return False


class PcapTaskManager:
    """Capture-side asynchronous PCAP task manager.

    The manager deliberately owns the resource lock and the final file path on
    the capture host. Backend workers only submit and poll a task; they do not
    hold a thread open while tcpdump is collecting packets.
    """

    def __init__(self) -> None:
        self.root = Path(os.getenv("PCAP_ROOT", "/var/lib/trident/pcap"))
        self.state_path = Path(os.getenv("PCAP_STATE_PATH", str(self.root / "tasks.json")))
        self.default_iface = os.getenv("PCAP_IFACE", os.getenv("SURICATA_IFACE", "eth0"))
        self.tcpdump_bin = os.getenv("PCAP_TCPDUMP_BIN", "tcpdump")
        self.max_duration_sec = _int_env("PCAP_MAX_DURATION_SEC", 3600)
        self.max_packets = _int_env("PCAP_MAX_PACKETS", 10_000_000)
        self.max_file_bytes = _int_env("PCAP_MAX_FILE_BYTES", 2 * 1024 * 1024 * 1024)
        self.max_target_ips = max(1, _int_env("PCAP_MAX_TARGET_IPS_PER_BATCH", 256))
        self.max_bpf_length = max(64, _int_env("PCAP_MAX_BPF_LENGTH", 16384))
        self.min_free_bytes = _int_env("PCAP_MIN_FREE_BYTES", 10 * 1024 * 1024 * 1024)
        self.drain_timeout_sec = min(
            30.0,
            max(1.0, float(os.getenv("PCAP_DRAIN_TIMEOUT_SEC", "8"))),
        )
        # tcpdump -B is in KiB. Bound the setting so a bad deployment value
        # cannot reserve an unbounded amount of the capture host's memory.
        self.tcpdump_buffer_kb = min(
            262144,
            max(1, _int_env("PCAP_TCPDUMP_BUFFER_KB", 65536)),
        )
        self.poll_interval_sec = max(0.2, float(os.getenv("PCAP_POLL_INTERVAL_SEC", "0.5")))
        self._lock = threading.RLock()
        self._tasks: dict[str, dict[str, Any]] = {}
        self._processes: dict[str, subprocess.Popen[bytes]] = {}
        self._load_state()

    def _load_state(self) -> None:
        try:
            raw = json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            raw = []
        if not isinstance(raw, list):
            return
        changed = False
        for item in raw:
            if not isinstance(item, dict) or not item.get("task_id"):
                continue
            task = dict(item)
            if task.get("state") in {"queued", "starting", "running", "cancelling"}:
                cleaned = _terminate_orphan_task(task)
                task["state"] = "failed"
                task["error"] = "agent restarted while task was running"
                task["finished_at"] = _now_iso()
                task["stop_reason"] = "agent_lost"
                task["orphan_process_cleaned"] = cleaned
                task_dir = self._task_dir(task)
                if task_dir is not None:
                    shutil.rmtree(task_dir, ignore_errors=True)
                    task["orphan_files_cleaned"] = True
                diagnostics = dict(task.get("capture_diagnostics") or {})
                diagnostics["process"] = {
                    "return_code": None,
                    "duration_ms": None,
                    "termination": "agent_restart",
                }
                task["capture_diagnostics"] = diagnostics
                changed = True
            self._tasks[str(task["task_id"])] = task
        if changed:
            self._persist_locked()

    def _task_dir(self, task: dict[str, Any]) -> Path | None:
        """Return a task directory only when it is safely below PCAP_ROOT."""
        file_path = str(task.get("file_path") or "")
        if not file_path:
            return None
        root = self.root.resolve()
        task_dir = Path(file_path).resolve().parent
        try:
            task_dir.relative_to(root)
        except ValueError:
            return None
        return task_dir

    def _persist_locked(self) -> None:
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.state_path.with_name(f".{self.state_path.name}.tmp")
        tmp.write_text(
            json.dumps(list(self._tasks.values()), ensure_ascii=False, indent=2, default=str),
            encoding="utf-8",
        )
        tmp.replace(self.state_path)

    def _disk_free(self) -> int:
        target = self.root if self.root.exists() else self.root.parent
        return int(shutil.disk_usage(target).free)

    def readiness(self, iface: str | None = None) -> dict[str, Any]:
        target_iface = str(iface or self.default_iface).strip()
        try:
            free = self._disk_free()
        except OSError as exc:
            return {"ready": False, "iface": target_iface, "error": str(exc)}
        tcpdump_path = shutil.which(self.tcpdump_bin) or self.tcpdump_bin
        tcpdump_available = bool(shutil.which(self.tcpdump_bin) or Path(self.tcpdump_bin).exists())
        return {
            "ready": bool(
                _iface_exists(target_iface)
                and _iface_up(target_iface)
                and tcpdump_available
                and free >= self.min_free_bytes
            ),
            "iface": target_iface,
            "iface_exists": _iface_exists(target_iface),
            "iface_up": _iface_up(target_iface),
            "tcpdump": tcpdump_path,
            "tcpdump_available": tcpdump_available,
            "disk_free_bytes": free,
            "min_free_bytes": self.min_free_bytes,
            "active_tasks": sum(
                1 for task in self._tasks.values() if task.get("state") in {"starting", "running", "cancelling"}
            ),
        }

    def create(self, payload: dict[str, Any]) -> dict[str, Any]:
        task_id = f"pcap-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S')}-{uuid.uuid4().hex[:8]}"
        run_id = str(payload.get("run_id") or "").strip()
        raw_targets = list(payload.get("target_ips") or [])
        legacy_ip = str(payload.get("ip") or "").strip()
        if legacy_ip:
            raw_targets.append(legacy_ip)
        target_ips: list[str] = []
        seen_targets: set[str] = set()
        for value in raw_targets:
            try:
                normalized = str(IPv4Address(str(value).strip()))
            except ValueError as exc:
                raise PcapError(f"target_ips contains an invalid IPv4 address: {value}") from exc
            if normalized not in seen_targets:
                target_ips.append(normalized)
                seen_targets.add(normalized)
        target_ips.sort(key=lambda value: int(IPv4Address(value)))
        if not target_ips:
            raise PcapError("target_ips must contain at least one IPv4 address")
        if len(target_ips) > self.max_target_ips:
            raise PcapError(f"target_ips exceeds the maximum of {self.max_target_ips}")
        bpf_expression = " or ".join(f"host {value}" for value in target_ips)
        if len(bpf_expression) > self.max_bpf_length:
            raise PcapError(f"generated BPF exceeds the maximum length of {self.max_bpf_length}")
        iface = str(payload.get("iface") or self.default_iface).strip()
        run_id = _validate_run_id(run_id)
        if not iface or not _iface_exists(iface):
            raise PcapError(f"capture interface is not available: {iface}")
        if not _iface_up(iface):
            raise PcapError(f"capture interface is not UP: {iface}")

        duration = payload.get("duration_sec")
        packet_limit = payload.get("max_packets")
        if packet_limit is None:
            packet_limit = payload.get("packet_limit")
        file_limit = payload.get("max_file_bytes") or self.max_file_bytes
        duration = int(duration) if duration is not None else None
        packet_limit = int(packet_limit) if packet_limit is not None else None
        file_limit = int(file_limit)
        if duration is None and packet_limit is None:
            raise PcapError("duration_sec or packet_limit is required")
        if duration is not None and not 1 <= duration <= self.max_duration_sec:
            raise PcapError(f"duration_sec must be between 1 and {self.max_duration_sec}")
        if packet_limit is not None and not 1 <= packet_limit <= self.max_packets:
            raise PcapError(f"packet_limit must be between 1 and {self.max_packets}")
        if not 1 <= file_limit <= self.max_file_bytes:
            raise PcapError(f"max_file_bytes must be between 1 and {self.max_file_bytes}")
        normalized_request = {
            "run_id": run_id,
            "target_ips": target_ips,
            "iface": iface,
            "duration_sec": duration,
            "packet_limit": packet_limit,
            "max_file_bytes": file_limit,
        }
        request_hash = _request_hash(normalized_request)

        with self._lock:
            same_run = next(
                (task for task in self._tasks.values() if task.get("run_id") == run_id),
                None,
            )
            if same_run is not None:
                if str(same_run.get("request_hash") or "") == request_hash:
                    return dict(same_run)
                raise PcapConflictError(
                    f"run_id {run_id} already exists with different capture parameters",
                    error_code="idempotency_conflict",
                )
            for task in self._tasks.values():
                if task.get("iface") == iface and task.get("state") in {"starting", "running", "cancelling"}:
                    raise PcapBusyError(f"interface {iface} already has an active PCAP task")
            if not shutil.which(self.tcpdump_bin) and not Path(self.tcpdump_bin).exists():
                raise PcapError(f"tcpdump executable not found: {self.tcpdump_bin}")
            self.root.mkdir(parents=True, exist_ok=True)
            disk_free_start = self._disk_free()
            if disk_free_start < self.min_free_bytes + min(file_limit, self.max_file_bytes):
                raise PcapError("insufficient disk space for PCAP task")

            task_dir = self.root / run_id
            if task_dir.exists():
                shutil.rmtree(task_dir)
            task_dir.mkdir(parents=True, exist_ok=True)
            pcap_path = task_dir / "capture.pcap"
            stderr_path = task_dir / "tcpdump.stderr.log"
            command = _build_tcpdump_command(
                self.tcpdump_bin,
                iface,
                pcap_path,
                self.tcpdump_buffer_kb,
                packet_limit,
                target_ips,
                duration,
            )
            task = {
                "task_id": task_id,
                "run_id": run_id,
                "ip": target_ips[0],
                "target_ips": target_ips,
                "target_count": len(target_ips),
                "target_hash": _target_hash(target_ips),
                "request_hash": request_hash,
                "iface": iface,
                "duration_sec": duration,
                "packet_limit": packet_limit,
                "max_file_bytes": file_limit,
                "state": "starting",
                "created_at": _now_iso(),
                "started_at": None,
                "finished_at": None,
                "last_heartbeat_at": _now_iso(),
                "stop_reason": None,
                "packet_count": 0,
                "file_bytes": 0,
                "file_path": str(pcap_path),
                "command": command,
                "tcpdump_buffer_kb": self.tcpdump_buffer_kb,
                "capture_phase": "capturing",
                "capture_diagnostics": {
                    "schema_version": 1,
                    "tcpdump": {
                        "packets_captured": None,
                        "packets_received_by_filter": None,
                        "packets_dropped_by_kernel": None,
                        "packets_dropped_by_interface": None,
                        "summary_available": False,
                    },
                    "interface": {
                        "name": iface,
                        "counters_start": _read_interface_counters(iface),
                        "counters_end": {},
                        "counters_delta": {},
                    },
                    "disk": {
                        "free_bytes_start": disk_free_start,
                        "free_bytes_min": disk_free_start,
                        "free_bytes_end": None,
                    },
                    "process": {
                        "return_code": None,
                        "duration_ms": None,
                        "pid": None,
                    },
                    "pcap": {
                        "readable": None,
                        "packet_count": 0,
                        "file_bytes": 0,
                        "sha256": None,
                    },
                    "drain": {
                        "requested": False,
                        "method": None,
                        "started_at": None,
                        "finished_at": None,
                        "process_exited": None,
                        "timed_out": False,
                    },
                },
                "error": None,
            }
            self._tasks[task_id] = task
            self._persist_locked()
            try:
                stderr = stderr_path.open("wb")
                process = subprocess.Popen(
                    command,
                    stdout=subprocess.DEVNULL,
                    stderr=stderr,
                    start_new_session=(os.name != "nt"),
                )
            except OSError as exc:
                stderr_path.unlink(missing_ok=True)
                shutil.rmtree(task_dir, ignore_errors=True)
                self._tasks.pop(task_id, None)
                self._persist_locked()
                raise PcapError(f"failed to start tcpdump: {exc}") from exc
            task["state"] = "running"
            task["started_at"] = _now_iso()
            task["pid"] = process.pid
            task["capture_diagnostics"]["process"]["pid"] = process.pid
            if os.name != "nt":
                try:
                    task["pgid"] = os.getpgid(process.pid)
                except OSError:
                    task["pgid"] = None
            self._processes[task_id] = process
            self._persist_locked()
            threading.Thread(target=self._watch, args=(task_id, process, stderr), daemon=True).start()
            return dict(task)

    def _touch_heartbeat(self, task_id: str, *, persist: bool = False) -> None:
        with self._lock:
            task = self._tasks.get(task_id)
            if task is None:
                return
            task["last_heartbeat_at"] = _now_iso()
            if persist:
                self._persist_locked()

    def _watch(self, task_id: str, process: subprocess.Popen[bytes], stderr: Any) -> None:
        started = time.monotonic()
        stderr_path = Path(str(getattr(stderr, "name", "")))
        last_persist = 0.0
        persist_every = max(2.0, self.poll_interval_sec)
        reason: str | None = None
        try:
            while process.poll() is None:
                time.sleep(self.poll_interval_sec)
                next_reason: str | None = None
                with self._lock:
                    task = self._tasks.get(task_id)
                    if task is None:
                        return
                    path = Path(str(task["file_path"]))
                    task["last_heartbeat_at"] = _now_iso()
                    task["file_bytes"] = _capture_file_bytes(path.parent)
                    diagnostics = task.setdefault("capture_diagnostics", {})
                    disk_diagnostics = diagnostics.setdefault("disk", {})
                    try:
                        free_bytes = self._disk_free()
                    except OSError:
                        free_bytes = None
                    if free_bytes is not None:
                        current_min = disk_diagnostics.get("free_bytes_min")
                        disk_diagnostics["free_bytes_min"] = (
                            free_bytes if current_min is None else min(int(current_min), free_bytes)
                        )
                    native_duration = "-G" in list(task.get("command") or [])
                    duration_value = task.get("duration_sec")
                    duration_deadline = (
                        int(duration_value) + (self.drain_timeout_sec if native_duration else 0)
                        if duration_value
                        else None
                    )
                    if (
                        duration_deadline is not None
                        and time.monotonic() - started >= duration_deadline
                    ):
                        next_reason = "duration_limit"
                    elif task["file_bytes"] >= int(task["max_file_bytes"]):
                        next_reason = "file_size_limit"
                    elif free_bytes is not None and free_bytes < self.min_free_bytes:
                        next_reason = "disk_space_low"
                    now = time.monotonic()
                    if next_reason or now - last_persist >= persist_every:
                        self._persist_locked()
                        last_persist = now

                if next_reason:
                    reason = next_reason
                    self._mark_draining(task_id, method="signal")
                    self._stop_process(process, task_id=task_id, drain_timeout_sec=self.drain_timeout_sec)
                    break
        finally:
            return_code = process.poll()
            if return_code is None:
                self._wait_with_heartbeat(process, task_id, timeout=10.0)
                return_code = process.poll()
            try:
                stderr.close()
            except Exception:
                pass
        tcpdump_stats = _parse_tcpdump_stats(stderr_path)

        # PCAP inspection can read and hash a large file.  Snapshot the path
        # under the lock, then inspect outside it so status/cancel/list remain
        # responsive during large-file validation. Keep the heartbeat alive so
        # Backend does not treat a long SHA-256 as agent_lost.
        with self._lock:
            task = self._tasks.get(task_id)
            if task is not None:
                task["capture_phase"] = "draining"
                drain = dict((task.get("capture_diagnostics") or {}).get("drain") or {})
                if not drain.get("method"):
                    drain.update(
                        {
                            "method": "native_duration"
                            if "-G" in list(task.get("command") or [])
                            else "natural_exit",
                            "started_at": _now_iso(),
                        }
                    )
                task.setdefault("capture_diagnostics", {})["drain"] = drain
                self._persist_locked()
                task["capture_phase"] = "finalizing"
                self._persist_locked()
            snapshot = dict(task or {})
        path = Path(str(snapshot.get("file_path") or ""))
        if not snapshot or not str(snapshot.get("file_path") or ""):
            return
        path = _resolve_capture_path(path.parent, path)
        stop_pulse = threading.Event()

        def pulse_heartbeat() -> None:
            self._touch_heartbeat(task_id)
            while not stop_pulse.wait(1.0):
                self._touch_heartbeat(task_id)

        pulser = threading.Thread(target=pulse_heartbeat, name=f"pcap-heartbeat-{task_id}", daemon=True)
        pulser.start()
        try:
            pcap_valid, packet_count, sha256 = _inspect_pcap(path)
        finally:
            stop_pulse.set()

        with self._lock:
            task = self._tasks.get(task_id)
            self._processes.pop(task_id, None)
            if task is None:
                return
            path = Path(str(task["file_path"]))
            path = _resolve_capture_path(path.parent, path)
            task["file_path"] = str(path)
            task["packet_count"] = packet_count
            task["file_bytes"] = path.stat().st_size if path.exists() else 0
            task["pcap_readable"] = pcap_valid
            task["sha256"] = sha256
            task["finished_at"] = _now_iso()
            task["last_heartbeat_at"] = task["finished_at"]
            try:
                disk_free_end = self._disk_free()
            except OSError:
                disk_free_end = None
            interface_counters_end = _read_interface_counters(str(task.get("iface") or ""))
            diagnostics = task.setdefault("capture_diagnostics", {})
            diagnostics["tcpdump"] = tcpdump_stats
            diagnostics["interface"] = {
                "name": task.get("iface"),
                "counters_start": dict((diagnostics.get("interface") or {}).get("counters_start") or {}),
                "counters_end": interface_counters_end,
                "counters_delta": _counter_delta(
                    dict((diagnostics.get("interface") or {}).get("counters_start") or {}),
                    interface_counters_end,
                ),
            }
            disk_diagnostics = diagnostics.setdefault("disk", {})
            disk_diagnostics["free_bytes_end"] = disk_free_end
            if disk_free_end is not None:
                current_min = disk_diagnostics.get("free_bytes_min")
                disk_diagnostics["free_bytes_min"] = (
                    disk_free_end if current_min is None else min(int(current_min), disk_free_end)
                )
            diagnostics["process"] = {
                "return_code": return_code,
                "duration_ms": max(0, int((time.monotonic() - started) * 1000)),
                "pid": process.pid,
            }
            drain = diagnostics.setdefault("drain", {})
            drain["finished_at"] = task["finished_at"]
            drain["process_exited"] = return_code is not None
            drain["timed_out"] = return_code is None
            diagnostics["pcap"] = {
                "readable": pcap_valid,
                "packet_count": packet_count,
                "file_bytes": task["file_bytes"],
                "sha256": sha256,
            }
            if (
                reason is None
                and task.get("duration_sec")
                and return_code == 0
                and "-G" in list(task.get("command") or [])
            ):
                reason = "duration_limit"
            if reason is None and task.get("duration_sec") and time.monotonic() - started >= int(task["duration_sec"]):
                reason = "duration_limit"
            if reason is None and task.get("packet_limit") and packet_count >= int(task["packet_limit"]):
                reason = "packet_limit"
            drain = diagnostics.setdefault("drain", {})
            if reason == "duration_limit" and not drain.get("requested"):
                drain.update(
                    {
                        "method": "native_duration",
                        "started_at": task.get("started_at"),
                    }
                )
            task["stop_reason"] = reason
            process_still_running = process.poll() is None
            if process_still_running:
                task["state"] = "failed"
                task["stop_reason"] = "process_error"
                task["error"] = "tcpdump did not exit after the termination deadline"
            elif task.get("state") == "cancelling":
                task["state"] = "cancelled"
                task["stop_reason"] = "cancelled"
            elif reason == "disk_space_low":
                task["state"] = "failed"
                task["error"] = "disk space dropped below the safety threshold"
            elif reason in {"duration_limit", "packet_limit", "file_size_limit"}:
                if pcap_valid:
                    task["state"] = "succeeded"
                else:
                    task["state"] = "failed"
                    task["stop_reason"] = "process_error"
                    task["error"] = "capture output is not a readable libpcap file"
            elif return_code not in {0}:
                task["state"] = "failed"
                task["stop_reason"] = "process_error"
                task["error"] = f"tcpdump exited with code {return_code}"
            elif not pcap_valid:
                task["state"] = "failed"
                task["stop_reason"] = "process_error"
                task["error"] = "capture output is not a valid libpcap file"
            else:
                task["state"] = "failed"
                task["stop_reason"] = "process_error"
                task["error"] = "tcpdump exited before a configured stop condition"
            task["capture_phase"] = "finalized"
            self._persist_locked()

    def _mark_draining(self, task_id: str, *, method: str) -> None:
        with self._lock:
            task = self._tasks.get(task_id)
            if task is None:
                return
            task["capture_phase"] = "draining"
            drain = dict((task.get("capture_diagnostics") or {}).get("drain") or {})
            drain.update(
                {
                    "requested": True,
                    "method": method,
                    "started_at": _now_iso(),
                }
            )
            task.setdefault("capture_diagnostics", {})["drain"] = drain
            self._persist_locked()

    def _wait_with_heartbeat(
        self,
        process: subprocess.Popen[bytes],
        task_id: str,
        *,
        timeout: float,
    ) -> bool:
        deadline = time.monotonic() + max(0.0, timeout)
        while process.poll() is None:
            self._touch_heartbeat(task_id)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            try:
                process.wait(timeout=min(1.0, remaining))
            except subprocess.TimeoutExpired:
                continue
        self._touch_heartbeat(task_id)
        return True

    def _stop_process(
        self,
        process: subprocess.Popen[bytes],
        *,
        task_id: str,
        drain_timeout_sec: float = 8.0,
    ) -> bool:
        if process.poll() is not None:
            return True
        try:
            # SIGUSR2 flushes tcpdump's packet buffer into the savefile. It is
            # not a guarantee that the kernel capture queue is empty; SIGINT
            # still ends the capture, followed by a bounded wait for exit.
            flush_signal = getattr(signal, "SIGUSR2", None)
            if flush_signal is not None:
                process.send_signal(flush_signal)
                time.sleep(0.05)
            process.send_signal(signal.SIGINT)
        except OSError:
            pass
        if self._wait_with_heartbeat(
            process,
            task_id,
            timeout=max(1.0, float(drain_timeout_sec)),
        ):
            return True
        try:
            if os.name != "nt":
                pgid = os.getpgid(process.pid)
                if pgid != os.getpgrp() and pgid > 1:
                    os.killpg(pgid, signal.SIGTERM)
                else:
                    process.terminate()
            else:
                process.terminate()
        except OSError:
            pass
        if self._wait_with_heartbeat(process, task_id, timeout=2.0):
            return True
        try:
            if os.name != "nt":
                pgid = os.getpgid(process.pid)
                if pgid != os.getpgrp() and pgid > 1:
                    os.killpg(pgid, signal.SIGKILL)
                else:
                    process.kill()
            else:
                process.kill()
        except OSError:
            pass
        self._wait_with_heartbeat(process, task_id, timeout=2.0)
        return process.poll() is not None

    def get(self, task_id: str) -> dict[str, Any] | None:
        with self._lock:
            task = self._tasks.get(task_id)
            return dict(task) if task else None

    def list(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(task) for task in self._tasks.values()]

    def cancel(self, task_id: str) -> dict[str, Any]:
        with self._lock:
            task = self._tasks.get(task_id)
            if task is None:
                raise KeyError(task_id)
            if task.get("state") in {"succeeded", "failed", "cancelled"}:
                return dict(task)
            task["state"] = "cancelling"
            task["stop_reason"] = "cancelled"
            process = self._processes.get(task_id)
            self._persist_locked()
        if process is not None:
            self._mark_draining(task_id, method="cancel_signal")
            self._stop_process(process, task_id=task_id, drain_timeout_sec=self.drain_timeout_sec)
        return self.get(task_id) or task

    def delete(self, task_id: str) -> bool:
        with self._lock:
            task = self._tasks.get(task_id)
            if task is None:
                return False
            if task.get("state") in {"starting", "running", "cancelling"}:
                raise PcapConflictError(
                    "cannot delete an active PCAP task",
                    error_code="task_not_terminal",
                )
            shutil.rmtree(Path(str(task["file_path"])).parent, ignore_errors=True)
            self._tasks.pop(task_id, None)
            self._persist_locked()
            return True

    def download_path(self, task_id: str) -> Path:
        task = self.get(task_id)
        if task is None:
            raise KeyError(task_id)
        if task.get("state") != "succeeded":
            raise PcapError("PCAP task is not completed successfully")
        if task.get("pcap_readable") is not True:
            raise PcapError("PCAP output is not readable")
        path = Path(str(task["file_path"])).resolve()
        root = self.root.resolve()
        try:
            path.relative_to(root)
        except ValueError:
            raise FileNotFoundError(task_id) from None
        if not path.is_file():
            raise FileNotFoundError(task_id)
        return path
