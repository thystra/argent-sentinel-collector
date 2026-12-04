#!/usr/bin/env python3
# src/watchdogs/disk_temperature.py
"""Disk temperature watchdog, observe-only.

Reads temperatures with an explicit smartctl device type. ATA and SCSI
probes request a power-mode check before reading SMART data. SCSI paths must
be qualified by the operator because power-mode support varies by controller.
A skipped drive keeps its last alert until a new reading can resolve it.

Levels (all configurable; defaults shown):

* ``warn_celsius`` 50: email to the administrators;
* ``page_celsius`` 55: email plus emergency recipients (SMS);
* ``urgent_celsius`` 58, or within ``trip_margin_celsius`` (2) of the drive's
  own trip temperature (SCSI/SAS ``Drive Trip Temperature``), whichever comes
  first: same recipients, marked ``URGENT``.

A level is held until the drive is ``clear_hysteresis_celsius`` (2) below its
threshold so a drive hovering at a threshold does not page repeatedly.  Each
drive is announced once per level and episode; the runner sends one recovery
message to the emergency recipients when the page level clears.

Understands SCSI/SAS (``Current Drive Temperature``), ATA (attribute 194, then
190) and NVMe (composite ``Temperature``) ``smartctl`` output.
"""

from __future__ import annotations

import re
import time
from typing import Any, Mapping

from watchdog_runtime import (
    ALERT_EMAIL,
    ALERT_PAGE,
    ALERT_URGENT,
    alert_result,
    run_command,
)

STANDBY_RE = re.compile(r"Device is in (STANDBY(?:_Y)?|SLEEP|LOW POWER)\b", re.I)
SCSI_TEMP_RE = re.compile(r"^Current Drive Temperature:\s*(-?\d+)\s*C", re.M)
SCSI_TRIP_RE = re.compile(r"^Drive Trip Temperature:\s*(-?\d+)\s*C", re.M)
NVME_TEMP_RE = re.compile(r"^Temperature:\s*(-?\d+)\s*Celsius", re.M)
SERIAL_RE = re.compile(r"^Serial [Nn]umber:\s*(\S+)", re.M)
LU_ID_RE = re.compile(r"^Logical Unit id:\s*0x([0-9a-fA-F]+)", re.M)
MODEL_RES = (
    re.compile(r"^Device Model:\s*(.+)$", re.M),
    re.compile(r"^Model Number:\s*(.+)$", re.M),
    re.compile(r"^Product:\s*(.+)$", re.M),
)
ATTRIBUTE_IDS = ("194", "190")
SCAN_RE = re.compile(r"^(/dev/\S+)(?:\s+-d\s+(\S+))?")
DEVICE_TYPE_RE = re.compile(r"(?:ata|scsi|sat(?:,12|,16)?|nvme(?:,\d+)?)")
MIN_PLAUSIBLE, MAX_PLAUSIBLE = -20, 130


def validate(config: Mapping[str, Any]) -> list[str]:
    errors: list[str] = []
    if str(config.get("mode", "observe")) != "observe":
        errors.append("mode must be observe")
    try:
        warn = float(config.get("warn_celsius", 50))
        page = float(config.get("page_celsius", 55))
        urgent = float(config.get("urgent_celsius", 58))
        if not 20 <= warn < page < urgent <= 100:
            errors.append("temperatures must satisfy 20 <= warn_celsius < page_celsius < urgent_celsius <= 100")
        if not 0 <= float(config.get("trip_margin_celsius", 2)) <= 20:
            errors.append("trip_margin_celsius must be between 0 and 20")
        if not 0 <= float(config.get("clear_hysteresis_celsius", 2)) <= 10:
            errors.append("clear_hysteresis_celsius must be between 0 and 10")
        if not 5 <= float(config.get("command_timeout_seconds", 20)) <= 120:
            errors.append("command_timeout_seconds must be between 5 and 120")
    except (TypeError, ValueError):
        errors.append("temperature and timeout settings must be numbers")
    for key in ("devices", "exclude_devices"):
        value = config.get(key, [])
        if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
            errors.append(f"{key} must be a list of strings")
    devices = config.get("devices", [])
    if isinstance(devices, list):
        for item in devices:
            if isinstance(item, str) and not item.startswith("/dev/"):
                errors.append(f"devices entry {item!r} must be a /dev path")
    device_types = config.get("device_types", {})
    if not isinstance(device_types, Mapping) or any(
        not isinstance(path, str) or not path.startswith("/dev/")
        or not isinstance(kind, str) or not DEVICE_TYPE_RE.fullmatch(kind)
        for path, kind in device_types.items()
    ):
        errors.append("device_types must map /dev paths to explicit ata, sat, scsi or nvme types")
    if not str(config.get("smartctl_command", "/usr/sbin/smartctl")).startswith("/"):
        errors.append("smartctl_command must be an absolute path")
    return errors


def parse_scan(text: str) -> list[tuple[str, str | None]]:
    """Parse ``smartctl --scan`` into ``[(path, device_type)]``."""

    devices: list[tuple[str, str | None]] = []
    for line in text.splitlines():
        match = SCAN_RE.match(line.strip())
        if match:
            devices.append((match.group(1), match.group(2)))
    return devices


def _plausible(value: int | None) -> int | None:
    return value if value is not None and MIN_PLAUSIBLE <= value <= MAX_PLAUSIBLE else None


def parse_smartctl(text: str) -> dict[str, Any]:
    """Extract identity and temperature from ``smartctl -i -A -n standby``."""

    info: dict[str, Any] = {"standby": bool(STANDBY_RE.search(text)), "temperature": None, "trip": None}
    serial = SERIAL_RE.search(text)
    if serial:
        info["serial"] = serial.group(1)
    unit = LU_ID_RE.search(text)
    if unit:
        info["id"] = "scsi-3" + unit.group(1).lower()
    for pattern in MODEL_RES:
        match = pattern.search(text)
        if match:
            info["model"] = match.group(1).strip()
            break
    temperature: int | None = None
    kind = ""
    match = SCSI_TEMP_RE.search(text)
    if match:
        temperature, kind = int(match.group(1)), "scsi"
        trip = SCSI_TRIP_RE.search(text)
        if trip:
            info["trip"] = _plausible(int(trip.group(1)))
    if temperature is None:
        match = NVME_TEMP_RE.search(text)
        if match:
            temperature, kind = int(match.group(1)), "nvme"
    if temperature is None:
        found: dict[str, int] = {}
        for line in text.splitlines():
            fields = line.split()
            # ID# NAME FLAG VALUE WORST THRESH TYPE UPDATED WHEN_FAILED RAW...
            if len(fields) >= 10 and fields[0] in ATTRIBUTE_IDS:
                raw = re.match(r"-?\d+", fields[9])
                if raw:
                    found.setdefault(fields[0], int(raw.group(0)))
        for attribute in ATTRIBUTE_IDS:
            if attribute in found and _plausible(found[attribute]) is not None:
                temperature, kind = found[attribute], "ata"
                break
    info["temperature"] = _plausible(temperature)
    info["kind"] = kind
    return info


def thresholds(trip: int | None, config: Mapping[str, Any]) -> tuple[float, float, float]:
    """(email, page, urgent) temperatures for a drive; the trip can only lower urgent."""

    warn = float(config.get("warn_celsius", 50))
    page = float(config.get("page_celsius", 55))
    urgent = float(config.get("urgent_celsius", 58))
    if trip is not None:
        urgent = min(urgent, trip - float(config.get("trip_margin_celsius", 2)))
    return warn, page, urgent


def level_for(temperature: float, trip: int | None, config: Mapping[str, Any], prior: int = 0) -> int:
    """Alert level now; a level announced earlier is held within the hysteresis band."""

    warn, page, urgent = thresholds(trip, config)
    hysteresis = float(config.get("clear_hysteresis_celsius", 2))
    for level, limit in ((ALERT_URGENT, urgent), (ALERT_PAGE, page), (ALERT_EMAIL, warn)):
        if temperature >= limit or (prior >= level and temperature >= limit - hysteresis):
            return level
    return 0


def _short(device: str) -> str:
    return device.rsplit("/", 1)[-1]


def _devices(config: Mapping[str, Any], smartctl: str, timeout: float, details: dict[str, Any]) -> list[tuple[str, str | None]] | None:
    configured = [str(item) for item in config.get("devices", []) or []]
    overrides = config.get("device_types", {})
    if configured:
        devices = [(item, overrides.get(item)) for item in configured]
    else:
        result = run_command([smartctl, "--scan"], timeout=timeout)
        if result.get("returncode") != 0 or result.get("timed_out"):
            details["scan_error"] = str(result.get("stderr") or f"exit {result.get('returncode')}")[:300]
            return None
        devices = [
            (path, overrides.get(path, kind if kind != "scsi" else None))
            for path, kind in parse_scan(str(result.get("stdout", "")))
        ]
    excluded = [str(item) for item in config.get("exclude_devices", []) or []]
    return [item for item in devices if not any(token in item[0] for token in excluded)]


def check(context: Mapping[str, Any], config: Mapping[str, Any], previous: Mapping[str, Any]) -> dict[str, Any]:
    started = time.monotonic()
    smartctl = str(config.get("smartctl_command", "/usr/sbin/smartctl"))
    timeout = float(config.get("command_timeout_seconds", 20))
    budget = max(10.0, float(config.get("timeout_seconds", 300)) - 20.0)
    runtime = previous.get("runtime") if isinstance(previous.get("runtime"), Mapping) else {}
    prior_levels = runtime.get("announced") if isinstance(runtime.get("announced"), Mapping) else {}
    prior_keys = runtime.get("device_keys") if isinstance(runtime.get("device_keys"), Mapping) else {}
    configured = config.get("devices", [])
    excluded = config.get("exclude_devices", [])
    device_keys = {
        path: key for path, key in prior_keys.items()
        if key in prior_levels and (not configured or path in configured)
        and not any(token in path for token in excluded)
    }
    details: dict[str, Any] = {
        "disks": {}, "standby": [], "unreadable": [], "skipped_deadline": [], "unknown_type": [],
    }
    alerts: dict[str, dict[str, Any]] = {}
    measured_keys: set[str] = set()

    devices = _devices(config, smartctl, timeout, details)
    if devices is None:
        scan_error = str(details.get("scan_error", ""))
        kind = "missing" if "no such file" in scan_error.lower() or "could not be started" in scan_error.lower() else "failed"
        alerts["disk:unavailable"] = {
            "level": ALERT_EMAIL,
            "text": f"disk temperatures NOT watched: smartctl --scan {kind} ({scan_error[:80] or 'no output'})",
        }
        devices = []
    elif not devices:
        alerts["disk:unavailable"] = {"level": ALERT_EMAIL, "text": "No disks selected for temperature monitoring"}

    checked = 0
    temperatures: dict[str, int] = {}
    for device, device_type in devices:
        if device_type is None or not DEVICE_TYPE_RE.fullmatch(device_type):
            details["unknown_type"].append(device)
            continue
        remaining = budget - (time.monotonic() - started)
        if remaining <= 0:
            details["skipped_deadline"].append(device)
            continue
        args = [smartctl, "-i", "-A", "-d", device_type]
        if device_type == "scsi":
            args += ["-n", "standby"]
        elif not device_type.startswith("nvme"):
            # smartctl 7.4 can exit before SMART reads when an ATA power
            # mode check is unsupported or returns an unknown value.
            args += ["-n", "standby,2,5"]
        result = run_command([*args, device], timeout=min(timeout, remaining))
        output = str(result.get("stdout", ""))
        info = parse_smartctl(output)
        if info["standby"]:
            details["standby"].append(device)
            continue
        stable = info.get("serial") or info.get("id")
        # An unreadable drive has no serial this time: use the key it had.
        key = f"disk:{stable}" if stable else str(prior_keys.get(device) or f"disk:{device}")
        device_keys[device] = key
        name = _short(device)
        if info["temperature"] is None or result.get("timed_out") or "ignoring -n option" in output:
            reason = str(result.get("stderr", "")).strip().splitlines()[-1:] or [f"exit {result.get('returncode')}"]
            details["unreadable"].append({"device": device, "reason": reason[0][:200]})
            held = int(prior_levels.get(key, 0) or 0)
            if held > 0:
                # State unknown: keep the earlier alert, but do not re-announce.
                alerts[key] = {"level": held, "text": f"{name} unreadable (was alerting)"}
            continue
        checked += 1
        measured_keys.add(key)
        temperature = info["temperature"]
        trip = info["trip"]
        prior = int(prior_levels.get(key, 0) or 0)
        level = level_for(temperature, trip, config, prior)
        label = f"{name}[{str(info.get('serial', ''))[:8]}]" if info.get("serial") else name
        temperatures[label] = temperature
        details["disks"][device] = {
            "serial": info.get("serial"),
            "id": info.get("id"),
            "model": info.get("model"),
            "kind": info.get("kind"),
            "celsius": temperature,
            "trip_celsius": trip,
            "level": level,
        }
        if level:
            text = f"{label} {temperature}C"
            if trip is not None:
                text += f" (trip {trip}C)"
            alerts[key] = {"level": level, "text": text}

    if details["unknown_type"]:
        alerts["disk:device-type"] = {
            "level": ALERT_EMAIL,
            "text": "Set device_types for skipped disks " + ", ".join(details["unknown_type"]),
        }
    elif devices and checked == 0 and not details["standby"]:
        alerts.setdefault("disk:unreadable", {
            "level": ALERT_EMAIL,
            "text": f"no disk temperature could be read from {len(devices)} device(s) (permissions? smartctl missing?)",
        })

    hottest = max(temperatures.items(), key=lambda item: item[1], default=None)
    metrics: dict[str, Any] = {
        "checked": checked,
        "standby": len(details["standby"]),
        "unreadable": len(details["unreadable"]),
        "hottest_celsius": hottest[1] if hottest else None,
        "temperatures": temperatures,
    }
    healthy = f"{checked} disk(s) checked"
    if hottest:
        healthy += f", hottest {hottest[0]} {hottest[1]}C"
    if details["standby"]:
        healthy += f", {len(details['standby'])} in standby"
    return alert_result(
        alerts,
        previous,
        healthy_summary=healthy,
        metrics=metrics,
        details=details,
        public_details={"checked": checked, "hottest_celsius": metrics["hottest_celsius"]},
        started=started,
        runtime_extra={"device_keys": device_keys},
        unverified=set(device_keys.values()) - measured_keys,
    )


# EOF: src/watchdogs/disk_temperature.py
