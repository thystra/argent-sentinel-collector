#!/usr/bin/env python3
# src/watchdogs/ipmi_sensors.py
"""IPMI fan, chassis cooling and SEL watchdog, observe-only.

Reads the local BMC through ``ipmitool`` (in-band, ``/dev/ipmi0``, no BMC
password) and reports:

* any fan sensor (``ipmitool sdr type Fan``) reading 0 RPM or below
  ``min_rpm`` (default 700, the BMC lower non-critical threshold), or whose
  sensor status is not ``ok`` (``ns`` / ``No Reading`` included: a fan lead
  that is unplugged looks like that);
* the chassis ``Cooling/Fan Fault`` bit (``ipmitool chassis status``);
* a full System Event Log (``ipmitool sel info``): a full SEL silently drops
  every new event, so today's fan failure was never logged.

Fan and chassis faults are page-level (email plus emergency recipients, and a
recovery message to them when they clear).  A full SEL, a missing ``ipmitool``
and an unreadable BMC are email-level.  Each condition is announced once per
episode (see ``watchdog_runtime.reconcile_alerts``).

It never writes to the BMC: no SEL clear, no thresholds, no fan mode, no power
commands, no remediation.
"""

from __future__ import annotations

import re
import time
from typing import Any, Mapping

from watchdog_runtime import (
    ALERT_EMAIL,
    ALERT_PAGE,
    alert_result,
    command_ok,
    run_command,
)

RPM_RE = re.compile(r"^(\d+(?:\.\d+)?)\s*RPM$", re.I)
COOLING_RE = re.compile(r"^\s*Cooling/Fan Fault\s*:\s*(\w+)", re.I | re.M)
SEL_PERCENT_RE = re.compile(r"^\s*Percent Used\s*:\s*(\d+(?:\.\d+)?)\s*%", re.I | re.M)
SEL_FREE_RE = re.compile(r"^\s*Free Space\s*:\s*(\d+)\s*bytes", re.I | re.M)
SEL_ENTRIES_RE = re.compile(r"^\s*Entries\s*:\s*(\d+)", re.I | re.M)
SEL_OVERFLOW_RE = re.compile(r"^\s*Overflow\s*:\s*(\w+)", re.I | re.M)
ACCESS_ERRORS = (
    "could not open device",
    "unable to open",
    "permission denied",
    "no such file",
    "not found",
    "no ipmi",
)


def validate(config: Mapping[str, Any]) -> list[str]:
    errors: list[str] = []
    if str(config.get("mode", "observe")) != "observe":
        errors.append("mode must be observe")
    try:
        if not 1 <= int(config.get("min_rpm", 700)) <= 20000:
            errors.append("min_rpm must be between 1 and 20000")
    except (TypeError, ValueError):
        errors.append("min_rpm must be an integer")
    try:
        if not 50 <= float(config.get("sel_full_percent", 100)) <= 100:
            errors.append("sel_full_percent must be between 50 and 100")
    except (TypeError, ValueError):
        errors.append("sel_full_percent must be a number")
    try:
        if not 5 <= float(config.get("command_timeout_seconds", 20)) <= 120:
            errors.append("command_timeout_seconds must be between 5 and 120")
    except (TypeError, ValueError):
        errors.append("command_timeout_seconds must be a number")
    for key in ("ignore_sensors", "expected_sensors"):
        value = config.get(key, [])
        if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
            errors.append(f"{key} must be a list of sensor names")
    for key in ("check_chassis", "check_sel"):
        if not isinstance(config.get(key, True), bool):
            errors.append(f"{key} must be true or false")
    if not str(config.get("ipmitool_command", "/usr/bin/ipmitool")).startswith("/"):
        errors.append("ipmitool_command must be an absolute path")
    return errors


def parse_fans(text: str) -> list[dict[str, Any]]:
    """Parse ``ipmitool sdr type Fan`` (``name | id | status | entity | reading``)."""

    sensors: list[dict[str, Any]] = []
    for line in text.splitlines():
        parts = [item.strip() for item in line.split("|")]
        if len(parts) < 5 or not parts[0]:
            continue
        reading = parts[4]
        match = RPM_RE.match(reading)
        sensors.append(
            {
                "name": parts[0],
                "status": parts[2].lower(),
                "reading": reading,
                "rpm": float(match.group(1)) if match else None,
            }
        )
    return sensors


def parse_cooling_fault(text: str) -> bool | None:
    match = COOLING_RE.search(text)
    if not match:
        return None
    return {"true": True, "false": False}.get(match.group(1).lower())


def parse_sel(text: str) -> dict[str, Any]:
    """Parse ``ipmitool sel info``."""

    info: dict[str, Any] = {}
    for key, pattern, cast in (
        ("percent_used", SEL_PERCENT_RE, float),
        ("free_bytes", SEL_FREE_RE, int),
        ("entries", SEL_ENTRIES_RE, int),
    ):
        match = pattern.search(text)
        if match:
            info[key] = cast(match.group(1))
    match = SEL_OVERFLOW_RE.search(text)
    if match:
        info["overflow"] = match.group(1).strip().lower() == "true"
    return info


def sel_is_full(info: Mapping[str, Any], full_percent: float) -> bool:
    if info.get("overflow"):
        return True
    if "percent_used" in info and float(info["percent_used"]) >= full_percent:
        return True
    return bool(info.get("free_bytes") == 0 and info.get("entries", 1) > 0)


def evaluate_fans(sensors: list[Mapping[str, Any]], config: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    min_rpm = float(config.get("min_rpm", 700))
    ignored = {str(item).casefold() for item in config.get("ignore_sensors", [])}
    alerts: dict[str, dict[str, Any]] = {}
    seen: set[str] = set()
    for sensor in sensors:
        name = str(sensor["name"])
        if name.casefold() in ignored:
            continue
        seen.add(name.casefold())
        rpm = sensor.get("rpm")
        if rpm is not None and rpm < min_rpm:
            text = f"{name} stopped (0 RPM)" if rpm <= 0 else f"{name} {rpm:g} RPM (below {min_rpm:g})"
            alerts[f"fan:{name}:rpm"] = {"level": ALERT_PAGE, "text": text}
        if sensor.get("status") != "ok":
            reading = str(sensor.get("reading") or "?")
            alerts[f"fan:{name}:status"] = {
                "level": ALERT_PAGE,
                "text": f"{name} sensor status {sensor.get('status') or '?'} ({reading})",
            }
    for expected in config.get("expected_sensors", []):
        if str(expected).casefold() not in seen:
            alerts[f"fan:{expected}:missing"] = {
                "level": ALERT_PAGE,
                "text": f"{expected} missing from the BMC fan sensors",
            }
    return alerts


def _failure(result: Mapping[str, Any]) -> tuple[str, str]:
    """Classify a failed ipmitool run: (kind, short reason)."""

    stderr = str(result.get("stderr", "")).strip()
    lowered = stderr.lower()
    if result.get("timed_out"):
        return "timeout", "timed out"
    if result.get("returncode") is None:
        return "missing", stderr or "could not be started"
    if any(token in lowered for token in ACCESS_ERRORS):
        return "access", stderr.splitlines()[-1] if stderr else "access denied"
    return "failed", (stderr.splitlines()[-1] if stderr else f"exit {result.get('returncode')}")


def check(context: Mapping[str, Any], config: Mapping[str, Any], previous: Mapping[str, Any]) -> dict[str, Any]:
    started = time.monotonic()
    ipmitool = str(config.get("ipmitool_command", "/usr/bin/ipmitool"))
    timeout = float(config.get("command_timeout_seconds", 20))
    alerts: dict[str, dict[str, Any]] = {}
    details: dict[str, Any] = {"commands": {}}
    metrics: dict[str, Any] = {}
    previous_keys = previous.get("runtime", {}).get("announced", {})
    unverified: set[str] = set()

    def run(label: str, args: list[str]) -> str | None:
        result = run_command([ipmitool, *args], timeout=timeout)
        details["commands"][label] = {
            "returncode": result.get("returncode"),
            "duration_ms": result.get("duration_ms"),
        }
        if command_ok(result):
            return str(result.get("stdout", ""))
        kind, reason = _failure(result)
        details["commands"][label]["error"] = f"{kind}: {reason}"[:300]
        if kind in {"missing", "access"}:
            alerts["ipmi:unavailable"] = {
                "level": ALERT_EMAIL,
                "text": (
                    f"BMC monitoring unavailable: ipmitool {kind} ({reason})"
                    " — fans and temperatures are NOT being watched"
                )[:220],
            }
        else:
            alerts[f"ipmi:{label}"] = {
                "level": ALERT_EMAIL,
                "text": f"ipmitool {label} {kind} ({reason})"[:200],
            }
        return None

    fan_text = run("sdr", ["sdr", "type", "Fan"])
    unavailable = "ipmi:unavailable" in alerts
    sensors: list[dict[str, Any]] = []
    if fan_text is not None:
        sensors = parse_fans(fan_text)
        if not sensors and not config.get("expected_sensors"):
            alerts["ipmi:no-fans"] = {
                "level": ALERT_EMAIL,
                "text": "BMC reports no fan sensors (ipmitool sdr type Fan returned nothing)",
            }
        alerts.update(evaluate_fans(sensors, config))
    fan_readings = {sensor["name"].casefold(): sensor for sensor in sensors}
    ignored = {name.casefold() for name in config.get("ignore_sensors", [])}
    for key in previous_keys:
        if key.startswith("fan:"):
            name, condition = key[4:].rsplit(":", 1)
            if name.casefold() in ignored:
                continue
            sensor = fan_readings.get(name.casefold())
            if sensor is None or (condition == "rpm" and sensor["rpm"] is None):
                unverified.add(key)
    details["fans"] = sensors
    metrics["fans"] = len(sensors)
    metrics["fans_ok"] = sum(1 for item in sensors if item["status"] == "ok")
    rpms = [item["rpm"] for item in sensors if item.get("rpm") is not None]
    if rpms:
        metrics["min_rpm_seen"] = min(rpms)

    if config.get("check_chassis", True):
        chassis_text = None if unavailable else run("chassis", ["chassis", "status"])
        fault = None
        if chassis_text is not None:
            fault = parse_cooling_fault(chassis_text)
            details["cooling_fault"] = fault
            if fault is None:
                alerts["ipmi:chassis-format"] = {
                    "level": ALERT_EMAIL,
                    "text": "chassis status has no Cooling/Fan Fault line (unrecognized output)",
                }
            elif fault:
                alerts["chassis:cooling-fault"] = {
                    "level": ALERT_PAGE,
                    "text": "chassis Cooling/Fan Fault is set",
                }
        if fault is None:
            unverified.add("chassis:cooling-fault")

    if config.get("check_sel", True) and not unavailable:
        sel_text = run("sel", ["sel", "info"])
        if sel_text is not None:
            info = parse_sel(sel_text)
            details["sel"] = info
            full = sel_is_full(info, float(config.get("sel_full_percent", 100)))
            metrics["sel_percent_used"] = info.get("percent_used")
            if full:
                alerts["sel:full"] = {
                    "level": ALERT_EMAIL,
                    "text": (
                        "BMC System Event Log is full — new events (fan faults included) are dropped; "
                        "back it up, then clear it (needs approval)"
                    ),
                }

    healthy = f"{metrics['fans_ok']}/{metrics['fans']} fans ok"
    if "min_rpm_seen" in metrics:
        healthy += f", slowest {metrics['min_rpm_seen']:g} RPM"
    return alert_result(
        alerts,
        previous,
        healthy_summary=healthy,
        metrics=metrics,
        details=details,
        public_details={"fans": metrics["fans"], "fans_ok": metrics["fans_ok"]},
        started=started,
        unverified=unverified,
    )


# EOF: src/watchdogs/ipmi_sensors.py
