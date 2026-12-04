#!/usr/bin/env python3
# /home/alan/src/argent-sentinel-collector/src/watchdog_runtime.py
"""Shared runtime helpers for Argent Sentinel watchdog modules."""

from __future__ import annotations

import datetime as dt
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time
from typing import Any, Iterable, Mapping, Sequence

UTC = dt.timezone.utc


def utc_now() -> dt.datetime:
    return dt.datetime.now(UTC)


def utc_text(value: dt.datetime | None = None) -> str:
    value = value or utc_now()
    return value.astimezone(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def local_text(value: dt.datetime | None = None) -> str:
    value = value or dt.datetime.now().astimezone()
    return value.replace(microsecond=0).isoformat()


def run_command(
    args: Sequence[str],
    *,
    timeout: float = 20,
    input_text: str | None = None,
) -> dict[str, Any]:
    """Run one bounded command and terminate its process group on timeout."""

    started = time.monotonic()
    process: subprocess.Popen[str] | None = None
    try:
        process = subprocess.Popen(
            list(args),
            stdin=subprocess.PIPE if input_text is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        stdout, stderr = process.communicate(input=input_text, timeout=timeout)
        return {
            "args": list(args),
            "returncode": process.returncode,
            "stdout": stdout,
            "stderr": stderr,
            "timed_out": False,
            "duration_ms": round((time.monotonic() - started) * 1000),
        }
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout or ""
        stderr = exc.stderr or ""
        if isinstance(stdout, bytes):
            stdout = stdout.decode(errors="replace")
        if isinstance(stderr, bytes):
            stderr = stderr.decode(errors="replace")
        if process is not None:
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                process.terminate()
            try:
                trailing_stdout, trailing_stderr = process.communicate(timeout=2)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    process.kill()
                trailing_stdout, trailing_stderr = process.communicate()
            stdout += trailing_stdout or ""
            stderr += trailing_stderr or ""
        return {
            "args": list(args),
            "returncode": process.returncode if process is not None else None,
            "stdout": stdout,
            "stderr": stderr,
            "timed_out": True,
            "duration_ms": round((time.monotonic() - started) * 1000),
        }
    except OSError as exc:
        return {
            "args": list(args),
            "returncode": None,
            "stdout": "",
            "stderr": str(exc),
            "timed_out": False,
            "duration_ms": round((time.monotonic() - started) * 1000),
        }


def command_ok(result: Mapping[str, Any]) -> bool:
    return result.get("returncode") == 0 and not result.get("timed_out")


def atomic_write_json(path: Path, value: Mapping[str, Any], mode: int = 0o640) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=path.parent,
        text=True,
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(value, handle, indent=2, sort_keys=True, default=str)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def load_optional_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return {}
    return value if isinstance(value, dict) else {}


def write_command_capture(path: Path, title: str, result: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    lines = [
        f"===== {title} =====",
        f"Command: {' '.join(str(item) for item in result.get('args', []))}",
        f"Return code: {result.get('returncode')}",
        f"Timed out: {bool(result.get('timed_out'))}",
        f"Duration ms: {result.get('duration_ms')}",
        "",
        "===== STDOUT =====",
        str(result.get("stdout", "")),
        "",
        "===== STDERR =====",
        str(result.get("stderr", "")),
        "",
    ]
    path.write_text("\n".join(lines), encoding="utf-8")
    path.chmod(0o600)


def deduplicate(values: Iterable[str]) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for value in values:
        normalized = str(value).strip()
        key = normalized.casefold()
        if not normalized or key in seen:
            continue
        seen.add(key)
        result.append(normalized)
    return result


# --- alert dedupe shared by observe-only sensor modules --------------------
#
# A module that watches several independent conditions (one per fan, one per
# disk, ...) cannot rely on the runner's status-rank transitions alone: a
# second disk crossing a threshold while the module is already ``critical`` is
# the same status.  These helpers keep a per-condition ``announced`` map in the
# module's ``runtime`` state and report only conditions that are new or got
# worse.  The runner sends mail for such a result because the module sets
# ``event: "alert-update"``.

ALERT_EMAIL = 1   # administrators (email)
ALERT_PAGE = 2    # administrators and emergency recipients (SMS)
ALERT_URGENT = 3  # same recipients, marked URGENT in the summary


def reconcile_alerts(
    levels: Mapping[str, int],
    announced: Mapping[str, Any] | None,
    *,
    reset: bool = False,
) -> dict[str, Any]:
    """Compare the current alert levels with what was already announced.

    ``levels`` maps a stable condition key to its level now.  ``announced``
    is the map saved by the previous run.  A condition is announced when it is
    new or its level is higher than the level last announced; a lower level
    (including after a clear) re-arms it.  ``reset`` forgets everything (used
    after a failed mail delivery so the alert is sent again).
    """

    prior: dict[str, int] = {}
    if not reset and isinstance(announced, Mapping):
        for key, value in announced.items():
            try:
                prior[str(key)] = int(value)
            except (TypeError, ValueError):
                continue
    current = {str(key): int(value) for key, value in levels.items() if int(value) > 0}
    announce = {key: level for key, level in current.items() if level > prior.get(key, 0)}
    cleared = sorted(key for key in prior if key not in current)
    return {"announce": announce, "announced": current, "cleared": cleared}


def alert_result(
    alerts: Mapping[str, Mapping[str, Any]],
    previous: Mapping[str, Any],
    *,
    healthy_summary: str,
    metrics: Mapping[str, Any],
    details: Mapping[str, Any],
    public_details: Mapping[str, Any],
    started: float,
    summary_limit: int = 400,
    runtime_extra: Mapping[str, Any] | None = None,
    unverified: Iterable[str] = (),
) -> dict[str, Any]:
    """Build the module result for a set of ``{key: {"level", "text"}}`` alerts."""

    runtime = previous.get("runtime") if isinstance(previous.get("runtime"), Mapping) else {}
    deliveries = previous.get("notification_deliveries")
    # Recovery delivery has its own retry state. A failed all-clear does not
    # re-arm the active warning and page conditions.
    reset = bool(previous.get("notification_delivery_failed")) if deliveries is None else any(
        not item["success"] for group in ("admin", "emergency") for item in deliveries.get(group, [])
    )
    prior = runtime.get("announced")
    if not isinstance(prior, Mapping):
        prior = {}
    levels = {key: int(item["level"]) for key, item in alerts.items()}
    outcome = reconcile_alerts(levels, prior, reset=reset)
    held = {key: prior[key] for key in unverified if key not in levels and isinstance(prior.get(key), int)}
    outcome["announced"].update(held)
    outcome["cleared"] = [key for key in outcome["cleared"] if key not in held]
    awaiting_readings = any(level >= ALERT_PAGE for level in held.values())
    top = max(levels.values(), default=0)
    if top >= ALERT_PAGE:
        status = "critical"
    elif top >= ALERT_EMAIL or awaiting_readings:
        status = "warning"
    else:
        status = "healthy"
    ordered = sorted(alerts.items(), key=lambda pair: (-int(pair[1]["level"]), pair[0]))
    if ordered:
        summary = "; ".join(str(item["text"]) for _, item in ordered)
        if top >= ALERT_URGENT:
            summary = "URGENT: " + summary
    else:
        summary = healthy_summary
    if awaiting_readings:
        summary += ". Recovery awaits fresh readings"
    if len(summary) > summary_limit:
        summary = summary[: summary_limit - 3] + "..."
    announce = outcome["announce"]
    previous_status = str(previous.get("status", ""))
    recovering = status == "healthy" and previous_status in {"warning", "critical", "error"}
    return {
        "status": status,
        "severity": "urgent" if top >= ALERT_URGENT else "info" if status == "healthy" else status,
        "summary": summary,
        "metrics": dict(metrics),
        "details": dict(details, alerts={key: dict(item) for key, item in ordered},
                        announced_now=announce, cleared=outcome["cleared"]),
        "public_details": dict(public_details),
        "runtime": dict(runtime_extra or {}, announced=outcome["announced"]),
        "event": "alert-update" if announce else "",
        "notify_admin": bool(announce) or recovering,
        "notify_emergency": any(level >= ALERT_PAGE for level in announce.values()),
        # No page-level condition left: let the runner send the recovery SMS
        # even while an email-level warning remains.
        "emergency_clear": top < ALERT_PAGE and not awaiting_readings,
        "duration_ms": round((time.monotonic() - started) * 1000),
    }


# EOF: /home/alan/src/argent-sentinel-collector/src/watchdog_runtime.py
