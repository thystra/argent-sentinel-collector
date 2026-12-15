#!/usr/bin/env python3
# src/watchdog_maintenance.py
"""Shared planned-maintenance markers for Argent Sentinel watchdogs.

A marker is a small JSON file with ``reason``, ``created_by`` and
``expires_at`` (epoch seconds or an ISO time with offset), optionally
``created_at`` and ``jobs``. Only a marker whose status is ``active`` means
anything; an expired, malformed, group/world-writable or over-long marker is
ignored and logged so a forgotten marker cannot silence a watchdog.

The judging code (``assess_marker`` / ``load_marker_file``) was moved here from
the zfs_replication module unchanged so every watchdog judges markers the same
way. This file is also the ``argent-sentinel-maint`` command, which writes and
clears markers under ``/var/lib/argent-sentinel/watchdogs/maintenance/`` with
safe permissions.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import logging
import os
from pathlib import Path
import re
import sys
import tempfile
import time
from typing import Any, Mapping, Sequence

HOUR = 3600
MARKER_DIR = "/var/lib/argent-sentinel/watchdogs/maintenance"
WATCHDOG_CONFIG = "/etc/argent-sentinel/watchdog.json"
DEFAULT_MAX_HOURS = 6.0
DEFAULT_DURATION = "1h"
WATCHDOG_ID_RE = re.compile(r"^[a-z][a-z0-9_]*$")
DURATION_RE = re.compile(r"^(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?$")
IGNORED_STATUSES = {"invalid", "too_long", "expired"}
LOG = logging.getLogger("argent_sentinel.watchdog.maintenance")


def default_marker_path(watchdog_id: str) -> str:
    return f"{MARKER_DIR}/{watchdog_id}.json"


def parse_time(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str) and value.strip():
        text = value.strip()
        try:
            return float(text)
        except ValueError:
            pass
        try:
            parsed = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
        if parsed.tzinfo is None:
            return None
        return parsed.timestamp()
    return None


def assess_marker(raw: str | None, now: int, max_hours: float, mode: int | None = None) -> dict[str, Any]:
    """Judge a maintenance marker. Only status "active" mutes anything.

    The marker is JSON with ``reason``, ``created_by`` and ``expires_at``
    (epoch seconds or an ISO time with offset), optionally ``created_at`` and
    ``jobs`` (list of job names; default all). An expired, malformed,
    group/world-writable or over-long marker is ignored.
    """
    if raw is None:
        return {"status": "absent"}
    try:
        data = json.loads(raw)
    except ValueError:
        return {"status": "invalid", "problem": "not valid JSON"}
    if not isinstance(data, dict):
        return {"status": "invalid", "problem": "not a JSON object"}
    reason = str(data.get("reason", "")).strip()
    creator = str(data.get("created_by", "")).strip()
    if not reason or not creator or len(reason) > 300 or len(creator) > 100:
        return {"status": "invalid", "problem": "reason and created_by are required (reason <= 300, created_by <= 100 chars)"}
    expires = parse_time(data.get("expires_at"))
    if expires is None:
        return {"status": "invalid", "problem": "expires_at is required (epoch or ISO time with offset)"}
    created = parse_time(data.get("created_at")) if data.get("created_at") is not None else None
    if data.get("created_at") is not None and created is None:
        return {"status": "invalid", "problem": "created_at is not a time"}
    jobs = data.get("jobs")
    if jobs is not None and not (isinstance(jobs, list) and all(isinstance(j, str) for j in jobs)):
        return {"status": "invalid", "problem": "jobs must be a list of job names"}
    if mode is not None and mode & 0o022:
        return {"status": "invalid", "problem": "marker file is group or world writable"}
    info = {"reason": reason, "created_by": creator, "expires_epoch": int(expires),
            "jobs": jobs, "max_hours": max_hours}
    limit = max_hours * HOUR
    if expires - (created if created is not None else now) > limit or expires - now > limit:
        return dict(info, status="too_long",
                    problem=f"expiry is more than {max_hours:g} h away")
    if expires <= now:
        return dict(info, status="expired", problem="expired")
    return dict(info, status="active")


def load_marker_file(
    path_text: str,
    now: int,
    max_hours: float,
    *,
    logger: logging.Logger = LOG,
    label: str = "watchdog",
) -> dict[str, Any]:
    """Read and judge one marker file; log a warning when it is ignored."""

    if not path_text:
        return {"status": "absent"}
    path = Path(path_text)
    try:
        mode = path.stat().st_mode
        raw = path.read_text(encoding="utf-8")[:8192]
    except FileNotFoundError:
        return {"status": "absent"}
    except OSError as exc:
        result: dict[str, Any] = {"status": "invalid", "problem": f"unreadable: {exc.__class__.__name__}"}
    else:
        result = assess_marker(raw, now, max_hours, mode)
    if result["status"] in IGNORED_STATUSES:
        logger.warning("%s: maintenance marker %s ignored (%s): %s", label, path, result["status"],
                       result.get("problem"))
    return result


def load_marker(config: Mapping[str, Any], now: int, *, default_file: str, default_max_hours: float,
                logger: logging.Logger = LOG, label: str = "watchdog") -> dict[str, Any]:
    """Config-driven wrapper over ``maintenance_marker_file`` and
    ``maintenance_marker_max_hours`` with per-module defaults."""

    return load_marker_file(
        str(config.get("maintenance_marker_file", default_file)),
        now,
        float(config.get("maintenance_marker_max_hours", default_max_hours)),
        logger=logger,
        label=label,
    )


def marker_until_text(marker: Mapping[str, Any]) -> str:
    try:
        return dt.datetime.fromtimestamp(int(marker["expires_epoch"])).astimezone().strftime("%Y-%m-%d %H:%M %Z")
    except (KeyError, TypeError, ValueError, OverflowError, OSError):
        return "unknown"


def marker_status_detail(marker: Mapping[str, Any], path: str) -> dict[str, Any]:
    """Status-file view of a marker: active or ignored (with why)."""

    status = str(marker.get("status", "absent"))
    detail: dict[str, Any] = {"status": status, "file": path}
    if status == "absent":
        return detail
    for key in ("reason", "created_by"):
        if marker.get(key):
            detail[key] = str(marker[key])
    if marker.get("expires_epoch") is not None:
        detail["expires_epoch"] = int(marker["expires_epoch"])
        detail["until"] = marker_until_text(marker)
    detail["ignored"] = status in IGNORED_STATUSES
    if detail["ignored"]:
        detail["ignored_reason"] = str(marker.get("problem", status))
    return detail


# --- writing markers (argent-sentinel-maint) -------------------------------


def parse_duration(text: str) -> int:
    """'30m', '1h', '1h30m', '90s' or a bare number of minutes -> seconds."""

    value = str(text).strip().lower()
    if value.isdigit():
        seconds = int(value) * 60
    else:
        match = DURATION_RE.fullmatch(value)
        if not value or not match or not any(match.groups()):
            raise ValueError(f"invalid duration {text!r} (use e.g. 30m, 1h, 1h30m)")
        hours, minutes, secs = (int(part or 0) for part in match.groups())
        seconds = hours * HOUR + minutes * 60 + secs
    if seconds <= 0:
        raise ValueError("duration must be positive")
    return seconds


def write_marker(path: Path, marker: Mapping[str, Any]) -> None:
    """Atomically write a 0644 marker (never group or world writable)."""

    path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    if path.parent.stat().st_mode & 0o022:
        raise PermissionError(f"marker directory {path.parent} is group or world writable")
    if path.is_symlink():
        raise PermissionError(f"refusing to replace symlink {path}")
    old_umask = os.umask(0o022)
    try:
        descriptor, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                json.dump(dict(marker), handle, indent=2, sort_keys=True)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(temporary_name, 0o644)
            os.replace(temporary_name, path)
        except BaseException:
            try:
                os.unlink(temporary_name)
            except FileNotFoundError:
                pass
            raise
    finally:
        os.umask(old_umask)


def read_marker_data(path: Path) -> dict[str, Any] | None:
    try:
        value = json.loads(path.read_text(encoding="utf-8")[:8192])
    except (OSError, ValueError):
        return None
    return value if isinstance(value, dict) else None


def build_marker(reason: str, created_by: str, seconds: int, now: int, **extra: Any) -> dict[str, Any]:
    marker: dict[str, Any] = {
        "reason": reason,
        "created_by": created_by,
        "created_at": now,
        "expires_at": now + int(seconds),
        "expires_at_text": dt.datetime.fromtimestamp(now + int(seconds)).astimezone().isoformat(timespec="seconds"),
    }
    marker.update(extra)
    return marker


def marker_target(watchdog_id: str, config_path: str | None) -> tuple[Path, float]:
    """Marker path and max hours for a watchdog, from its merged definition
    when the watchdog configuration is readable, else the packaged defaults."""

    path = default_marker_path(watchdog_id)
    max_hours = DEFAULT_MAX_HOURS
    definitions: Any = {}
    if config_path and Path(config_path).is_file():
        try:
            import watchdog as runner  # noqa: PLC0415 - only on a configured host

            definitions = runner.load_watchdogs(runner.load_config(Path(config_path)))
        except Exception:  # noqa: BLE001 - fall back to defaults
            definitions = {}
    definition = definitions.get(watchdog_id) if isinstance(definitions, Mapping) else None
    if isinstance(definition, Mapping):
        path = str(definition.get("maintenance_marker_file") or path)
        try:
            max_hours = float(definition.get("maintenance_marker_max_hours", max_hours))
        except (TypeError, ValueError):
            pass
    return Path(path), max_hours


def default_creator() -> str:
    for key in ("SUDO_USER", "LOGNAME", "USER"):
        value = os.environ.get(key, "").strip()
        if value and value != "root":
            return value
    return "root"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="argent-sentinel-maint",
        description="Set or clear a planned-maintenance marker that pauses a watchdog's remediation.",
    )
    parser.add_argument("watchdog", help="watchdog id, e.g. dovecot")
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--for", dest="duration", help=f"marker lifetime, e.g. 30m, 1h (default {DEFAULT_DURATION})")
    action.add_argument("--clear", action="store_true", help="remove the marker")
    action.add_argument("--show", action="store_true", help="print the marker and its status")
    parser.add_argument("--reason", help="why (required when setting)")
    parser.add_argument("--by", dest="created_by", help="who (default: the invoking user)")
    parser.add_argument("--config", default=WATCHDOG_CONFIG, help="watchdog.json used to find the marker path and max hours")
    parser.add_argument("--marker-file", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    if not WATCHDOG_ID_RE.fullmatch(args.watchdog):
        parser.error(f"invalid watchdog id: {args.watchdog!r}")
    path, max_hours = marker_target(args.watchdog, args.config)
    if args.marker_file:
        path = Path(args.marker_file)
    now = int(time.time())

    if args.show:
        status = load_marker_file(str(path), now, max_hours, label=args.watchdog)
        print(json.dumps(marker_status_detail(status, str(path)), indent=2, sort_keys=True))
        return 0
    if args.clear:
        try:
            path.unlink()
        except FileNotFoundError:
            print(f"no maintenance marker for {args.watchdog} ({path})")
            return 0
        except OSError as exc:
            print(f"argent-sentinel-maint: cannot remove {path}: {exc}", file=sys.stderr)
            return 1
        print(f"cleared maintenance marker for {args.watchdog} ({path})")
        return 0

    if not args.reason or not args.reason.strip():
        parser.error("--reason is required when setting a marker")
    try:
        seconds = parse_duration(args.duration or DEFAULT_DURATION)
    except ValueError as exc:
        parser.error(str(exc))
    if seconds > max_hours * HOUR:
        parser.error(f"--for exceeds the {max_hours:g} h maximum for {args.watchdog} (maintenance_marker_max_hours)")
    marker = build_marker(args.reason.strip()[:300], (args.created_by or default_creator()).strip()[:100], seconds, now)
    try:
        write_marker(path, marker)
    except OSError as exc:
        print(f"argent-sentinel-maint: cannot write {path}: {exc}", file=sys.stderr)
        return 1
    print(f"maintenance marker for {args.watchdog} set until {marker['expires_at_text']} ({path})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

# EOF src/watchdog_maintenance.py
