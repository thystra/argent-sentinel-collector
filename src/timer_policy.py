#!/usr/bin/env python3
# Source: src/timer_policy.py
"""Validate and apply the timer policy shared by the agent and server packages."""

from __future__ import annotations

import argparse
import fcntl
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from typing import Mapping


DEFAULTS = {
    "agent": {"agent": True},
    "server": {
        "collector": True,
        "watchdog": True,
        "dashboard-snapshot": True,
        "report-batch": True,
        "fail2ban-export": True,
        "nginx-429-export": True,
        "awstats": True,
        "nginx-logrotate": True,
        "review-digest": True,
    },
}
CONFIGS = {
    "agent": Path("/etc/argent-sentinel/agent.json"),
    "server": Path("/etc/argent-sentinel/collector.json"),
}
PAUSED_FILES = {
    "agent": Path("/run/argent-sentinel-agent-paused-timers"),
    # 0.5.8.2's old postinst can also read this on an unpack abort. Rewrite it
    # with the filtered restore list before pausing anything.
    "server": Path("/run/argent-sentinel-paused-timers"),
}
UNIT_DIRS = (Path("/usr/lib/systemd/system"), Path("/lib/systemd/system"), Path("/etc/systemd/system"))
SYSTEMD_RUNTIME = Path("/run/systemd/system")
SERVER_DRAIN = ("collector", "dashboard-snapshot", "report-batch")
API_SERVICE = "argent-sentinel-api.service"


class TimerPolicyError(ValueError):
    pass


def overrides(config: Mapping, role: str) -> dict[str, bool]:
    timers = config.get("timers", {})
    if not isinstance(timers, dict):
        raise TimerPolicyError("timers must be a JSON object")
    for name, enabled in timers.items():
        if name not in DEFAULTS[role]:
            raise TimerPolicyError(f"Unknown {role} timer: timers.{name}")
        if not isinstance(enabled, bool):
            raise TimerPolicyError(f"timers.{name} must be true or false")
    return timers


def read_overrides(role: str) -> dict[str, bool]:
    path = CONFIGS[role]
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (ValueError, OSError) as exc:
        raise TimerPolicyError(f"{path}: {exc}") from exc
    if not isinstance(config, dict):
        raise TimerPolicyError(f"{path}: configuration root must be an object")
    try:
        return overrides(config, role)
    except TimerPolicyError as exc:
        raise TimerPolicyError(f"{path}: {exc}") from exc


def timer_unit(name: str) -> str:
    return f"argent-sentinel-{name}.timer"


def installed(unit: str) -> bool:
    return any((directory / unit).is_file() for directory in UNIT_DIRS)


def systemctl(*args: str, allowed_codes: tuple[int, ...] = (0,)) -> str:
    result = subprocess.run(["systemctl", *args], capture_output=True, text=True)
    if result.returncode not in allowed_codes:
        detail = result.stderr.strip() or result.stdout.strip() or f"exit {result.returncode}"
        raise TimerPolicyError(f"systemctl {' '.join(args)}: {detail}")
    return result.stdout.strip()


def set_timer(unit: str, enabled: bool) -> None:
    if enabled and unit_file_state(unit) in {"masked", "masked-runtime"}:
        print(f"{unit} is masked; keeping the local mask", file=sys.stderr)
        return
    option = "--now" if SYSTEMD_RUNTIME.is_dir() else "--no-reload"
    systemctl("enable" if enabled else "disable", option, unit)


def unit_file_state(unit: str) -> str:
    return systemctl("is-enabled", unit, allowed_codes=(0, 1))


def active_state(unit: str) -> str:
    return systemctl("show", "-p", "ActiveState", "--value", unit)


def apply(timers: dict[str, bool]) -> None:
    # Turn off unwanted timers before bringing any timer back up.
    for unit, enabled in sorted(timers.items(), key=lambda item: item[1]):
        set_timer(unit, enabled)


def installed_timers(role: str, name: str | None = None) -> list[str]:
    return [key for key in DEFAULTS[role] if (name is None or key == name) and installed(timer_unit(key))]


def read_paused(role: str) -> set[str]:
    try:
        return set(PAUSED_FILES[role].read_text(encoding="utf-8").splitlines())
    except FileNotFoundError:
        return set()


def write_paused(role: str, units: set[str]) -> None:
    path = PAUSED_FILES[role]
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as handle:
        temporary = Path(handle.name)
        try:
            for unit in sorted(units):
                handle.write(f"{unit}\n")
            handle.flush()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def pause(role: str, timers: dict[str, bool], *, unpack: bool) -> None:
    if not SYSTEMD_RUNTIME.is_dir() or not timers:
        return
    keys = ("agent",) if role == "agent" else SERVER_DRAIN
    if role == "server" and unpack:
        keys += ("watchdog",)
    stop = {timer_unit(key) for key in keys if timers.get(timer_unit(key))}
    restore = {unit for unit, enabled in timers.items() if enabled} & {
        timer_unit(key) for key in (("agent",) if role == "agent" else (*SERVER_DRAIN, "watchdog"))
    }
    if role == "server" and installed(API_SERVICE):
        restore.add(API_SERVICE)
        if unpack:
            stop.update(unit for unit in (API_SERVICE, "argent-sentinel-watchdog.service") if installed(unit))
    if role == "agent" and unpack and installed("argent-sentinel-agent.service"):
        stop.add("argent-sentinel-agent.service")

    previously_active = {
        unit for unit in stop & restore
        if active_state(unit) in {"active", "activating", "reloading"}
    }
    write_paused(role, (read_paused(role) & restore) | previously_active)
    apply({unit: False for unit, enabled in timers.items() if not enabled})
    if stop:
        systemctl("stop", *sorted(stop))


def restore(role: str, timers: dict[str, bool], *, unpack: bool) -> None:
    path = PAUSED_FILES[role]
    if not SYSTEMD_RUNTIME.is_dir() or not path.exists():
        return
    pending = read_paused(role)
    allowed = {unit for unit, enabled in timers.items() if enabled}
    if role == "server" and unpack and installed(API_SERVICE):
        allowed.add(API_SERVICE)
    pending &= allowed
    # Remove disallowed entries before starting units so old package hooks
    # can only retry allowed timers if this hook itself has an error.
    write_paused(role, pending)
    apply({unit: False for unit, enabled in timers.items() if not enabled})
    for unit in sorted(pending):
        if unit_file_state(unit) not in {"masked", "masked-runtime"}:
            systemctl("start", unit)
    path.unlink(missing_ok=True)


def manage(role: str, action: str, timers: dict[str, bool]) -> None:
    if action == "apply":
        if SYSTEMD_RUNTIME.is_dir() and PAUSED_FILES[role].exists():
            raise TimerPolicyError(f"{role} timers are paused for package configuration")
        apply(timers)
    elif action in {"_preinst", "_pause"}:
        pause(role, timers, unpack=action == "_preinst")
    elif action in {"_abort", "_restore"}:
        restore(role, timers, unpack=action == "_abort")
    elif action == "_finish":
        apply(timers)
        PAUSED_FILES[role].unlink(missing_ok=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--role", choices=tuple(DEFAULTS), help="Only manage timers from this package")
    parser.add_argument("--timer", choices=tuple(name for keys in DEFAULTS.values() for name in keys))
    parser.add_argument("action", metavar="{status,apply}", choices=(
        "status", "apply", "_preinst", "_pause", "_abort", "_restore", "_finish",
    ))
    args = parser.parse_args()
    if args.action.startswith("_") and (not args.role or args.timer):
        parser.error("package actions require --role")
    if args.role and args.timer and args.timer not in DEFAULTS[args.role]:
        parser.error(f"{args.timer} is not a {args.role} timer")
    roles = (args.role,) if args.role else tuple(DEFAULTS)
    try:
        selected = {role: installed_timers(role, args.timer) for role in roles}
        if args.timer and not any(selected.values()):
            raise TimerPolicyError(f"{timer_unit(args.timer)} is not installed")
        config = {role: read_overrides(role) for role, keys in selected.items() if keys or args.role}
        output = {}
        for role, keys in selected.items():
            if role not in config:
                continue
            settings = config[role]
            timers = {timer_unit(key): settings.get(key, DEFAULTS[role][key]) for key in keys}
            if args.action == "status":
                for key in keys:
                    unit = timer_unit(key)
                    output[key] = {
                        "unit": unit,
                        "desired_enabled": timers[unit],
                        "source": "config" if key in settings else "default",
                        "unit_file_state": unit_file_state(unit),
                        "active_state": active_state(unit) if SYSTEMD_RUNTIME.is_dir() else None,
                    }
            elif SYSTEMD_RUNTIME.is_dir():
                with PAUSED_FILES[role].with_suffix(".lock").open("a") as lock:
                    fcntl.flock(lock, fcntl.LOCK_EX)
                    manage(role, args.action, timers)
            else:
                manage(role, args.action, timers)
        if args.action == "status":
            print(json.dumps(output, indent=2, sort_keys=True))
    except (TimerPolicyError, OSError, UnicodeError) as exc:
        print(f"argent-sentinel-timers: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

# EOF: src/timer_policy.py
