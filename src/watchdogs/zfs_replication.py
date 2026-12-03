#!/usr/bin/env python3
# src/watchdogs/zfs_replication.py
"""ZFS replication (Syncoid) watchdog, observe-only.

Reads a per-run event ledger (JSON lines written by the site's Syncoid
cron wrapper: ``{"epoch": N, "job": "HIWRITE", "event": "attempt" |
"success" | "failure" | "skip", "rc": N}``) plus read-only ``zfs``,
``zpool`` and ``systemctl`` output, and reports:

* attempts, successes, failures and lock skips per job;
* hours without success (warn / critical) and consecutive lock skips;
* per-dataset lag of the newest archive snapshot;
* archive datasets that are mounted (never expected);
* read-only drift on datasets that must be ``readonly=on``;
* missing or failed maintenance (systemd units, scrub age).

It never runs Syncoid, takes the replication lock or changes ZFS state.
"""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
import re
import time
from typing import Any, Iterable, Mapping

from watchdog_runtime import command_ok, run_command

EVENTS = {"attempt", "success", "failure", "skip"}
HOUR = 3600
SCRUB_RE = re.compile(r"scan: scrub (?:repaired|in progress).*? on (\w{3} \w{3} +\d+ [\d:]+ \d{4})")


def validate(config: Mapping[str, Any]) -> list[str]:
    errors: list[str] = []
    if str(config.get("mode", "observe")) != "observe":
        errors.append("mode must be observe")
    if not str(config.get("ledger_file", "")).startswith("/"):
        errors.append("ledger_file must be an absolute path")
    jobs = config.get("jobs")
    if not isinstance(jobs, Mapping) or not jobs:
        errors.append("jobs must map job names to {target: dataset}")
    else:
        for name, job in jobs.items():
            if not isinstance(job, Mapping) or not str(job.get("target", "")):
                errors.append(f"job {name} needs a target dataset")
    warn = float(config.get("warn_hours_without_success", 3))
    crit = float(config.get("critical_hours_without_success", 6))
    if not 0 < warn < crit:
        errors.append("warn_hours_without_success must be > 0 and < critical_hours_without_success")
    if int(config.get("skip_warn_consecutive", 3)) < 2:
        errors.append("skip_warn_consecutive must be at least 2")
    return errors


def parse_ledger(lines: Iterable[str]) -> list[dict[str, Any]]:
    events = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if isinstance(item, dict) and item.get("event") in EVENTS and item.get("job"):
            try:
                item["epoch"] = int(item["epoch"])
            except (KeyError, TypeError, ValueError):
                continue
            events.append(item)
    return sorted(events, key=lambda item: item["epoch"])


def job_summary(events: list[Mapping[str, Any]], job: str, now: int) -> dict[str, Any]:
    mine = [item for item in events if item["job"] == job]
    counts = {name: sum(1 for item in mine if item["event"] == name) for name in sorted(EVENTS)}
    outcomes = [item for item in mine if item["event"] != "attempt"]
    consecutive_skips = 0
    for item in reversed(outcomes):
        if item["event"] != "skip":
            break
        consecutive_skips += 1
    successes = [item["epoch"] for item in mine if item["event"] == "success"]
    attempts = [item["epoch"] for item in mine if item["event"] == "attempt"]
    last_success = max(successes) if successes else None
    reference = last_success if last_success is not None else (min(item["epoch"] for item in mine) if mine else None)
    return {
        "counts": counts,
        "consecutive_skips": consecutive_skips,
        "last_outcome": outcomes[-1]["event"] if outcomes else None,
        "last_rc": outcomes[-1].get("rc") if outcomes else None,
        "last_success_epoch": last_success,
        "last_attempt_epoch": max(attempts) if attempts else None,
        "hours_without_success": None if reference is None else round((now - reference) / HOUR, 2),
    }


def evaluate(
    events: list[Mapping[str, Any]],
    datasets: Mapping[str, Mapping[str, Any]],
    maintenance: list[Mapping[str, Any]],
    config: Mapping[str, Any],
    *,
    now: int,
) -> dict[str, Any]:
    """Pure evaluation used by check() and the tests.

    datasets: {name: {"mounted": bool, "readonly": bool, "newest_snapshot_epoch": int|None}}
    maintenance: [{"name": str, "ok": bool, "age_hours": float|None, "max_age_hours": float}]
    """
    warn_h = float(config.get("warn_hours_without_success", 3))
    crit_h = float(config.get("critical_hours_without_success", 6))
    lag_warn = float(config.get("lag_warn_hours", warn_h))
    lag_crit = float(config.get("lag_critical_hours", crit_h))
    skip_warn = int(config.get("skip_warn_consecutive", 3))
    attempt_gap = float(config.get("max_hours_between_attempts", 2))
    readonly_prefixes = [str(item) for item in config.get("readonly_required", [])]

    warnings: list[str] = []
    criticals: list[str] = []
    notes: list[str] = []
    jobs: dict[str, Any] = {}
    for job in config.get("jobs", {}):
        summary = job_summary(events, job, now)
        jobs[job] = summary
        hours = summary["hours_without_success"]
        if hours is None:
            warnings.append(f"{job}: no replication events recorded")
            continue
        if hours >= crit_h:
            criticals.append(f"{job}: no successful replication for {hours:.1f} h")
        elif hours >= warn_h:
            warnings.append(f"{job}: no successful replication for {hours:.1f} h")
        if summary["consecutive_skips"] >= skip_warn:
            warnings.append(f"{job}: {summary['consecutive_skips']} consecutive lock skips")
        elif summary["consecutive_skips"]:
            notes.append(f"{job}: lock skip recorded ({summary['consecutive_skips']} in a row)")
        if summary["last_outcome"] == "failure":
            warnings.append(f"{job}: last run failed (rc={summary['last_rc']})")
        last_attempt = summary["last_attempt_epoch"]
        if last_attempt is None or now - last_attempt > attempt_gap * HOUR:
            warnings.append(f"{job}: no attempt in the last {attempt_gap:g} h (schedule missing?)")

    lag: dict[str, float | None] = {}
    mounted: list[str] = []
    drift: list[str] = []
    for name, info in sorted(datasets.items()):
        newest = info.get("newest_snapshot_epoch")
        lag[name] = None if newest is None else round((now - int(newest)) / HOUR, 2)
        if info.get("mounted"):
            mounted.append(name)
        if any(name == p.rstrip("/") or name.startswith(p if p.endswith("/") else p + "/") for p in readonly_prefixes) and not info.get("readonly"):
            drift.append(name)
    for name, hours in lag.items():
        if hours is None:
            warnings.append(f"{name}: no snapshots on the archive")
        elif hours >= lag_crit:
            criticals.append(f"{name}: archive lag {hours:.1f} h")
        elif hours >= lag_warn:
            warnings.append(f"{name}: archive lag {hours:.1f} h")
    if mounted:
        criticals.append("unexpected archive mounts: " + ", ".join(mounted))
    if drift:
        warnings.append("read-only drift (readonly=off): " + ", ".join(drift))

    maint: list[dict[str, Any]] = []
    for item in maintenance:
        entry = dict(item)
        age = item.get("age_hours")
        if not item.get("ok", True):
            warnings.append(f"maintenance {item['name']} failed")
        elif age is None:
            warnings.append(f"maintenance {item['name']} has never run")
        elif age > float(item.get("max_age_hours", 24)):
            warnings.append(f"maintenance {item['name']} last ran {age:.1f} h ago")
        maint.append(entry)

    status = "critical" if criticals else "warning" if warnings else "healthy"
    return {
        "status": status,
        "problems": criticals + warnings,
        "notes": notes,
        "jobs": jobs,
        "lag_hours": lag,
        "mounted": mounted,
        "readonly_drift": drift,
        "maintenance": maint,
    }


def _lines(command: list[str]) -> list[str] | None:
    result = run_command(command, timeout=45)
    if not command_ok(result):
        return None
    return str(result.get("stdout", "")).splitlines()


def collect_datasets(config: Mapping[str, Any]) -> dict[str, dict[str, Any]] | None:
    zfs = str(config.get("zfs_command", "/usr/sbin/zfs"))
    targets = [str(job["target"]) for job in config.get("jobs", {}).values()]
    props = _lines([zfs, "list", "-H", "-p", "-o", "name,mounted,readonly", "-r", *targets])
    snaps = _lines([zfs, "list", "-H", "-p", "-t", "snapshot", "-o", "name,creation", "-r", *targets])
    if props is None or snaps is None:
        return None
    datasets: dict[str, dict[str, Any]] = {}
    for line in props:
        parts = line.split("\t")
        if len(parts) == 3:
            datasets[parts[0]] = {
                "mounted": parts[1] == "yes",
                "readonly": parts[2] == "on",
                "newest_snapshot_epoch": None,
            }
    for line in snaps:
        parts = line.split("\t")
        if len(parts) != 2 or "@" not in parts[0]:
            continue
        name = parts[0].split("@", 1)[0]
        if name in datasets:
            created = int(parts[1])
            newest = datasets[name]["newest_snapshot_epoch"]
            datasets[name]["newest_snapshot_epoch"] = created if newest is None else max(newest, created)
    skip = {str(job.get("target")) for job in config.get("jobs", {}).values() if job.get("skip_parent")}
    return {name: info for name, info in datasets.items() if name not in skip}


def collect_maintenance(config: Mapping[str, Any], now: int) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    systemctl = str(config.get("systemctl_command", "/usr/bin/systemctl"))
    zpool = str(config.get("zpool_command", "/usr/sbin/zpool"))
    for unit in config.get("maintenance_units", []):
        lines = _lines([systemctl, "show", str(unit["unit"]), "-p", "Result", "-p",
                        "ExecMainExitTimestamp", "--timestamp=unix"]) or []
        values = dict(line.split("=", 1) for line in lines if "=" in line)
        stamp = values.get("ExecMainExitTimestamp", "").lstrip("@").strip()
        age = round((now - int(stamp)) / HOUR, 2) if stamp.isdigit() else None
        items.append({"name": unit["unit"], "ok": values.get("Result", "success") == "success",
                      "age_hours": age, "max_age_hours": float(unit.get("max_age_hours", 24))})
    for pool in config.get("scrub_pools", []):
        lines = _lines([zpool, "status", str(pool["pool"])]) or []
        match = SCRUB_RE.search("\n".join(lines))
        age = None
        if match:
            when = dt.datetime.strptime(" ".join(match.group(1).split()), "%a %b %d %H:%M:%S %Y")
            age = round((now - time.mktime(when.timetuple())) / HOUR, 2)
        items.append({"name": f"scrub {pool['pool']}", "ok": True, "age_hours": age,
                      "max_age_hours": float(pool.get("max_age_days", 35)) * 24})
    return items


def check(context: Mapping[str, Any], config: Mapping[str, Any], previous: Mapping[str, Any]) -> dict[str, Any]:
    started = time.monotonic()
    now = int(time.time())
    path = Path(str(config.get("ledger_file")))
    try:
        events = parse_ledger(path.read_text(encoding="utf-8").splitlines())
    except OSError:
        events = []
    datasets = collect_datasets(config)
    if datasets is None:
        datasets = {}
        unreadable = True
    else:
        unreadable = False
    result = evaluate(events, datasets, collect_maintenance(config, now), config, now=now)
    if unreadable:
        result["problems"].append("zfs list failed; archive state unknown")
        if result["status"] == "healthy":
            result["status"] = "warning"
    status = result["status"]
    if result["problems"]:
        summary = "Replication: " + "; ".join(result["problems"])
    else:
        summary = "Replication healthy: " + ", ".join(
            f"{job} last success {info['hours_without_success']:.1f} h ago"
            for job, info in result["jobs"].items()
        )
        if result["notes"]:
            summary += " (" + "; ".join(result["notes"]) + ")"
    return {
        "status": status,
        "severity": {"healthy": "info"}.get(status, status),
        "summary": summary[:1000],
        "metrics": {
            job: dict(info["counts"], consecutive_skips=info["consecutive_skips"],
                      hours_without_success=info["hours_without_success"])
            for job, info in result["jobs"].items()
        },
        "details": result,
        "public_details": {"lag_hours": result["lag_hours"], "problems": result["problems"]},
        "notify_admin": status != "healthy" or previous.get("status") not in (None, "healthy"),
        "notify_emergency": status == "critical",
        "duration_ms": round((time.monotonic() - started) * 1000),
    }


# EOF: src/watchdogs/zfs_replication.py
