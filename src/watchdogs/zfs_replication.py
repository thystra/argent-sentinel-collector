#!/usr/bin/env python3
# src/watchdogs/zfs_replication.py
"""ZFS replication (Syncoid) watchdog, observe-only.

Reads a per-run event ledger (JSON lines written by the site's Syncoid
cron wrapper: ``{"epoch": N, "job": "HIWRITE", "event": "attempt" |
"success" | "failure" | "skip", "rc": N}``) plus read-only ``zfs``,
``zpool`` and ``systemctl`` output, and reports:

* attempts, successes, failures and lock skips per job;
* hours without success (warn / critical) and consecutive lock skips;
* per-dataset lag, comparing source and archive snapshots by GUID;
* archive datasets that are mounted (never expected);
* read-only drift on datasets that must be ``readonly=on``;
* missing or failed maintenance (systemd units, scrub age; a resilver is
  not a scrub) and pool health (an expected OFFLINE mirror member is not
  a fault, anything else is);
* an operator maintenance marker that mutes lock-hold alerts only.

The ledger is written by the family-infrastructure ``zfs_syncoid_jobs``
role (``syncoid-ledger.sh``): ``{"epoch", "ts", "job", "event", "run",
"host", "rc", "duration_s", "reason"}`` with event ``attempt`` (start),
``skip`` (lock held), ``success`` or ``failure`` (end).

It never runs Syncoid, takes the replication lock or changes ZFS state.
"""

from __future__ import annotations

import datetime as dt
import json
import logging
from pathlib import Path
import re
import time
from typing import Any, Iterable, Mapping

from watchdog_runtime import command_ok, run_command

EVENTS = {"attempt", "success", "failure", "skip"}
HOUR = 3600
LOG = logging.getLogger("argent_sentinel.watchdog.zfs_replication")
SCAN_RE = re.compile(r"^\s*scan:\s*(.+)$", re.M)
SCAN_DATE_RE = re.compile(r"(?:on|since) (\w{3} \w{3} +\d+ [\d:]+ \d{4})")
SCAN_ERRORS_RE = re.compile(r"with (\d+) errors")
HISTORY_SCRUB_RE = r"^(\d{4}-\d\d-\d\d\.\d\d:\d\d:\d\d) zpool scrub (?:-\S+ )*%s\s*$"
VDEV_GROUP_RE = re.compile(r"^(mirror|raidz[123]?|draid\S*|replacing|spare)(-\d+)?$")
MAX_LEDGER_BYTES = 4 * 1024 * 1024
DEFAULT_MARKER = "/var/lib/argentwolf/zfs-syncoid/maintenance.json"


def validate(config: Mapping[str, Any]) -> list[str]:
    errors: list[str] = []
    if str(config.get("mode", "observe")) != "observe":
        errors.append("mode must be observe")
    if not str(config.get("ledger_file", "")).startswith("/"):
        errors.append("ledger_file must be an absolute path")
    jobs = config.get("jobs", {})
    if not isinstance(jobs, Mapping):
        errors.append("jobs must map job names to {source, target} datasets")
    elif not jobs:
        # Empty jobs is the packaged default. Other modules (unbound, php_fpm)
        # only require host-specific settings when the module is enabled, so
        # a generic install can validate-config with no local override.
        if config.get("enabled"):
            errors.append(
                "jobs must map job names to {source, target} datasets when the module is enabled"
            )
    else:
        for name, job in jobs.items():
            if not isinstance(job, Mapping) or not str(job.get("target", "")):
                errors.append(f"job {name} needs a target dataset")
            elif not str(job.get("source", "")):
                errors.append(f"job {name} needs a source dataset (snapshots are compared by GUID)")
    for key in ("exclude_datasets", "readonly_required", "readonly_pending"):
        value = config.get(key, [])
        if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
            errors.append(f"{key} must be a list of dataset names")
    marker_max = float(config.get("maintenance_marker_max_hours", 12))
    if not 2 <= marker_max <= 72:
        errors.append("maintenance_marker_max_hours must be between 2 and 72")
    for spec in config.get("pool_health", []) or []:
        if not isinstance(spec, Mapping) or not str(spec.get("pool", "")):
            errors.append("pool_health entries need a pool name")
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
    real = [item for item in outcomes if item["event"] != "skip"]
    successes = [item["epoch"] for item in mine if item["event"] == "success"]
    attempts = [item["epoch"] for item in mine if item["event"] == "attempt"]
    last_success = max(successes) if successes else None
    reference = last_success if last_success is not None else (min(item["epoch"] for item in mine) if mine else None)
    return {
        "counts": counts,
        "consecutive_skips": consecutive_skips,
        "last_outcome": outcomes[-1]["event"] if outcomes else None,
        "last_rc": outcomes[-1].get("rc") if outcomes else None,
        "last_real_outcome": real[-1]["event"] if real else None,
        "last_real_rc": real[-1].get("rc") if real else None,
        "last_success_epoch": last_success,
        "last_attempt_epoch": max(attempts) if attempts else None,
        "hours_without_success": None if reference is None else round((now - reference) / HOUR, 2),
    }


def is_excluded(name: str, patterns: Iterable[str]) -> bool:
    """Config exclude: an exact dataset name, or a prefix when it ends in "/"."""
    for pattern in patterns:
        if pattern.endswith("/"):
            if name.startswith(pattern):
                return True
        elif name == pattern:
            return True
    return False


def _parse_time(value: Any) -> float | None:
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
    expires = _parse_time(data.get("expires_at"))
    if expires is None:
        return {"status": "invalid", "problem": "expires_at is required (epoch or ISO time with offset)"}
    created = _parse_time(data.get("created_at")) if data.get("created_at") is not None else None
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


def load_marker(config: Mapping[str, Any], now: int) -> dict[str, Any]:
    path_text = str(config.get("maintenance_marker_file", DEFAULT_MARKER))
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
        result = assess_marker(raw, now, float(config.get("maintenance_marker_max_hours", 12)), mode)
    if result["status"] in {"invalid", "too_long", "expired"}:
        LOG.warning("zfs_replication: maintenance marker %s ignored (%s): %s", path, result["status"],
                    result.get("problem"))
    return result


def _marker_applies(marker: Mapping[str, Any] | None, job: str) -> bool:
    if not marker or marker.get("status") != "active":
        return False
    jobs = marker.get("jobs")
    return jobs is None or job in jobs


def scan_info(status_text: str) -> dict[str, Any]:
    """Classify the ``scan:`` line of ``zpool status``: scrub, resilver or none."""
    match = SCAN_RE.search(status_text)
    if not match:
        return {"kind": "none"}
    line = match.group(1).strip()
    lowered = line.lower()
    kind = "scrub" if lowered.startswith("scrub") else "resilver" if lowered.startswith("resilver") else "none"
    when = None
    date = SCAN_DATE_RE.search(line)
    if date:
        parsed = dt.datetime.strptime(" ".join(date.group(1).split()), "%a %b %d %H:%M:%S %Y")
        when = time.mktime(parsed.timetuple())
    errors = SCAN_ERRORS_RE.search(line)
    return {
        "kind": kind,
        "in_progress": "in progress" in lowered or "paused" in lowered,
        "canceled": "canceled" in lowered,
        "epoch": when,
        "errors": int(errors.group(1)) if errors else 0,
        "line": line[:160],
    }


def history_scrub_epoch(history_text: str, pool: str) -> float | None:
    """Newest ``zpool scrub POOL`` start time in ``zpool history`` (local time)."""
    pattern = re.compile(HISTORY_SCRUB_RE % re.escape(pool), re.M)
    newest = None
    for stamp in pattern.findall(history_text):
        when = time.mktime(dt.datetime.strptime(stamp, "%Y-%m-%d.%H:%M:%S").timetuple())
        newest = when if newest is None else max(newest, when)
    return newest


def _count(value: str) -> int | None:
    return int(value) if value.isdigit() else None


def assess_pool(status_text: str, spec: Mapping[str, Any]) -> dict[str, Any]:
    """Pool health from ``zpool status`` text.

    A pool may be DEGRADED only because of expected OFFLINE members: at most
    ``expected_offline_per_mirror`` per mirror (default 0) and, when
    ``expected_offline`` is given, only devices whose name contains one of
    those serials. FAULTED/UNAVAIL/REMOVED members, read/write/checksum
    counters above the ``accepted_errors`` baseline (device substring ->
    {read, write, cksum}; unlisted counters default to 0, so a baseline
    is not a mute) and data errors are always problems.
    """
    pool = str(spec["pool"])
    per_mirror = int(spec.get("expected_offline_per_mirror", 0))
    expected = [str(item) for item in spec.get("expected_offline", [])]
    accepted = spec.get("accepted_errors", {}) or {}
    problems: list[str] = []
    offline: list[str] = []
    pool_state = ""
    in_table = False
    group_offline: dict[str, int] = {}
    group = ""
    for raw_line in status_text.splitlines():
        if re.match(r"^\s*NAME\s+STATE\s+READ\s+WRITE\s+CKSUM", raw_line):
            in_table = True
            continue
        if in_table and raw_line.strip() == "":
            in_table = False
        if not in_table:
            continue
        parts = raw_line.split()
        if len(parts) < 5:
            group = ""  # a section header such as "logs" or "cache"
            continue
        name, state, read, write, cksum = parts[:5]
        body = raw_line.lstrip("\t")
        indent = len(body) - len(body.lstrip(" "))
        is_group = name == pool or bool(VDEV_GROUP_RE.match(name))
        if name == pool:
            pool_state = state
            group = ""
        elif is_group:
            group = name
        if not is_group:
            key = group if group and indent > 2 else name
            if state == "OFFLINE":
                offline.append(name)
                group_offline[key] = group_offline.get(key, 0) + 1
                if expected and not any(token in name for token in expected):
                    problems.append(f"{pool}: unexpected OFFLINE member {name}")
            elif state != "ONLINE":
                problems.append(f"{pool}: device {name} is {state}")
        elif state not in {"ONLINE", "DEGRADED"} and name != pool:
            problems.append(f"{pool}: {name} is {state}")
        base = next((v for k, v in accepted.items() if k in name), {}) if not is_group else {}
        for label, value, key in (("READ", read, "read"), ("WRITE", write, "write"), ("CKSUM", cksum, "cksum")):
            number = _count(value)
            allowed = int(base.get(key, 0)) if isinstance(base, Mapping) else 0
            if number is None or number > allowed:
                problems.append(f"{pool}: {name} has {value} {label} errors")
    for name, count in sorted(group_offline.items()):
        if count > per_mirror:
            problems.append(f"{pool}: {name} has {count} OFFLINE members (expected at most {per_mirror})")
    data = re.search(r"^\s*errors:\s*(.+)$", status_text, re.M)
    if data and not data.group(1).strip().lower().startswith("no known data errors"):
        problems.append(f"{pool}: data errors: {data.group(1).strip()[:120]}")
    scan = scan_info(status_text)
    if scan.get("errors"):
        problems.append(f"{pool}: last {scan['kind']} finished with {scan['errors']} errors")
    if not pool_state:
        problems.append(f"{pool}: pool state unknown")
    elif pool_state == "DEGRADED":
        if not offline and not problems:
            problems.append(f"{pool}: DEGRADED with no expected OFFLINE member")
    elif pool_state != "ONLINE":
        problems.append(f"{pool}: pool is {pool_state}")
    return {"pool": pool, "state": pool_state, "offline": offline, "problems": problems,
            "expected_offline_only": not problems and bool(offline)}


def build_datasets(
    props: Iterable[str],
    source_snaps: Iterable[str],
    target_snaps: Iterable[str],
    config: Mapping[str, Any],
) -> dict[str, dict[str, Any]]:
    """Per archive dataset: mount/readonly state and lag by snapshot GUID.

    ``props`` lines are ``name<TAB>mounted<TAB>readonly``; snapshot lines are
    ``dataset@snap<TAB>guid<TAB>creation`` (``zfs list -t snapshot -H -p -o
    name,guid,creation``). Lag is the age of the newest source snapshot that
    also exists on the archive (same GUID), not of the newest snapshot there.
    Datasets with no source are not alarmed on; they are listed as
    ``no_source``.
    """
    exclude = [str(item) for item in config.get("exclude_datasets", [])]

    def read(lines: Iterable[str]) -> dict[str, list[tuple[int, str]]]:
        found: dict[str, list[tuple[int, str]]] = {}
        for line in lines:
            parts = line.split("\t")
            if len(parts) != 3 or "@" not in parts[0] or not parts[2].isdigit():
                continue
            found.setdefault(parts[0].split("@", 1)[0], []).append((int(parts[2]), parts[1]))
        return found

    source = read(source_snaps)
    target = read(target_snaps)
    flags: dict[str, tuple[bool, bool]] = {}
    for line in props:
        parts = line.split("\t")
        if len(parts) == 3:
            flags[parts[0]] = (parts[1] == "yes", parts[2] == "on")
    result: dict[str, dict[str, Any]] = {}
    for job_name, job in config.get("jobs", {}).items():
        src_root, dst_root = str(job["source"]), str(job["target"])
        skip_parent = bool(job.get("skip_parent"))
        in_scope = {name for name in flags if name == dst_root or name.startswith(dst_root + "/")}
        for src in source:
            if src == src_root or src.startswith(src_root + "/"):
                in_scope.add(dst_root + src[len(src_root):])
        for dst in sorted(in_scope):
            if (skip_parent and dst == dst_root) or is_excluded(dst, exclude):
                continue
            src = src_root + dst[len(dst_root):]
            mounted, readonly = flags.get(dst, (False, False))
            info: dict[str, Any] = {"job": job_name, "mounted": mounted, "readonly": readonly,
                                    "state": "ok", "lag_epoch": None, "missing": 0}
            if dst not in flags:
                info["state"] = "missing_on_target"
            elif src not in source:
                info["state"] = "no_source"
            else:
                guids = {guid for _, guid in target.get(dst, [])}
                snaps = sorted(source[src])
                common = [item for item in snaps if item[1] in guids]
                if not common:
                    info["state"] = "no_common"
                else:
                    info["lag_epoch"] = common[-1][0]
                    info["missing"] = sum(1 for item in snaps if item[0] > common[-1][0] and item[1] not in guids)
            result[dst] = info
    return result


def evaluate(
    events: list[Mapping[str, Any]],
    datasets: Mapping[str, Mapping[str, Any]],
    maintenance: list[Mapping[str, Any]],
    config: Mapping[str, Any],
    *,
    now: int,
    pools: Iterable[Mapping[str, Any]] = (),
    marker: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Pure evaluation used by check() and the tests.

    datasets: {name: {"job", "mounted", "readonly", "state", "lag_epoch", "missing"}}
        (see build_datasets); lag_epoch is the creation time of the newest
        source snapshot also present on the archive (matched by GUID).
    maintenance: [{"name": str, "ok": bool, "age_hours": float|None, "max_age_hours": float,
        optional "scrub": True with "kind"/"in_progress"/"source" for pool scrubs}]
    pools: assess_pool() results; marker: assess_marker() / load_marker() result.
    """
    warn_h = float(config.get("warn_hours_without_success", 3))
    crit_h = float(config.get("critical_hours_without_success", 6))
    lag_warn = float(config.get("lag_warn_hours", warn_h))
    lag_crit = float(config.get("lag_critical_hours", crit_h))
    skip_warn = int(config.get("skip_warn_consecutive", 3))
    attempt_gap = float(config.get("max_hours_between_attempts", 2))
    readonly_prefixes = [str(item) for item in config.get("readonly_required", [])]
    pending_prefixes = [str(item) for item in config.get("readonly_pending", [])]
    exclude = [str(item) for item in config.get("exclude_datasets", [])]

    def under(name: str, prefixes: list[str]) -> bool:
        return any(name == p.rstrip("/") or name.startswith(p if p.endswith("/") else p + "/") for p in prefixes)

    warnings: list[str] = []
    criticals: list[str] = []
    notes: list[str] = []
    suppressed: list[str] = []
    muted_jobs: set[str] = set()
    jobs: dict[str, Any] = {}
    marker_text = ""
    if marker and marker.get("status") == "active":
        until = dt.datetime.fromtimestamp(int(marker["expires_epoch"])).strftime("%Y-%m-%d %H:%M")
        marker_text = f"maintenance marker ({marker['reason']}; by {marker['created_by']}; until {until})"
        notes.append(f"{marker_text} mutes lock-hold alerts only")
    elif marker and marker.get("status") in {"invalid", "too_long", "expired"}:
        notes.append(f"maintenance marker ignored ({marker['status']}: {marker.get('problem')})")

    def emit(bucket: list[str], text: str, muted: bool) -> None:
        if muted:
            suppressed.append(text)
        else:
            bucket.append(text)

    for job in config.get("jobs", {}):
        summary = job_summary(events, job, now)
        jobs[job] = summary
        hours = summary["hours_without_success"]
        if hours is None:
            warnings.append(f"{job}: no replication events recorded")
            continue
        # Only a planned lock hold is muted: the newest outcome is a skip and
        # the last run that really executed did not fail.
        muted = (_marker_applies(marker, job) and summary["last_outcome"] == "skip"
                 and summary["last_real_outcome"] != "failure")
        if muted:
            muted_jobs.add(job)
        if hours >= crit_h:
            emit(criticals, f"{job}: no successful replication for {hours:.1f} h", muted)
        elif hours >= warn_h:
            emit(warnings, f"{job}: no successful replication for {hours:.1f} h", muted)
        if summary["consecutive_skips"] >= skip_warn:
            emit(warnings, f"{job}: {summary['consecutive_skips']} consecutive lock skips", muted)
        elif summary["consecutive_skips"]:
            notes.append(f"{job}: lock skip recorded ({summary['consecutive_skips']} in a row)")
        if summary["last_real_outcome"] == "failure":
            warnings.append(f"{job}: last run failed (rc={summary['last_real_rc']})")
        last_attempt = summary["last_attempt_epoch"]
        if last_attempt is None or now - last_attempt > attempt_gap * HOUR:
            warnings.append(f"{job}: no attempt in the last {attempt_gap:g} h (schedule missing?)")

    lag: dict[str, float | None] = {}
    missing: dict[str, int] = {}
    no_source: list[str] = []
    mounted: list[str] = []
    drift: list[str] = []
    pending: list[str] = []
    for name, info in sorted(datasets.items()):
        if is_excluded(name, exclude):
            continue
        state = info.get("state", "ok")
        newest = info.get("lag_epoch")
        lag[name] = None if newest is None else round((now - int(newest)) / HOUR, 2)
        missing[name] = int(info.get("missing", 0) or 0)
        if state == "no_source":
            no_source.append(name)
        if info.get("mounted"):
            mounted.append(name)
        if not info.get("readonly"):
            if under(name, readonly_prefixes):
                drift.append(name)
            elif under(name, pending_prefixes):
                pending.append(name)
    for name, hours in lag.items():
        info = datasets[name]
        state = info.get("state", "ok")
        muted = info.get("job") in muted_jobs
        extra = f", {missing[name]} source snapshots missing on the archive" if missing[name] else ""
        if state == "no_source":
            continue
        if state == "missing_on_target":
            warnings.append(f"{name}: dataset missing on the archive")
        elif state == "no_common" or hours is None:
            emit(warnings, f"{name}: no snapshot in common with the source", muted)
        elif hours >= lag_crit:
            emit(criticals, f"{name}: archive lag {hours:.1f} h{extra}", muted)
        elif hours >= lag_warn:
            emit(warnings, f"{name}: archive lag {hours:.1f} h{extra}", muted)
    if mounted:
        criticals.append("unexpected archive mounts: " + ", ".join(mounted))
    if drift:
        warnings.append("read-only drift (readonly=off): " + ", ".join(drift))
    if pending:
        notes.append(f"read-only not yet enforced on {len(pending)} datasets (info): " + ", ".join(pending[:3])
                     + (" ..." if len(pending) > 3 else ""))
    if suppressed:
        notes.append("suppressed by maintenance marker: " + "; ".join(suppressed))

    pool_list = [dict(item) for item in pools]
    for item in pool_list:
        warnings.extend(item.get("problems", []))

    maint: list[dict[str, Any]] = []
    last_scrub: dict[str, Any] = {}
    for item in maintenance:
        entry = dict(item)
        age = item.get("age_hours")
        if item.get("scrub"):
            pool = str(item.get("pool", item["name"]))
            last_scrub[pool] = {"age_hours": age, "source": item.get("source"),
                                "last_scan": item.get("last_scan")}
            if item.get("in_progress"):
                notes.append(f"{item['name']}: in progress")
            elif age is None:
                notes.append(f"last scrub of {pool} unknown (last scan: {item.get('last_scan', 'none')})")
            elif age > float(item.get("max_age_hours", 24)):
                warnings.append(f"maintenance {item['name']} last ran {age:.1f} h ago")
            maint.append(entry)
            continue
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
        "suppressed": suppressed,
        "jobs": jobs,
        "lag_hours": lag,
        "missing_snapshots": {name: count for name, count in missing.items() if count},
        "no_source": no_source,
        "mounted": mounted,
        "readonly_drift": drift,
        "readonly_pending": pending,
        "maintenance": maint,
        "last_scrub": last_scrub,
        "pools": pool_list,
        "maintenance_marker": dict(marker or {"status": "absent"}),
    }


def _lines(command: list[str]) -> list[str] | None:
    result = run_command(command, timeout=45)
    if not command_ok(result):
        return None
    return str(result.get("stdout", "")).splitlines()


def collect_datasets(config: Mapping[str, Any]) -> dict[str, dict[str, Any]] | None:
    zfs = str(config.get("zfs_command", "/usr/sbin/zfs"))
    jobs = config.get("jobs", {}).values()
    targets = [str(job["target"]) for job in jobs]
    sources = [str(job["source"]) for job in jobs]
    props = _lines([zfs, "list", "-H", "-p", "-o", "name,mounted,readonly", "-r", *targets])
    snap_cmd = [zfs, "list", "-H", "-p", "-t", "snapshot", "-o", "name,guid,creation", "-r"]
    target_snaps = _lines([*snap_cmd, *targets])
    source_snaps = _lines([*snap_cmd, *sources])
    if props is None or target_snaps is None or source_snaps is None:
        return None
    return build_datasets(props, source_snaps, target_snaps, config)


def _pool_status(config: Mapping[str, Any], pool: str, cache: dict[str, str]) -> str:
    if pool not in cache:
        zpool = str(config.get("zpool_command", "/usr/sbin/zpool"))
        cache[pool] = "\n".join(_lines([zpool, "status", pool]) or [])
    return cache[pool]


def collect_maintenance(config: Mapping[str, Any], now: int, cache: dict[str, str] | None = None) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    cache = {} if cache is None else cache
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
        name = str(pool["pool"])
        scan = scan_info(_pool_status(config, name, cache))
        epoch, source = None, None
        if scan["kind"] == "scrub" and not scan.get("canceled") and scan.get("epoch") is not None:
            epoch, source = scan["epoch"], "status"
        if epoch is None and not scan.get("in_progress"):
            # The newest scan was a resilver, a canceled scrub or none: look
            # for the last scrub start in the pool history. A resilver is
            # not a scrub, and none known is reported, not paged.
            history = "\n".join(_lines([zpool, "history", name]) or [])
            epoch = history_scrub_epoch(history, name)
            source = "history (start time)" if epoch is not None else None
        age = None if epoch is None else round((now - epoch) / HOUR, 2)
        items.append({"name": f"scrub {name}", "pool": name, "scrub": True, "ok": True, "age_hours": age,
                      "max_age_hours": float(pool.get("max_age_days", 35)) * 24, "source": source,
                      "in_progress": bool(scan.get("in_progress")) and scan["kind"] == "scrub",
                      "last_scan": scan.get("line", "none")})
    return items


def read_ledger(path: Path) -> list[dict[str, Any]]:
    try:
        size = path.stat().st_size
        with path.open("rb") as handle:
            if size > MAX_LEDGER_BYTES:
                handle.seek(size - MAX_LEDGER_BYTES)
                handle.readline()  # drop the partial first line
            text = handle.read().decode("utf-8", "replace")
    except OSError:
        return []
    return parse_ledger(text.splitlines())


def check(context: Mapping[str, Any], config: Mapping[str, Any], previous: Mapping[str, Any]) -> dict[str, Any]:
    started = time.monotonic()
    now = int(time.time())
    events = read_ledger(Path(str(config.get("ledger_file"))))
    datasets = collect_datasets(config)
    if datasets is None:
        datasets = {}
        unreadable = True
    else:
        unreadable = False
    cache: dict[str, str] = {}
    maintenance = collect_maintenance(config, now, cache)
    pools = [assess_pool(_pool_status(config, str(spec["pool"]), cache), spec)
             for spec in config.get("pool_health", []) or []]
    marker = load_marker(config, now)
    result = evaluate(events, datasets, maintenance, config, now=now, pools=pools, marker=marker)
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
        "public_details": {"lag_hours": result["lag_hours"], "problems": result["problems"],
                           "last_scrub": result["last_scrub"],
                           "maintenance_marker": result["maintenance_marker"].get("status")},
        "notify_admin": status != "healthy" or previous.get("status") not in (None, "healthy"),
        "notify_emergency": status == "critical",
        "duration_ms": round((time.monotonic() - started) * 1000),
    }


# EOF: src/watchdogs/zfs_replication.py
