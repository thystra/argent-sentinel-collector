#!/usr/bin/env python3
# src/watchdogs/dovecot.py
"""Dovecot IMAP health, evidence capture and bounded remediation watchdog.

Checks (no credentials, every command and socket bounded by a timeout):

* ``dovecot.service`` is active (``systemctl is-active``);
* an IMAP greeting starting ``* OK`` arrives over implicit TLS on
  127.0.0.1:993 within ``greeting_timeout_seconds`` (10). The connection is
  closed right after the greeting; no login or ``doveadm auth test`` is ever
  attempted, so fail2ban and Sentinel's own mail rules are not involved;
* at least ``auth_worker_min`` (1) ``dovecot/auth -w`` worker processes run;
* no new ``auth: Error: ... timed out after`` lines in Dovecot's journal since
  the previous run (journal cursor kept in the module state);
* imap-login process count against ``process_limit``: warning only, never
  remediated.

On the first failed check of an incident the module captures evidence to
``<incident_dir>/dovecot/<stamp>.tar.gz``. In remediate mode, after
``failures_before_remediation`` (3) consecutive failed checks it runs
``doveadm reload`` and re-checks, then ``systemctl restart`` and re-checks.
Attempts are rate limited (1 per 30 min, 3 per 6 h); beyond that it only
alerts as critical. An active planned-maintenance marker pauses only the
reload and restart: checks, evidence and alerts continue, and a failure that
lasts longer than ``maintenance_page_after_seconds`` (15 min) under a marker
still pages the emergency recipients.
"""

from __future__ import annotations

import logging
from pathlib import Path
import re
import shutil
import socket
import ssl
import tarfile
import time
from typing import Any, Mapping

from watchdog_maintenance import load_marker, marker_status_detail, marker_until_text
from watchdog_runtime import command_ok, local_text, run_command, utc_text, write_command_capture

LOG = logging.getLogger("argent_sentinel.watchdog.dovecot")
DEFAULT_MARKER = "/var/lib/argent-sentinel/watchdogs/maintenance/dovecot.json"
DEFAULT_MARKER_MAX_HOURS = 6
DEFAULT_TIMEOUT_PATTERN = r"auth\S*: Error: .*timed out after"
AUTH_WORKER_RE = re.compile(r"^dovecot/(?:auth -w\b|auth-worker\b)")
AUTH_MASTER_RE = re.compile(r"^dovecot/auth(?:\s*$|:)")
IMAP_LOGIN_RE = re.compile(r"^dovecot/imap-login\b")
CURSOR_PREFIX = "-- cursor: "
HARD_CHECKS = ("service", "imap_greeting", "auth_worker", "auth_timeouts")

# Indirections so tests can stub time without touching the real clock.
_now = time.time
_sleep = time.sleep


def _int(config: Mapping[str, Any], key: str, default: int) -> int:
    return int(config.get(key, default))


def validate(config: Mapping[str, Any]) -> list[str]:
    errors: list[str] = []
    if str(config.get("mode", "")) not in {"observe", "remediate"}:
        errors.append("mode must be observe or remediate")
    if _int(config, "interval_seconds", 0) < 60:
        errors.append("interval_seconds must be at least 60")
    if not 1 <= _int(config, "greeting_timeout_seconds", 10) <= 30:
        errors.append("greeting_timeout_seconds must be between 1 and 30")
    if not 1 <= _int(config, "imap_port", 993) <= 65535:
        errors.append("imap_port must be a TCP port")
    if _int(config, "failures_before_remediation", 3) < 1:
        errors.append("failures_before_remediation must be at least 1")
    if _int(config, "remediation_max_per_window", 3) < 1:
        errors.append("remediation_max_per_window must be at least 1")
    if _int(config, "remediation_min_interval_seconds", 1800) < 60:
        errors.append("remediation_min_interval_seconds must be at least 60")
    if _int(config, "auth_worker_min", 1) < 0:
        errors.append("auth_worker_min must not be negative")
    ratio = float(config.get("imap_login_warn_ratio", 0.8))
    if not 0 < ratio <= 1:
        errors.append("imap_login_warn_ratio must be in (0, 1]")
    max_hours = float(config.get("maintenance_marker_max_hours", DEFAULT_MARKER_MAX_HOURS))
    if not 0 < max_hours <= 6:
        errors.append("maintenance_marker_max_hours must be more than 0 and at most 6")
    try:
        re.compile(str(config.get("auth_timeout_pattern", DEFAULT_TIMEOUT_PATTERN)))
    except re.error as exc:
        errors.append(f"auth_timeout_pattern is not a valid regular expression: {exc}")
    if config.get("enabled"):
        for key, default in (("systemctl_command", "/usr/bin/systemctl"),
                             ("journalctl_command", "/usr/bin/journalctl"),
                             ("ps_command", "/usr/bin/ps")):
            if not Path(str(config.get(key, default))).is_file():
                errors.append(f"{key} does not exist: {config.get(key, default)}")
    return errors


# --- checks ------------------------------------------------------------------


def imap_greeting(host: str, port: int, timeout: float, verify: bool, server_name: str) -> dict[str, Any]:
    """Implicit-TLS connect and read the first line; never logs in."""

    started = time.monotonic()
    deadline = started + timeout
    result: dict[str, Any] = {"ok": False, "line": "", "error": ""}
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            context = ssl.create_default_context()
            if not verify:
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
            with context.wrap_socket(raw, server_hostname=server_name or (host if verify else None)) as tls:
                data = b""
                while b"\n" not in data and len(data) < 2048:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise socket.timeout("greeting timed out")
                    tls.settimeout(remaining)
                    chunk = tls.recv(512)
                    if not chunk:
                        break
                    data += chunk
        line = data.split(b"\n", 1)[0].decode("utf-8", "replace").strip()
        result["line"] = line[:200]
        result["ok"] = line.startswith("* OK")
        if not result["ok"]:
            result["error"] = "no '* OK' greeting" if line else "connection closed without a greeting"
    except (OSError, ssl.SSLError, ValueError) as exc:
        result["error"] = f"{exc.__class__.__name__}: {exc}"[:300]
    result["duration_ms"] = round((time.monotonic() - started) * 1000)
    return result


def _greeting(config: Mapping[str, Any]) -> dict[str, Any]:
    return imap_greeting(
        str(config.get("imap_host", "127.0.0.1")),
        _int(config, "imap_port", 993),
        float(config.get("greeting_timeout_seconds", 10)),
        bool(config.get("tls_verify", False)),
        str(config.get("tls_server_name", "")),
    )


def _service_active(config: Mapping[str, Any]) -> dict[str, Any]:
    result = run_command(
        [str(config.get("systemctl_command", "/usr/bin/systemctl")), "is-active",
         str(config.get("service", "dovecot.service"))],
        timeout=_int(config, "command_timeout_seconds", 10),
    )
    state = str(result.get("stdout", "")).strip() or ("timeout" if result.get("timed_out") else "unknown")
    return {"ok": command_ok(result) and state == "active", "state": state}


def parse_processes(text: str) -> dict[str, Any]:
    workers: list[int] = []
    masters: list[int] = []
    logins = 0
    for line in text.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) != 2 or not parts[0].isdigit():
            continue
        pid, args = int(parts[0]), parts[1].strip()
        if AUTH_WORKER_RE.match(args):
            workers.append(pid)
        elif AUTH_MASTER_RE.match(args):
            masters.append(pid)
        elif IMAP_LOGIN_RE.match(args):
            logins += 1
    return {"auth_workers": workers, "auth_masters": masters, "imap_logins": logins}


def _processes(config: Mapping[str, Any]) -> dict[str, Any]:
    result = run_command(
        [str(config.get("ps_command", "/usr/bin/ps")), "-eo", "pid=,args="],
        timeout=_int(config, "command_timeout_seconds", 10),
    )
    if not command_ok(result):
        return {"ok": False, "auth_workers": [], "auth_masters": [], "imap_logins": 0,
                "error": str(result.get("stderr", ""))[-300:] or "ps failed"}
    return dict(parse_processes(str(result.get("stdout", ""))), ok=True)


def _process_limit(config: Mapping[str, Any], runtime: dict[str, Any], now: int) -> int | None:
    """imap-login process_limit: explicit config, else doveconf (cached 1 h)."""

    supplied = _int(config, "imap_login_process_limit", 0)
    if supplied > 0:
        return supplied
    cached = runtime.get("process_limit")
    if isinstance(cached, Mapping) and now - int(cached.get("epoch", 0) or 0) < 3600:
        value = cached.get("value")
        return int(value) if isinstance(value, int) and value > 0 else None
    doveconf = str(config.get("doveconf_command", "/usr/bin/doveconf"))
    value: int | None = None
    for setting in ("service/imap-login/process_limit", "default_process_limit"):
        result = run_command([doveconf, "-h", setting], timeout=_int(config, "command_timeout_seconds", 10))
        text = str(result.get("stdout", "")).strip()
        if command_ok(result) and text.isdigit() and int(text) > 0:
            value = int(text)
            break
    runtime["process_limit"] = {"epoch": now, "value": value}
    return value


def _journal(config: Mapping[str, Any], runtime: dict[str, Any], now: int) -> dict[str, Any]:
    """New auth timeout lines since the saved journal cursor.

    The first run only records the cursor, so old lines never count. If the
    cursor is rejected (journal rotated or vacuumed) the check falls back to
    the time of the previous run.
    """

    pattern = re.compile(str(config.get("auth_timeout_pattern", DEFAULT_TIMEOUT_PATTERN)))
    base = [str(config.get("journalctl_command", "/usr/bin/journalctl")), "-u",
            str(config.get("service", "dovecot.service")), "--no-pager", "-q", "-o", "short-iso",
            "--show-cursor"]
    timeout = _int(config, "journal_timeout_seconds", 15)
    cursor = str(runtime.get("journal_cursor", "") or "")
    baseline = not cursor
    attempts = [base + ["-n", "1"]] if baseline else [base + [f"--after-cursor={cursor}", "-n", "5000"]]
    last_epoch = int(runtime.get("journal_checked_epoch", 0) or 0)
    if not baseline and last_epoch:
        attempts.append(base + [f"--since=@{last_epoch}", "-n", "5000"])
    result: Mapping[str, Any] = {}
    for args in attempts:
        result = run_command(args, timeout=timeout)
        if command_ok(result):
            break
    if not command_ok(result):
        return {"ok": True, "unavailable": True, "count": 0, "matches": [],
                "error": str(result.get("stderr", ""))[-300:] or "journalctl failed"}
    lines = str(result.get("stdout", "")).splitlines()
    matches: list[str] = []
    for line in lines:
        if line.startswith(CURSOR_PREFIX):
            runtime["journal_cursor"] = line[len(CURSOR_PREFIX):].strip()
        elif not baseline and pattern.search(line):
            matches.append(line.strip()[:400])
    runtime["journal_checked_epoch"] = now
    return {"ok": not matches, "baseline": baseline, "count": len(matches), "matches": matches[-5:]}


def run_checks(config: Mapping[str, Any], runtime: dict[str, Any], now: int, *, full: bool = True) -> dict[str, Any]:
    """Run the checks. ``full=False`` is the post-remediation re-check: service
    and greeting only (auth workers start on demand after a restart, and the
    journal is read by the next regular run)."""

    checks: dict[str, dict[str, Any]] = {}
    service = _service_active(config)
    checks["service"] = {"ok": service["ok"], "detail": f"{config.get('service', 'dovecot.service')} is {service['state']}"}
    greeting = _greeting(config)
    host = f"{config.get('imap_host', '127.0.0.1')}:{config.get('imap_port', 993)}"
    checks["imap_greeting"] = {
        "ok": greeting["ok"],
        "detail": (f"TLS greeting from {host} in {greeting.get('duration_ms')} ms" if greeting["ok"]
                   else f"no TLS '* OK' greeting from {host}: {greeting.get('error') or greeting.get('line')}"),
        "duration_ms": greeting.get("duration_ms"),
    }
    processes: dict[str, Any] = {"auth_workers": [], "auth_masters": [], "imap_logins": 0}
    warnings: dict[str, dict[str, Any]] = {}
    if full:
        processes = _processes(config)
        minimum = _int(config, "auth_worker_min", 1)
        workers = len(processes["auth_workers"])
        if not processes["ok"]:
            checks["auth_worker"] = {"ok": False, "detail": f"process list unavailable: {processes.get('error')}"}
        elif minimum > 0:
            checks["auth_worker"] = {"ok": workers >= minimum,
                                     "detail": f"{workers} dovecot/auth -w worker(s) running (minimum {minimum})"}
        journal = _journal(config, runtime, now)
        if journal.get("unavailable"):
            detail = f"journal unavailable, not judged: {journal.get('error')}"
        elif journal.get("baseline"):
            detail = "journal cursor recorded; older lines ignored"
        else:
            detail = f"{journal['count']} new auth timeout line(s) since the last run"
        checks["auth_timeouts"] = {"ok": journal["ok"], "detail": detail, "matches": journal.get("matches", [])}
        if processes["ok"]:
            limit = _process_limit(config, runtime, now)
            ratio = float(config.get("imap_login_warn_ratio", 0.8))
            logins = int(processes["imap_logins"])
            if limit:
                checks["imap_login_capacity"] = {"ok": True, "warning_only": True,
                                                 "detail": f"{logins} imap-login of process_limit {limit}"}
                if logins >= ratio * limit:
                    warnings["imap_login_capacity"] = {
                        "text": f"imap-login processes {logins} of process_limit {limit} (>= {ratio:.0%})"}
                    checks["imap_login_capacity"]["ok"] = False
    failed = {name: item for name, item in checks.items() if not item["ok"] and name in HARD_CHECKS}
    return {"checks": checks, "failed": failed, "warnings": warnings, "processes": processes}


# --- evidence ----------------------------------------------------------------


def read_proc_stack(pid: int) -> str:
    try:
        return Path(f"/proc/{int(pid)}/stack").read_text(encoding="utf-8", errors="replace")[:65536]
    except OSError as exc:
        return f"unavailable: {exc.__class__.__name__}: {exc}"


def capture_evidence(context: Mapping[str, Any], config: Mapping[str, Any], outcome: Mapping[str, Any]) -> Path:
    incident_root = Path(str(context["incident_dir"])) / "dovecot"
    incident_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    stamp = time.strftime("%Y%m%dT%H%M%S%z", time.localtime(_now()))
    work = incident_root / stamp
    suffix = 1
    while work.exists() or (incident_root / f"{work.name}.tar.gz").exists():
        work = incident_root / f"{stamp}-{suffix}"
        suffix += 1
    work.mkdir(mode=0o700)
    lines = ["===== ARGENT SENTINEL DOVECOT INCIDENT =====", f"Host: {context.get('hostname')}",
             f"Local time: {local_text()}", f"UTC time: {utc_text()}", "Failed checks:"]
    lines += [f"  {name}: {item['detail']}" for name, item in outcome["failed"].items()]
    for item in outcome["checks"].get("auth_timeouts", {}).get("matches", []):
        lines.append(f"  journal: {item}")
    (work / "incident.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (work / "incident.txt").chmod(0o600)
    service = str(config.get("service", "dovecot.service"))
    doveadm = str(config.get("doveadm_command", "/usr/bin/doveadm"))
    ss = str(config.get("ss_command", "/usr/bin/ss"))
    timeout = _int(config, "command_timeout_seconds", 10)
    commands = [
        ("processes", [str(config.get("ps_command", "/usr/bin/ps")), "-eo", "pid,ppid,stat,etimes,wchan:32,args"]),
        ("doveadm-process-status", [doveadm, "process", "status"]),
        ("doveadm-who", [doveadm, "who"]),
        ("sockets", [ss, "-tanp"]),
        ("socket-summary", [ss, "-s"]),
        ("service", [str(config.get("systemctl_command", "/usr/bin/systemctl")), "status", service, "--no-pager", "--full"]),
        ("journal", [str(config.get("journalctl_command", "/usr/bin/journalctl")), "-u", service, "-n",
                     str(_int(config, "journal_lines", 300)), "--no-pager", "-o", "short-iso"]),
    ]
    for name, args in commands:
        write_command_capture(work / f"{name}.txt", name, run_command(args, timeout=timeout))
    pids = list(outcome["processes"].get("auth_masters", []))[:4] + list(outcome["processes"].get("auth_workers", []))[:8]
    stacks = [f"===== /proc/{pid}/stack =====\n{read_proc_stack(pid)}" for pid in pids]
    (work / "auth-stacks.txt").write_text("\n".join(stacks) or "no dovecot/auth process found\n", encoding="utf-8")
    (work / "auth-stacks.txt").chmod(0o600)
    archive = incident_root / f"{work.name}.tar.gz"
    with tarfile.open(archive, "w:gz") as handle:
        handle.add(work, arcname=work.name)
    archive.chmod(0o600)
    shutil.rmtree(work)
    return archive


def _write_remediation_log(incident_archive: str, steps: list[tuple[str, Mapping[str, Any]]]) -> str:
    if not incident_archive:
        return ""
    base = Path(incident_archive)
    path = base.with_name(base.name.replace(".tar.gz", "") + f"-remediation-{time.strftime('%Y%m%dT%H%M%S', time.localtime(_now()))}.txt")
    try:
        parts = []
        for title, result in steps:
            temp = path.with_suffix(".part")
            write_command_capture(temp, title, result)
            parts.append(temp.read_text(encoding="utf-8"))
            temp.unlink()
        path.write_text("\n".join(parts), encoding="utf-8")
        path.chmod(0o600)
    except OSError:
        return ""
    return str(path)


# --- remediation ---------------------------------------------------------------


def rate_limit(config: Mapping[str, Any], attempts: list[int], now: int) -> dict[str, Any]:
    window = _int(config, "remediation_window_seconds", 21600)
    spacing = _int(config, "remediation_min_interval_seconds", 1800)
    maximum = _int(config, "remediation_max_per_window", 3)
    recent = sorted(int(item) for item in attempts if now - int(item) < window)
    reasons = []
    next_allowed = now
    if recent and now - recent[-1] < spacing:
        reasons.append(f"last attempt {round((now - recent[-1]) / 60)} min ago (minimum {spacing // 60} min)")
        next_allowed = max(next_allowed, recent[-1] + spacing)
    if len(recent) >= maximum:
        reasons.append(f"{len(recent)} attempts in the last {window // 3600} h (maximum {maximum})")
        next_allowed = max(next_allowed, recent[len(recent) - maximum] + window)
    return {"limited": bool(reasons), "reasons": reasons, "recent": recent, "next_allowed_epoch": next_allowed}


def _recheck_ok(recheck: Mapping[str, Any]) -> bool:
    return not recheck["failed"]


def _as_command(name: str, recheck: Mapping[str, Any]) -> dict[str, Any]:
    text = "\n".join(f"{key}: {'ok' if item['ok'] else 'FAILED'} - {item['detail']}"
                     for key, item in recheck["checks"].items())
    return {"args": [name], "returncode": 0 if _recheck_ok(recheck) else 1, "stdout": text, "stderr": "",
            "timed_out": False, "duration_ms": 0}


def remediate(config: Mapping[str, Any], runtime: dict[str, Any], now: int) -> dict[str, Any]:
    delay = max(0, _int(config, "recovery_delay_seconds", 10))
    service = str(config.get("service", "dovecot.service"))
    reload = run_command([str(config.get("doveadm_command", "/usr/bin/doveadm")), "reload"],
                         timeout=_int(config, "reload_timeout_seconds", 30))
    _sleep(delay)
    first = run_checks(config, runtime, now, full=False)
    steps: list[tuple[str, Mapping[str, Any]]] = [("doveadm reload", reload), ("re-check after reload", _as_command("re-check", first))]
    if _recheck_ok(first):
        return {"action": "reload", "success": True, "reload": reload, "restart": None, "recheck": first, "steps": steps}
    restart = run_command([str(config.get("systemctl_command", "/usr/bin/systemctl")), "restart", service],
                          timeout=_int(config, "restart_timeout_seconds", 90))
    _sleep(delay)
    second = run_checks(config, runtime, now, full=False)
    steps += [("systemctl restart", restart), ("re-check after restart", _as_command("re-check", second))]
    return {"action": "reload+restart", "success": _recheck_ok(second), "reload": reload, "restart": restart,
            "recheck": second, "steps": steps}


# --- result ----------------------------------------------------------------------


def _marker_text(marker: Mapping[str, Any]) -> str:
    return (f"remediation paused by maintenance marker ({marker.get('reason')}, "
            f"{marker.get('created_by')}, until {marker_until_text(marker)})")


def _summary(prefix: str, notes: list[str], limit: int = 400) -> str:
    text = "; ".join([prefix] + [note for note in notes if note])
    return text if len(text) <= limit else text[: limit - 3] + "..."


def check(context: Mapping[str, Any], config: Mapping[str, Any], previous: Mapping[str, Any]) -> dict[str, Any]:
    started = time.monotonic()
    now = int(_now())
    runtime: dict[str, Any] = dict(previous.get("runtime") or {}) if isinstance(previous.get("runtime"), Mapping) else {}
    marker_file = str(config.get("maintenance_marker_file", DEFAULT_MARKER))
    marker = load_marker(config, now, default_file=DEFAULT_MARKER, default_max_hours=DEFAULT_MARKER_MAX_HOURS,
                         logger=LOG, label="dovecot")
    marker_detail = marker_status_detail(marker, marker_file)
    marker_active = marker.get("status") == "active"
    outcome = run_checks(config, runtime, now)
    threshold = _int(config, "failures_before_remediation", 3)
    remediating = str(config.get("mode", "remediate")) == "remediate"
    attempts = [int(item) for item in runtime.get("remediations", []) if isinstance(item, (int, float))]
    limits = rate_limit(config, attempts, now)
    runtime["remediations"] = limits["recent"]

    notes: list[str] = []
    if marker_active:
        notes.append(_marker_text(marker) if outcome["failed"] else
                     f"maintenance marker active ({marker.get('reason')}, {marker.get('created_by')}, until {marker_until_text(marker)})")
    elif marker_detail.get("ignored"):
        notes.append(f"maintenance marker ignored ({marker_detail['status']}: {marker_detail['ignored_reason']})")

    details: dict[str, Any] = {
        "checks": outcome["checks"],
        "maintenance_marker": marker_detail,
        "remediation": {"attempts_in_window": len(limits["recent"]),
                        "last_attempt_epoch": limits["recent"][-1] if limits["recent"] else None,
                        "rate_limited": limits["limited"], "rate_limit_reasons": limits["reasons"],
                        "next_allowed_epoch": limits["next_allowed_epoch"] if limits["limited"] else None},
    }
    public_details: dict[str, Any] = {
        "checks": {name: bool(item["ok"]) for name, item in outcome["checks"].items()},
        "maintenance_marker": {key: value for key, value in marker_detail.items() if key != "file"},
        "remediation_attempts_in_window": len(limits["recent"]),
    }
    metrics = {
        "auth_workers": len(outcome["processes"].get("auth_workers", [])),
        "imap_logins": outcome["processes"].get("imap_logins", 0),
        "greeting_ms": outcome["checks"]["imap_greeting"].get("duration_ms"),
        "auth_timeout_lines": len(outcome["checks"].get("auth_timeouts", {}).get("matches", [])),
    }
    base = {"metrics": metrics, "details": details, "public_details": public_details}

    def finish(result: dict[str, Any]) -> dict[str, Any]:
        result.update(base)
        result["details"] = dict(details, **result.pop("extra_details", {}))
        result["runtime"] = runtime
        result["duration_ms"] = round((time.monotonic() - started) * 1000)
        return result

    # imap-login capacity: warning only, announced once per episode, never remediated.
    warning_text = "; ".join(item["text"] for item in outcome["warnings"].values())
    new_warning = bool(outcome["warnings"]) and not runtime.get("imap_warned")
    runtime["imap_warned"] = bool(outcome["warnings"])
    if warning_text:
        notes.append(warning_text + " (warning only, no remediation)")

    if not outcome["failed"]:
        was_alerted = bool(runtime.get("alerted"))
        incident = runtime.get("incident") or {}
        for key in ("hard_failures", "incident", "paused_since", "paused_announced", "paused_paged",
                    "rate_limit_announced", "alerted"):
            runtime.pop(key, None)
        status = "warning" if outcome["warnings"] else "healthy"
        prefix = "Dovecot recovered: all checks pass" if incident else "Dovecot IMAP checks pass"
        return finish({
            "status": status,
            "severity": "warning" if status == "warning" else ("recovered" if incident else "info"),
            "summary": _summary(prefix, notes),
            "event": "alert-update" if new_warning else "",
            "notify_admin": was_alerted or new_warning,
            "notify_emergency": False,
            "emergency_clear": True,
            "extra_details": {"recovered_incident": incident.get("archive")} if incident else {},
        })

    hard = int(runtime.get("hard_failures", 0) or 0) + 1
    runtime["hard_failures"] = hard
    failed_text = "; ".join(item["detail"] for item in outcome["failed"].values())
    if not runtime.get("incident"):
        try:
            archive = str(capture_evidence(context, config, outcome))
        except OSError as exc:
            archive = ""
            notes.append(f"evidence capture failed: {exc.__class__.__name__}")
        runtime["incident"] = {"archive": archive, "started_epoch": now}
    archive = str(runtime["incident"].get("archive", ""))
    details["incident_archive"] = archive
    public_details["incident_archive"] = archive
    details["consecutive_hard_failures"] = hard

    if marker_active:
        runtime.setdefault("paused_since", now)
    else:
        for key in ("paused_since", "paused_announced", "paused_paged"):
            runtime.pop(key, None)

    if not remediating:
        runtime["alerted"] = True
        return finish({"status": "critical", "severity": "critical",
                       "summary": _summary(f"Dovecot check failed ({failed_text}); observe-only mode did not remediate", notes),
                       "notify_admin": True, "notify_emergency": True})

    if marker_active:
        paused_for = now - int(runtime["paused_since"])
        page = paused_for > _int(config, "maintenance_page_after_seconds", 900) and not runtime.get("paused_paged")
        announce = hard >= threshold and not runtime.get("paused_announced")
        if announce:
            runtime["paused_announced"] = True
        if page:
            runtime["paused_paged"] = True
            notes.append(f"failing for {paused_for // 60} min under the maintenance marker")
        if announce or page:
            runtime["alerted"] = True
        details["remediation"]["paused_by_marker"] = True
        return finish({"status": "critical", "severity": "critical",
                       "summary": _summary(f"Dovecot check failed {hard}x ({failed_text})", notes),
                       "event": "alert-update" if (announce or page) else "",
                       "notify_admin": announce or page, "notify_emergency": page})

    if hard < threshold:
        return finish({"status": "critical", "severity": "critical",
                       "summary": _summary(f"Dovecot check failed ({failed_text}); failure {hard} of {threshold} before remediation", notes),
                       "notify_admin": False, "notify_emergency": False})

    if limits["limited"]:
        announce = not runtime.get("rate_limit_announced")
        runtime["rate_limit_announced"] = True
        runtime["alerted"] = True
        until = time.strftime("%H:%M %Z", time.localtime(limits["next_allowed_epoch"]))
        notes.append("remediation rate limited: " + "; ".join(limits["reasons"]) + f"; next attempt allowed after {until}; alert only")
        return finish({"status": "critical", "severity": "critical",
                       "summary": _summary(f"CRITICAL: Dovecot check failed {hard}x ({failed_text})", notes),
                       "event": "alert-update" if announce else "",
                       "notify_admin": announce, "notify_emergency": announce})

    outcome_r = remediate(config, runtime, now)
    runtime["remediations"] = limits["recent"] + [now]
    log_path = _write_remediation_log(archive, outcome_r["steps"])
    details["remediation"].update({
        "action": outcome_r["action"], "success": outcome_r["success"], "log": log_path,
        "attempts_in_window": len(runtime["remediations"]), "last_attempt_epoch": now,
        "reload_returncode": outcome_r["reload"].get("returncode"),
        "restart_returncode": (outcome_r["restart"] or {}).get("returncode"),
        "recheck": outcome_r["recheck"]["checks"],
    })
    public_details["remediation_attempts_in_window"] = len(runtime["remediations"])
    public_details["remediation"] = {"action": outcome_r["action"], "success": outcome_r["success"]}
    how = "doveadm reload" if outcome_r["action"] == "reload" else "doveadm reload and systemctl restart"
    if outcome_r["success"]:
        for key in ("hard_failures", "incident", "rate_limit_announced", "alerted"):
            runtime.pop(key, None)
        summary = f"Dovecot failed {hard} checks ({failed_text}) and recovered after automatic {how}"
        status = "healthy"
    else:
        runtime["alerted"] = True
        # The failed attempt is the alert; the rate-limited checks that follow stay quiet.
        runtime["rate_limit_announced"] = True
        summary = f"CRITICAL: Dovecot failed {hard} checks ({failed_text}); automatic {how} did not restore service"
        status = "critical"
    return finish({"status": status, "severity": "recovered" if outcome_r["success"] else "critical",
                   "summary": _summary(summary, notes), "event": "automatic-recovery",
                   "notify_admin": True, "notify_emergency": True,
                   "emergency_clear": False})


# EOF src/watchdogs/dovecot.py
