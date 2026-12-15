#!/usr/bin/env python3
# tests/test_v0584_dovecot_watchdog.py
#
# Dovecot watchdog (0.5.8.4): checks, evidence capture, remediation after
# three failures, reload-then-restart, rate limits, maintenance marker pause
# with 15-minute page, imap-login warning, journal cursor, and alert routing
# through the real runner with a fake mail command. Every subprocess and
# socket is stubbed; nothing touches a real Dovecot.
# EOF

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import watchdog  # noqa: E402
from watchdogs import dovecot  # noqa: E402

PACKAGED = json.loads((ROOT / "config/watchdog.d/70-dovecot.json").read_text())
MIN = 60
TIMEOUT_LINE = ("2026-12-15T08:00:{s:02d}-0500 nidhoggur dovecot[1234]: auth: Error: "
                "auth worker: Aborted PASSV request for alan@argentwolf.org: Lookup timed out after 60.00 secs")
FAKE_MAIL = """#!/bin/sh
{{ printf '=== %s\\n' "$*"; cat; }} >> {dir}/mail.log
"""


def ok(stdout: str = "") -> dict:
    return {"args": [], "returncode": 0, "stdout": stdout, "stderr": "", "timed_out": False, "duration_ms": 1}


def fail(stderr: str = "failed", returncode: int = 1) -> dict:
    return {"args": [], "returncode": returncode, "stdout": "", "stderr": stderr, "timed_out": False, "duration_ms": 1}


class FakeHost:
    """Scriptable stand-in for systemctl, ps, journalctl, doveconf, doveadm and the TLS probe."""

    def __init__(self) -> None:
        self.now = 1_800_000_000
        self.service = "active"
        self.greeting_ok = True
        self.workers = 2
        self.logins = 3
        self.process_limit = 100
        self.journal: list[str] = ["2026-12-15T07:00:00-0500 nidhoggur dovecot[1]: master: Dovecot v2.3.21 starting up"]
        self.reload_fixes = True
        self.restart_fixes = True
        self.calls: list[list[str]] = []

    def healthy(self) -> None:
        self.service, self.greeting_ok, self.workers = "active", True, 2

    def broken(self) -> None:
        self.greeting_ok = False

    def run(self, args, *, timeout=20, input_text=None):
        args = [str(item) for item in args]
        assert timeout and timeout > 0, args
        self.calls.append(args)
        name = os.path.basename(args[0])
        if name == "systemctl" and args[1] == "is-active":
            return ok(self.service + "\n") if self.service == "active" else dict(fail(), stdout=self.service + "\n", returncode=3)
        if name == "systemctl" and args[1] == "restart":
            if self.restart_fixes:
                self.healthy()
                return ok()
            return fail("Job for dovecot.service failed")
        if name == "doveadm" and args[1] == "reload":
            if self.reload_fixes:
                self.healthy()
                return ok()
            return ok()  # reload "succeeds" but does not fix anything
        if name == "ps" and args[2] == "pid=,args=":
            lines = ["1 /sbin/init", "900 /usr/sbin/dovecot -F", "901 dovecot/anvil", "902 dovecot/log",
                     "903 dovecot/config", "910 dovecot/auth"]
            lines += [f"{1000 + i} dovecot/auth -w" for i in range(self.workers)]
            lines += [f"{2000 + i} dovecot/imap-login" for i in range(self.logins)]
            lines += ["3000 dovecot/imap", "3001 dovecot/authenticator-ish not-matched"]
            return ok("\n".join(lines) + "\n")
        if name == "journalctl" and "--show-cursor" in args:
            after = next((a.split("=", 1)[1] for a in args if a.startswith("--after-cursor=")), None)
            if after is None:
                shown = self.journal[-1:]
                start = len(self.journal) - len(shown)
            else:
                start = int(after.lstrip("c")) + 1
                shown = self.journal[start:]
            out = list(shown)
            if self.journal and (after is None or shown):
                out.append(f"-- cursor: c{len(self.journal) - 1}")
            return ok("\n".join(out) + ("\n" if out else ""))
        if name == "doveconf":
            if args[-1] == "service/imap-login/process_limit":
                return ok(f"{self.process_limit}\n")
            return ok("1000\n")
        return ok(f"output of {' '.join(args)}\n")

    def greeting(self, host, port, timeout, verify, server_name):
        assert (host, port, timeout, verify) == ("127.0.0.1", 993, 10.0, False)
        if self.greeting_ok:
            return {"ok": True, "line": "* OK [CAPABILITY IMAP4rev1] Dovecot ready.", "error": "", "duration_ms": 12}
        return {"ok": False, "line": "", "error": "TimeoutError: greeting timed out", "duration_ms": 10000}

    def count(self, *words: str) -> int:
        return sum(1 for call in self.calls if all(word in call or any(item.endswith("/" + word) for item in call) for word in words))


class DovecotBase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.host = FakeHost()
        self.marker = self.dir / "maintenance" / "dovecot.json"
        self.config = copy.deepcopy(PACKAGED)
        self.config.update(enabled=True, maintenance_marker_file=str(self.marker))
        self.context = {"hostname": "nidhoggur.test", "incident_dir": str(self.dir / "incidents"),
                        "state_dir": str(self.dir / "state"), "version": watchdog.APP_VERSION}
        self.previous: dict = {}
        for target, value in (("run_command", self.host.run), ("imap_greeting", self.host.greeting),
                              ("_sleep", lambda seconds: None), ("_now", lambda: self.host.now),
                              ("read_proc_stack", lambda pid: f"[<0>] stack of {pid}\n")):
            patcher = patch.object(dovecot, target, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def step(self, minutes: float = 1) -> dict:
        self.host.now += int(minutes * MIN)
        result = dovecot.check(self.context, self.config, self.previous)
        self.previous = {"runtime": result["runtime"], "status": result["status"]}
        return result

    def archives(self) -> list[Path]:
        root = self.dir / "incidents" / "dovecot"
        return sorted(root.glob("*.tar.gz")) if root.is_dir() else []

    def set_marker(self, minutes_left: float = 60, **over) -> None:
        data = {"reason": "dovecot 2.3 upgrade", "created_by": "alan", "created_at": self.host.now,
                "expires_at": self.host.now + int(minutes_left * MIN)}
        data.update(over)
        self.marker.parent.mkdir(parents=True, exist_ok=True)
        self.marker.write_text(json.dumps(data))
        self.marker.chmod(0o644)


class CheckTests(DovecotBase):
    def test_healthy_pass(self) -> None:
        result = self.step()
        self.assertEqual(result["status"], "healthy", result["summary"])
        self.assertEqual(result["summary"], "Dovecot IMAP checks pass")
        self.assertTrue(all(item["ok"] for item in result["details"]["checks"].values()))
        self.assertEqual(result["metrics"]["auth_workers"], 2)
        self.assertFalse(result["notify_admin"])
        self.assertEqual(self.archives(), [])
        self.assertEqual(self.host.count("reload") + self.host.count("restart"), 0)
        self.assertEqual(result["details"]["maintenance_marker"]["status"], "absent")

    def test_each_check_failing(self) -> None:
        def service():
            self.host.service = "failed"

        def greeting():
            self.host.greeting_ok = False

        def worker():
            self.host.workers = 0

        def journal():
            self.host.journal.append(TIMEOUT_LINE.format(s=1))

        for check, breaker in (("service", service), ("imap_greeting", greeting),
                               ("auth_worker", worker), ("auth_timeouts", journal)):
            with self.subTest(check=check):
                self.host = FakeHost()
                self.setUp_patches()
                self.previous = {}
                self.step()  # journal baseline
                breaker()
                result = self.step()
                self.assertEqual(result["status"], "critical", check)
                self.assertFalse(result["details"]["checks"][check]["ok"], check)
                failed = [k for k, v in result["details"]["checks"].items() if not v["ok"]]
                self.assertEqual(failed, [check])
                self.assertIn("failure 1 of 3 before remediation", result["summary"])

    def setUp_patches(self) -> None:
        for target, value in (("run_command", self.host.run), ("imap_greeting", self.host.greeting),
                              ("_now", lambda: self.host.now)):
            patcher = patch.object(dovecot, target, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_every_command_has_a_timeout_and_no_auth_test(self) -> None:
        self.host.broken()
        for _ in range(4):
            self.step()
        flat = [" ".join(call) for call in self.host.calls]
        self.assertFalse(any("auth test" in call or "auth login" in call for call in flat))
        self.assertTrue(any(call.endswith("doveadm process status") for call in flat))
        self.assertTrue(any(call.endswith("doveadm who") for call in flat))

    def test_journal_cursor_ignores_old_timeout_lines(self) -> None:
        self.host.journal += [TIMEOUT_LINE.format(s=s) for s in range(5)]
        first = self.step()
        self.assertEqual(first["status"], "healthy", first["summary"])
        self.assertIn("older lines ignored", first["details"]["checks"]["auth_timeouts"]["detail"])
        self.host.journal.append("2026-12-15T08:01:00-0500 nidhoggur dovecot[1]: imap(alan): Logged out")
        self.assertEqual(self.step()["status"], "healthy")
        self.assertEqual(self.step()["status"], "healthy")  # nothing new at all
        self.host.journal.append(TIMEOUT_LINE.format(s=30))
        result = self.step()
        self.assertEqual(result["status"], "critical")
        self.assertEqual(result["details"]["checks"]["auth_timeouts"]["matches"], [TIMEOUT_LINE.format(s=30)])
        self.assertEqual(self.step()["status"], "healthy")  # the same line is not counted twice

    def test_journal_cursor_rejected_falls_back_to_last_run_time(self) -> None:
        self.step()
        real = self.host.run

        def run(args, **kw):
            if any(a.startswith("--after-cursor=") for a in args):
                return fail("Failed to seek to cursor")
            if any(a.startswith("--since=@") for a in args):
                return ok(TIMEOUT_LINE.format(s=9) + "\n-- cursor: c9\n")
            return real(args, **kw)

        with patch.object(dovecot, "run_command", run):
            result = self.step()
        self.assertFalse(result["details"]["checks"]["auth_timeouts"]["ok"])
        self.assertEqual(result["runtime"]["journal_cursor"], "c9")

    def test_imap_login_warning_never_remediates(self) -> None:
        self.host.process_limit = 10
        self.host.logins = 9
        results = [self.step() for _ in range(6)]
        self.assertTrue(all(r["status"] == "warning" for r in results))
        self.assertIn("imap-login processes 9 of process_limit 10", results[0]["summary"])
        self.assertEqual(results[0]["event"], "alert-update")
        self.assertTrue(results[0]["notify_admin"])
        self.assertTrue(all(r["event"] == "" and not r["notify_admin"] for r in results[1:]))
        self.assertFalse(any(r["notify_emergency"] for r in results))
        self.assertEqual(self.host.count("reload") + self.host.count("restart"), 0)
        self.assertEqual(self.archives(), [])
        self.assertEqual(self.host.count("doveconf"), 1)  # cached for an hour

    def test_imap_login_explicit_limit_skips_doveconf(self) -> None:
        self.config["imap_login_process_limit"] = 3
        result = self.step()
        self.assertEqual(result["status"], "warning")
        self.assertEqual(self.host.count("doveconf"), 0)

    def test_packaged_config_ships_disabled_and_validates(self) -> None:
        self.assertFalse(PACKAGED["enabled"])
        self.assertEqual(PACKAGED["interval_seconds"], 60)
        self.assertEqual(PACKAGED["mode"], "remediate")
        self.assertEqual(PACKAGED["maintenance_marker_file"],
                         "/var/lib/argent-sentinel/watchdogs/maintenance/dovecot.json")
        self.assertEqual(PACKAGED["maintenance_marker_max_hours"], 6)
        self.assertEqual(dovecot.validate(PACKAGED), [])
        self.assertTrue(dovecot.validate(dict(PACKAGED, maintenance_marker_max_hours=7)))
        self.assertTrue(dovecot.validate(dict(PACKAGED, mode="restart")))
        errors = watchdog.validate_watchdogs({"dovecot": PACKAGED})
        self.assertEqual(errors, [])
        example = json.loads((ROOT / "config/host-local/nidhoggur-22-dovecot.json.example").read_text())
        self.assertEqual(example, {"enabled": True, "id": "dovecot", "mode": "remediate"})
        self.assertEqual(watchdog.APP_VERSION, (ROOT / "VERSION").read_text().strip())


class EvidenceAndRemediationTests(DovecotBase):
    def test_evidence_captured_once_per_incident(self) -> None:
        self.config["mode"] = "observe"
        self.host.workers = 0
        for _ in range(3):
            self.step()
        archives = self.archives()
        self.assertEqual(len(archives), 1)
        self.assertEqual(oct(archives[0].stat().st_mode & 0o777), "0o600")
        with tarfile.open(archives[0]) as handle:
            names = {Path(name).name for name in handle.getnames()}
            stacks = handle.extractfile(next(m for m in handle.getmembers() if m.name.endswith("auth-stacks.txt"))).read().decode()
        for expected in ("incident.txt", "processes.txt", "doveadm-process-status.txt", "doveadm-who.txt",
                         "sockets.txt", "service.txt", "journal.txt", "auth-stacks.txt"):
            self.assertIn(expected, names)
        self.assertIn("/proc/910/stack", stacks)
        self.host.healthy()
        recovered = self.step()
        self.assertEqual(recovered["status"], "healthy")
        self.assertTrue(recovered["notify_admin"])  # observe mode alerted, so recovery mails
        self.host.now += 5
        self.host.broken()
        self.step()
        self.assertEqual(len(self.archives()), 2)

    def test_remediation_only_after_three_failures(self) -> None:
        self.host.broken()
        first, second = self.step(), self.step()
        self.assertEqual(self.host.count("reload"), 0)
        self.assertFalse(first["notify_admin"] or second["notify_admin"])
        self.assertIn("failure 2 of 3", second["summary"])
        third = self.step()
        self.assertEqual(self.host.count("reload"), 1)
        self.assertEqual(third["event"], "automatic-recovery")

    def test_reload_success_skips_restart(self) -> None:
        self.host.broken()
        self.step(), self.step()
        result = self.step()
        self.assertEqual(result["status"], "healthy", result["summary"])
        self.assertEqual(result["details"]["remediation"]["action"], "reload")
        self.assertTrue(result["details"]["remediation"]["success"])
        self.assertEqual(self.host.count("restart"), 0)
        self.assertIn("recovered after automatic doveadm reload", result["summary"])
        self.assertTrue(Path(result["details"]["remediation"]["log"]).is_file())
        self.assertTrue(result["notify_admin"] and result["notify_emergency"])
        self.assertNotIn("hard_failures", result["runtime"])

    def test_reload_failure_then_restart(self) -> None:
        self.host.reload_fixes = False
        self.host.broken()
        self.step(), self.step()
        result = self.step()
        self.assertEqual(self.host.count("reload"), 1)
        self.assertEqual(self.host.count("restart", "dovecot.service"), 1)
        self.assertEqual(result["details"]["remediation"]["action"], "reload+restart")
        self.assertEqual(result["status"], "healthy")
        self.assertIn("doveadm reload and systemctl restart", result["summary"])
        order = [c[1] for c in self.host.calls if c[1] in {"reload", "restart"}]
        self.assertEqual(order, ["reload", "restart"])

    def test_failed_remediation_is_critical(self) -> None:
        self.host.reload_fixes = self.host.restart_fixes = False
        self.host.broken()
        self.step(), self.step()
        result = self.step()
        self.assertEqual(result["status"], "critical")
        self.assertIn("did not restore service", result["summary"])
        self.assertTrue(result["notify_emergency"])
        quiet = self.step()  # rate limited now, already alerted by the failed attempt
        self.assertEqual(self.host.count("reload"), 1)
        self.assertIn("rate limited", quiet["summary"])
        self.assertFalse(quiet["notify_admin"])

    def test_rate_limit_thirty_minutes_then_critical_alert_only(self) -> None:
        self.host.broken()
        for _ in range(3):
            self.step()
        self.assertEqual(self.host.count("reload"), 1)
        self.host.broken()
        for _ in range(2):
            self.step()
        limited = self.step()
        self.assertEqual(self.host.count("reload"), 1)
        self.assertEqual(limited["status"], "critical")
        self.assertTrue(limited["summary"].startswith("CRITICAL"))
        self.assertIn("minimum 30 min", limited["summary"])
        self.assertEqual(limited["event"], "alert-update")
        self.assertTrue(limited["notify_admin"] and limited["notify_emergency"])
        again = self.step()
        self.assertFalse(again["notify_admin"] or again["notify_emergency"])
        self.assertTrue(again["details"]["remediation"]["rate_limited"])
        self.step(minutes=30)  # 30 min after the first attempt: allowed again
        self.assertEqual(self.host.count("reload"), 2)

    def test_rate_limit_three_per_six_hours(self) -> None:
        for _ in range(3):
            self.host.broken()
            for _ in range(3):
                self.step(minutes=11)
        self.assertEqual(self.host.count("reload"), 3)
        self.host.broken()
        for _ in range(3):
            self.step(minutes=11)
        limited = self.step(minutes=11)
        self.assertEqual(self.host.count("reload"), 3)
        self.assertIn("3 attempts in the last 6 h (maximum 3)", limited["summary"])
        first_attempt = limited["runtime"]["remediations"][0]
        self.assertEqual(limited["details"]["remediation"]["next_allowed_epoch"], first_attempt + 6 * 3600)
        self.host.now = first_attempt + 6 * 3600
        self.step(minutes=0)
        self.assertEqual(self.host.count("reload"), 4)


class MaintenanceMarkerTests(DovecotBase):
    def test_marker_pauses_remediation_but_checks_evidence_and_alerts_continue(self) -> None:
        self.set_marker(60)
        self.host.broken()
        results = [self.step() for _ in range(5)]
        self.assertEqual(self.host.count("reload") + self.host.count("restart"), 0)
        self.assertEqual(len(self.archives()), 1)
        text = "remediation paused by maintenance marker (dovecot 2.3 upgrade, alan, until "
        self.assertTrue(all(text in r["summary"] for r in results))
        self.assertFalse(results[0]["notify_admin"] or results[1]["notify_admin"])
        self.assertTrue(results[2]["notify_admin"])  # the run that would have remediated
        self.assertFalse(results[2]["notify_emergency"])
        self.assertFalse(any(r["notify_admin"] for r in results[3:]))
        self.assertTrue(results[4]["details"]["remediation"]["paused_by_marker"])
        marker = results[4]["details"]["maintenance_marker"]
        self.assertEqual((marker["status"], marker["ignored"], marker["created_by"]), ("active", False, "alan"))
        self.assertEqual(results[4]["public_details"]["maintenance_marker"]["reason"], "dovecot 2.3 upgrade")

    def test_sms_page_after_fifteen_minutes_under_marker(self) -> None:
        self.set_marker(120)
        self.host.broken()
        results = [self.step() for _ in range(17)]
        paged = [i for i, r in enumerate(results) if r["notify_emergency"]]
        self.assertEqual(paged, [16])  # first run more than 15 min after the first failure
        self.assertEqual(results[16]["event"], "alert-update")
        self.assertIn("failing for 16 min under the maintenance marker", results[16]["summary"])
        self.assertEqual(self.host.count("reload"), 0)

    def test_remediation_resumes_after_marker_expiry(self) -> None:
        self.set_marker(4)
        self.host.broken()
        for _ in range(3):
            self.step()
        self.assertEqual(self.host.count("reload"), 0)
        result = self.step(minutes=2)  # marker expired
        self.assertEqual(self.host.count("reload"), 1)
        self.assertEqual(result["details"]["maintenance_marker"]["status"], "expired")
        self.assertIn("maintenance marker ignored (expired: expired)", result["summary"])

    def test_remediation_resumes_after_marker_cleared_and_rate_limits_apply(self) -> None:
        self.set_marker(60)
        self.host.broken()
        for _ in range(4):
            self.step()
        self.marker.unlink()
        self.step()
        self.assertEqual(self.host.count("reload"), 1)
        self.host.broken()
        for _ in range(3):
            self.step()
        self.assertEqual(self.host.count("reload"), 1)  # 30-minute limit still applies

    def test_ignored_markers_are_reported_in_status(self) -> None:
        cases = {
            "expired": dict(minutes_left=-1),
            "too_long": dict(minutes_left=7 * 60),
            "invalid": dict(minutes_left=30, reason=""),
        }
        for status, kwargs in cases.items():
            with self.subTest(status=status):
                self.set_marker(**kwargs)
                with self.assertLogs("argent_sentinel.watchdog.dovecot", "WARNING") as logs:
                    result = self.step()
                detail = result["details"]["maintenance_marker"]
                self.assertEqual(detail["status"], status)
                self.assertTrue(detail["ignored"])
                self.assertTrue(detail["ignored_reason"])
                self.assertIn(f"ignored ({status})", logs.output[0])
                self.assertIn("maintenance marker ignored", result["summary"])
        self.set_marker(30)
        self.marker.chmod(0o666)
        with self.assertLogs("argent_sentinel.watchdog.dovecot", "WARNING"):
            detail = self.step()["details"]["maintenance_marker"]
        self.assertEqual(detail["ignored_reason"], "marker file is group or world writable")


class RunnerAlertTests(unittest.TestCase):
    """The real runner with a fake mail command: who gets what."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        mail = self.dir / "mail"
        mail.write_text(FAKE_MAIL.format(dir=self.dir))
        mail.chmod(0o755)
        self.config = {
            "state_dir": str(self.dir / "state"),
            "incident_dir": str(self.dir / "incidents"),
            "notifications": {"enabled": True, "hostname": "nidhoggur.test", "mail_command": str(mail),
                              "admin_recipients": ["admin@example.invalid"],
                              "emergency_recipients": ["pager@example.invalid"]},
        }
        os.makedirs(self.config["state_dir"])
        self.definition = dict(copy.deepcopy(PACKAGED), enabled=True,
                               maintenance_marker_file=str(self.dir / "maintenance" / "dovecot.json"))
        self.host = FakeHost()
        for target, value in (("run_command", self.host.run), ("imap_greeting", self.host.greeting),
                              ("_sleep", lambda seconds: None), ("_now", lambda: self.host.now),
                              ("read_proc_stack", lambda pid: "stack\n")):
            patcher = patch.object(dovecot, target, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def step(self) -> dict:
        self.host.now += MIN
        return watchdog.run_watchdog(self.config, self.definition, force=True, notify=True)

    def mails(self) -> list[str]:
        path = self.dir / "mail.log"
        return [b for b in path.read_text().split("=== ") if b] if path.exists() else []

    def to(self, who: str) -> list[str]:
        return [m for m in self.mails() if who in m.splitlines()[0]]

    def test_mail_and_sms_on_remediation_and_mail_on_recovery(self) -> None:
        self.step()
        self.host.broken()
        self.host.reload_fixes = self.host.restart_fixes = False
        self.step(), self.step()
        self.assertEqual(self.mails(), [])  # nothing before the remediation point
        state = self.step()
        self.assertEqual(state["event"], "automatic-recovery")
        self.assertEqual(len(self.to("admin@example.invalid")), 1)
        sms = self.to("pager@example.invalid")
        self.assertEqual(len(sms), 1)
        self.assertIn("WATCHDOG CRITICAL", sms[0])
        self.assertIn("did not restore service", sms[0])
        self.host.healthy()
        state = self.step()
        self.assertEqual(state["status"], "healthy")
        admin = self.to("admin@example.invalid")
        self.assertEqual(len(admin), 2)
        self.assertIn("watchdog healthy", admin[1].splitlines()[0])
        self.assertIn("WATCHDOG RECOVERED", self.to("pager@example.invalid")[-1])

    def test_successful_remediation_mails_admin_and_sms(self) -> None:
        self.step()
        self.host.broken()
        for _ in range(3):
            state = self.step()
        self.assertEqual(state["status"], "healthy")
        self.assertEqual(len(self.to("admin@example.invalid")), 1)
        self.assertIn("recovered after automatic doveadm reload", self.to("pager@example.invalid")[0])

    def test_paused_alert_reaches_admin_and_page_after_fifteen_minutes(self) -> None:
        marker = Path(self.definition["maintenance_marker_file"])
        marker.parent.mkdir(parents=True)
        marker.write_text(json.dumps({"reason": "upgrade", "created_by": "alan",
                                      "expires_at": self.host.now + 7200}))
        marker.chmod(0o644)
        self.host.broken()
        for _ in range(3):
            self.step()
        admin = self.to("admin@example.invalid")
        self.assertEqual(len(admin), 1)
        self.assertIn("remediation paused by maintenance marker (upgrade, alan, until", admin[0])
        self.assertEqual(self.to("pager@example.invalid"), [])
        for _ in range(13):
            self.step()
        self.assertEqual(self.to("pager@example.invalid"), [])  # exactly 15 min: not yet
        self.step()
        sms = self.to("pager@example.invalid")
        self.assertEqual(len(sms), 1)
        self.assertIn("remediation paused by maintenance marker", sms[0])
        self.assertEqual(self.host.count("reload"), 0)


class GreetingProbeTests(unittest.TestCase):
    """The real TLS probe against local servers (no Dovecot)."""

    def serve(self, handler) -> int:
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        self.addCleanup(server.close)

        def run():
            try:
                conn, _ = server.accept()
            except OSError:
                return
            with conn:
                handler(conn)

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        return server.getsockname()[1]

    def test_plain_tcp_listener_is_a_failure(self) -> None:
        port = self.serve(lambda conn: (conn.sendall(b"* OK plain\r\n"), time.sleep(0.5)))
        result = dovecot.imap_greeting("127.0.0.1", port, 3, False, "")
        self.assertFalse(result["ok"])
        self.assertTrue(result["error"])

    def test_silent_listener_times_out(self) -> None:
        port = self.serve(lambda conn: time.sleep(2))
        started = time.monotonic()
        result = dovecot.imap_greeting("127.0.0.1", port, 1, False, "")
        self.assertFalse(result["ok"])
        self.assertLess(time.monotonic() - started, 1.9)

    @unittest.skipUnless(shutil.which("openssl"), "openssl not installed")
    def test_tls_greeting_without_verification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            key, cert = Path(tmp) / "k.pem", Path(tmp) / "c.pem"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key),
                            "-out", str(cert), "-days", "1", "-subj", "/CN=mail.example.invalid"],
                           check=True, capture_output=True, timeout=60)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(str(cert), str(key))

            def handler(conn):
                try:
                    with context.wrap_socket(conn, server_side=True) as tls:
                        tls.sendall(b"* OK [CAPABILITY IMAP4rev1] Dovecot ready.\r\n")
                        time.sleep(0.3)
                except (OSError, ssl.SSLError):
                    pass

            port = self.serve(handler)
            result = dovecot.imap_greeting("127.0.0.1", port, 5, False, "")
            self.assertTrue(result["ok"], result)
            self.assertTrue(result["line"].startswith("* OK"))
            port = self.serve(handler)
            verified = dovecot.imap_greeting("127.0.0.1", port, 5, True, "mail.example.invalid")
            self.assertFalse(verified["ok"])  # self-signed: verification on rejects it


if __name__ == "__main__":
    unittest.main()
