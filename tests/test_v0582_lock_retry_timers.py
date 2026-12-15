#!/usr/bin/env python3
# tests/test_v0582_lock_retry_timers.py
"""0.5.8.2: lock-free migrate fast path, lock retry/backoff, timer pause in
the server maintainer scripts, and timers that re-arm after boot (issue #13).

Evidence (nidhoggur, 2026-12-03, 0.5.8.1): the server postinst waited 45 s for
the collector lock, lost it to argent-sentinel-dashboard-snapshot (about 52 s)
and left the package half-configured; the 5:05 PM report-batch ExecStartPre
``migrate`` failed the same way and no reports were sent.
"""

from __future__ import annotations

import fcntl
import json
import os
from pathlib import Path
from runpy import run_path
import sqlite3
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

import collector  # noqa: E402
import timer_policy  # noqa: E402
from test_v0580_collector_lock_wait import LockHolder  # noqa: E402


class SchemaIsCurrentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "state" / "state.sqlite3"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def make_db(self) -> None:
        collector.StateDB(self.db).close()

    def set_meta(self, key: str, value: str) -> None:
        conn = sqlite3.connect(self.db)
        try:
            conn.execute("UPDATE schema_meta SET value = ? WHERE key = ?", (value, key))
            conn.commit()
        finally:
            conn.close()

    def test_fresh_database_is_current(self) -> None:
        self.make_db()
        self.assertTrue(collector.schema_is_current(self.db))

    def test_missing_database_is_not_current(self) -> None:
        self.assertFalse(collector.schema_is_current(self.db))

    def test_other_app_version_is_not_current(self) -> None:
        self.make_db()
        self.set_meta("schema_app_version", "0.5.8.1")
        self.assertFalse(collector.schema_is_current(self.db))

    def test_other_schema_version_is_not_current(self) -> None:
        self.make_db()
        self.set_meta("schema_version", str(collector.SCHEMA_VERSION - 1))
        self.assertFalse(collector.schema_is_current(self.db))

    def test_database_from_older_release_without_stamp_is_not_current(self) -> None:
        self.make_db()
        conn = sqlite3.connect(self.db)
        try:
            conn.execute("DELETE FROM schema_meta WHERE key = 'schema_app_version'")
            conn.commit()
        finally:
            conn.close()
        self.assertFalse(collector.schema_is_current(self.db))

    def test_corrupt_database_is_not_current(self) -> None:
        self.db.parent.mkdir(parents=True)
        self.db.write_bytes(b"this is not a sqlite database" * 100)
        self.assertFalse(collector.schema_is_current(self.db))

    def test_check_is_read_only(self) -> None:
        self.make_db()
        self.set_meta("schema_app_version", "0.5.8.1")
        before = self.db.read_bytes()
        collector.schema_is_current(self.db)
        self.assertEqual(before, self.db.read_bytes())


class LockRetryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.lock = self.root / "run" / "collector.lock"
        self.lock.parent.mkdir()
        self.lock.touch()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_retry_outlasts_a_holder_longer_than_one_wait(self) -> None:
        # One wait (0.4 s) is shorter than the holder (1.6 s): this is the
        # 45 s wait against a 52 s snapshot, scaled down.
        holder = LockHolder(self.lock, "sh", 1.6)
        try:
            started = time.monotonic()
            with self.assertRaises(collector.CollectorError):
                with collector.process_lock(self.lock, wait_seconds=0.4):
                    pass
            self.assertLess(time.monotonic() - started, 1.2)
            started = time.monotonic()
            with collector.process_lock(
                self.lock, wait_seconds=0.4, retry=(4, 0.2)
            ):
                elapsed = time.monotonic() - started
            self.assertGreaterEqual(elapsed, 0.3)
            self.assertLess(elapsed, 6.0)
        finally:
            holder.stop()

    def test_retries_are_bounded_and_keep_the_historical_error(self) -> None:
        holder = LockHolder(self.lock, "ex", 20)
        try:
            started = time.monotonic()
            with self.assertRaises(collector.CollectorError) as caught:
                with collector.process_lock(
                    self.lock, wait_seconds=0.3, retry=(2, 0.2)
                ):
                    pass
            elapsed = time.monotonic() - started
            self.assertEqual(str(caught.exception), collector.LOCK_BUSY_MESSAGE)
            # 3 waits of 0.3 s plus backoff 0.2 s and 0.4 s.
            self.assertGreaterEqual(elapsed, 1.3)
            self.assertLess(elapsed, 4.0)
        finally:
            holder.stop()

    def test_zero_wait_is_still_fail_fast_even_with_retries_configured(self) -> None:
        holder = LockHolder(self.lock, "sh", 10)
        try:
            started = time.monotonic()
            with self.assertRaises(collector.CollectorError):
                with collector.process_lock(self.lock, wait_seconds=0, retry=(5, 5.0)):
                    pass
            self.assertLess(time.monotonic() - started, 1.0)
        finally:
            holder.stop()

    def test_backoff_doubles_and_is_capped(self) -> None:
        sleeps: list[float] = []
        original = collector.time.sleep
        holder = LockHolder(self.lock, "ex", 20)
        try:
            collector.time.sleep = lambda seconds: sleeps.append(seconds)  # type: ignore[assignment]
            with self.assertRaises(collector.CollectorError):
                with collector.process_lock(
                    self.lock, wait_seconds=0.0001, poll_interval=0.0001,
                    retry=(4, 50.0),
                ):
                    pass
        finally:
            collector.time.sleep = original  # type: ignore[assignment]
            holder.stop()
        backoffs = [value for value in sleeps if value >= 1.0]
        self.assertEqual(backoffs, [50.0, 100.0, 120.0, 120.0])

    def test_retry_policy_validation_and_defaults(self) -> None:
        self.assertEqual(collector.lock_retry_policy({}), (0, 0.0))
        self.assertEqual(
            collector.lock_retry_policy(
                {"lock_retry_attempts": 2, "lock_retry_backoff_seconds": 15}
            ),
            (2, 15.0),
        )
        for key, bad in (
            ("lock_retry_attempts", -1),
            ("lock_retry_attempts", 11),
            ("lock_retry_attempts", 1.5),
            ("lock_retry_attempts", True),
            ("lock_retry_attempts", "2"),
            ("lock_retry_backoff_seconds", -1),
            ("lock_retry_backoff_seconds", 121),
            ("lock_retry_backoff_seconds", "15"),
            ("lock_retry_backoff_seconds", None),
        ):
            with self.assertRaises(collector.CollectorError, msg=f"{key}={bad!r}"):
                collector.lock_retry_policy({key: bad})
        self.assertEqual(collector.DEFAULTS["lock_retry_attempts"], 2)
        self.assertEqual(collector.DEFAULTS["lock_retry_backoff_seconds"], 15)
        self.assertEqual(collector.DEFAULTS["lock_wait_seconds"], 45)

    def test_example_config_documents_the_defaults(self) -> None:
        example = json.loads((ROOT / "config/collector.json.example").read_text(encoding="utf-8"))
        for key in ("lock_wait_seconds", "lock_retry_attempts", "lock_retry_backoff_seconds"):
            self.assertEqual(example[key], collector.DEFAULTS[key], key)

    def test_migrate_protection_refresh_and_report_batch_use_the_retry(self) -> None:
        for name, expected in (("src/collector.py", 2), ("src/report_batcher.py", 1)):
            text = (ROOT / name).read_text(encoding="utf-8")
            self.assertEqual(text.count("retry=lock_retry_policy(config)"), expected, name)

    def test_invalid_retry_config_fails_validate_config(self) -> None:
        path = self.root / "collector.json"
        path.write_text(json.dumps({"lock_retry_attempts": -1}), encoding="utf-8")
        self.assertEqual(collector.main(["--config", str(path), "validate-config"]), 1)


class MigrateCommandTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.lock = self.root / "run" / "collector.lock"
        self.lock.parent.mkdir()
        self.lock.touch()
        self.db = self.root / "state" / "state.sqlite3"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def write_config(self, wait: float, attempts: int = 0, backoff: float = 0) -> Path:
        path = self.root / "collector.json"
        path.write_text(json.dumps({
            "state_db": str(self.db),
            "lock_file": str(self.lock),
            "lock_wait_seconds": wait,
            "lock_retry_attempts": attempts,
            "lock_retry_backoff_seconds": backoff,
        }), encoding="utf-8")
        return path

    def run_migrate(self, config: Path, *extra: str) -> tuple[int, dict]:
        import contextlib
        import io
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            rc = collector.main(["--config", str(config), "migrate", *extra])
        text = buffer.getvalue().strip()
        return rc, (json.loads(text) if text else {})

    def stale(self) -> None:
        conn = sqlite3.connect(self.db)
        try:
            conn.execute("UPDATE schema_meta SET value='0.5.8.1' WHERE key='schema_app_version'")
            conn.commit()
        finally:
            conn.close()

    def test_current_schema_exits_zero_without_taking_the_lock(self) -> None:
        collector.StateDB(self.db).close()
        # An exclusive holder for the whole test and fail-fast config: the old
        # code exited 1 here ("Another collector process is already running").
        holder = LockHolder(self.lock, "ex", 20)
        try:
            started = time.monotonic()
            rc, out = self.run_migrate(self.write_config(0))
            self.assertLess(time.monotonic() - started, 2.0)
        finally:
            holder.stop()
        self.assertEqual(rc, 0)
        self.assertEqual(out["reason"], "schema-current")
        self.assertIs(out["migrated"], False)
        self.assertEqual(out["schema_version"], collector.SCHEMA_VERSION)
        self.assertEqual(out["version"], collector.APP_VERSION)

    def test_backup_request_keeps_the_locked_path_and_backup(self) -> None:
        # Package upgrades pass --backup-dir; they must keep their pre-migration
        # backup even when the schema already looks current.
        collector.StateDB(self.db).close()
        rc, out = self.run_migrate(
            self.write_config(5), "--backup-dir", str(self.root / "backup")
        )
        self.assertEqual(rc, 0)
        self.assertNotIn("migrated", out)
        self.assertTrue(Path(out["backup"]).is_file())
        holder = LockHolder(self.lock, "ex", 20)
        try:
            rc, _ = self.run_migrate(
                self.write_config(0), "--backup-dir", str(self.root / "backup2")
            )
        finally:
            holder.stop()
        self.assertEqual(rc, 1)

    def test_report_batch_exec_start_pre_scenario(self) -> None:
        # 5:05 PM nidhoggur: snapshot held the lock ~52 s; migrate waited 45 s.
        collector.StateDB(self.db).close()
        holder = LockHolder(self.lock, "sh", 3)
        try:
            rc, _ = self.run_migrate(self.write_config(1))
        finally:
            holder.stop()
        self.assertEqual(rc, 0)

    def test_stale_schema_still_takes_the_lock_and_stamps_the_database(self) -> None:
        collector.StateDB(self.db).close()
        self.stale()
        self.assertFalse(collector.schema_is_current(self.db))
        rc, out = self.run_migrate(self.write_config(5))
        self.assertEqual(rc, 0)
        self.assertNotIn("migrated", out)
        self.assertTrue(collector.schema_is_current(self.db))

    def test_stale_schema_with_fail_fast_still_fails_when_busy(self) -> None:
        collector.StateDB(self.db).close()
        self.stale()
        holder = LockHolder(self.lock, "sh", 5)
        try:
            rc, _ = self.run_migrate(self.write_config(0, attempts=3, backoff=5))
        finally:
            holder.stop()
        self.assertEqual(rc, 1)

    def test_stale_schema_waits_through_a_long_holder_with_retry(self) -> None:
        collector.StateDB(self.db).close()
        self.stale()
        holder = LockHolder(self.lock, "sh", 1.8)
        try:
            rc, _ = self.run_migrate(self.write_config(0.4, attempts=5, backoff=0.2))
        finally:
            holder.stop()
        self.assertEqual(rc, 0)
        self.assertTrue(collector.schema_is_current(self.db))

    def test_fresh_install_without_database_still_creates_it(self) -> None:
        rc, _ = self.run_migrate(self.write_config(5))
        self.assertEqual(rc, 0)
        self.assertTrue(self.db.exists())
        self.assertTrue(collector.schema_is_current(self.db))


class TimerTests(unittest.TestCase):
    # Monotonic OnUnitActiveSec timers that had no reference point after boot.
    REARMING = (
        "collector", "agent", "watchdog", "fail2ban-export",
        "nginx-429-export", "dashboard-snapshot", "awstats",
    )

    def timer(self, name: str) -> str:
        return (ROOT / f"packaging/systemd/argent-sentinel-{name}.timer").read_text()

    def test_monotonic_timers_arm_from_timer_activation(self) -> None:
        for name in self.REARMING:
            text = self.timer(name)
            self.assertIn("OnUnitActiveSec=", text, name)
            self.assertRegex(text, r"(?m)^OnActiveSec=\S+$", name)
            self.assertNotIn("OnBootSec", text, name)

    def test_issue_13_timers_use_one_minute_first_run(self) -> None:
        for name in ("collector", "agent", "watchdog", "fail2ban-export"):
            text = self.timer(name)
            self.assertIn("OnActiveSec=1min", text, name)
            self.assertIn("OnUnitActiveSec=1min", text, name)

    def test_legacy_systemd_collector_timer_matches(self) -> None:
        text = (ROOT / "systemd/argent-sentinel-collector.timer").read_text()
        self.assertIn("OnActiveSec=1min", text)
        self.assertNotIn("OnBootSec", text)

    def test_calendar_timers_are_unchanged(self) -> None:
        self.assertIn("OnCalendar=*-*-* *:05:00", self.timer("report-batch"))
        self.assertIn("OnCalendar=*-*-* 07:00:00", self.timer("review-digest"))
        self.assertIn("OnCalendar=hourly", self.timer("nginx-logrotate"))

    def test_systemd_accepts_the_timer_units(self) -> None:
        analyze = subprocess.run(["which", "systemd-analyze"], capture_output=True, text=True)
        if analyze.returncode != 0:
            self.skipTest("systemd-analyze not available")
        for name in self.REARMING:
            text = self.timer(name)
            for line in text.splitlines():
                if line.startswith("OnActiveSec="):
                    result = subprocess.run(
                        ["systemd-analyze", "timespan", line.split("=", 1)[1]],
                        capture_output=True, text=True,
                    )
                    self.assertEqual(result.returncode, 0, f"{name}: {result.stderr}")


FAKE_SYSTEMCTL = r"""#!/bin/sh
# Records calls; unit state lives in $FAKE_STATE/active.<unit>.
echo "$*" >> "$FAKE_STATE/calls.log"
cmd=$1; shift
case "$cmd" in
  is-active)
    [ "$1" = "--quiet" ] && shift
    [ -f "$FAKE_STATE/active.$1" ]
    exit $?
    ;;
  is-enabled)
    if [ -f "$FAKE_STATE/masked.$1" ]; then echo masked; exit 1; fi
    if [ -f "$FAKE_STATE/enabled.$1" ]; then echo enabled; exit 0; fi
    echo disabled
    exit 1
    ;;
  show)
    shift 3
    if [ -f "$FAKE_STATE/activating.$1" ]; then
      echo activating
    elif [ -f "$FAKE_STATE/active.$1" ]; then
      echo active
    else
      echo inactive
    fi
    ;;
  stop)
    for unit in "$@"; do
      case " $FAKE_STUCK " in *" $unit "*) continue;; esac
      rm -f "$FAKE_STATE/active.$unit" "$FAKE_STATE/activating.$unit"
    done
    ;;
  start)
    if [ -n "$FAKE_START_FAILS" ]; then exit 1; fi
    for unit in "$@"; do : > "$FAKE_STATE/active.$unit"; done
    ;;
  enable|disable)
    mode=$1
    shift
    for unit in "$@"; do
      if [ "$cmd" = enable ]; then
        touch "$FAKE_STATE/enabled.$unit"
        if [ "$mode" = "--now" ]; then touch "$FAKE_STATE/active.$unit"; fi
      else
        rm -f "$FAKE_STATE/enabled.$unit"
        if [ "$mode" = "--now" ]; then rm -f "$FAKE_STATE/active.$unit"; fi
      fi
    done
    ;;
esac
exit 0
"""


class MaintainerScriptTests(unittest.TestCase):
    render_hook = staticmethod(run_path(str(ROOT / "packaging/build_debs.py"))["render_maintainer_script"])
    TIMERS = (
        "argent-sentinel-collector.timer",
        "argent-sentinel-dashboard-snapshot.timer",
        "argent-sentinel-report-batch.timer",
    )

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.state = self.root / "state"
        self.state.mkdir()
        self.bin = self.root / "bin"
        self.bin.mkdir()
        fake = self.bin / "systemctl"
        fake.write_text(FAKE_SYSTEMCTL)
        fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
        self.runtime = self.root / "run-systemd"
        self.runtime.mkdir()
        self.units = self.root / "units"
        self.units.mkdir()
        for path in (ROOT / "packaging/systemd").glob("*.timer"):
            (self.units / path.name).touch()
        for service in ("api", "watchdog", "agent"):
            (self.units / f"argent-sentinel-{service}.service").touch()
        self.paused = self.root / "paused-timers"
        self.agent_paused = self.root / "agent-paused-timers"
        self.config_dir = self.root / "config"
        self.config_dir.mkdir()
        self.policy = self.root / "timer_policy.py"
        self.policy.write_text(self.redirect_runtime((ROOT / "src/timer_policy.py").read_text()))
        wrapper = self.bin / "argent-sentinel-timers"
        wrapper.write_text(self.redirect_runtime((ROOT / "packaging/bin/argent-sentinel-timers").read_text()))
        wrapper.chmod(0o755)
        postinst = (ROOT / "packaging/deb/server.postinst").read_text()
        begin = postinst.index("# BEGIN timer-pause helpers")
        end = postinst.index("# END timer-pause helpers")
        block = self.redirect_runtime(postinst[begin:end])
        block = block.replace("PAUSE_DRAIN_SECONDS=120", "PAUSE_DRAIN_SECONDS=2")
        self.block = block

    def redirect_runtime(self, script: str) -> str:
        paths = {
            "/run/argent-sentinel-paused-timers": self.paused,
            "/run/argent-sentinel-agent-paused-timers": self.agent_paused,
            "/run/systemd/system": self.runtime,
            "/etc/argent-sentinel": self.config_dir,
            "/usr/lib/systemd/system": self.units,
            "/lib/systemd/system": self.units,
            "/etc/systemd/system": self.units,
            "/usr/lib/argent-sentinel/timer_policy.py": self.policy,
            "/usr/sbin/argent-sentinel-timers": self.bin / "argent-sentinel-timers",
        }
        for original, alternate in paths.items():
            script = script.replace(original, str(alternate))
        return script

    def package_hook(self, name: str) -> str:
        return self.redirect_runtime(self.render_hook(ROOT / "packaging/deb" / name, "0.5.8.2-2"))

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def activate(self, *units: str) -> None:
        for unit in units:
            (self.state / f"active.{unit}").touch()

    def is_active(self, unit: str) -> bool:
        return (self.state / f"active.{unit}").exists()

    def is_enabled(self, unit: str) -> bool:
        return (self.state / f"enabled.{unit}").exists()

    def configure(self, role: str, timers: object) -> None:
        filename = timer_policy.CONFIGS[role].name
        (self.config_dir / filename).write_text(json.dumps({"timers": timers}))

    def run_script(self, body: str, **env: str) -> subprocess.CompletedProcess:
        script = "set -e\n" + self.block + "\ntrap resume_sentinel_timers EXIT\n" + body
        return self.run_shell(script, **env)

    def run_shell(self, script: str, *args: str, **env: str) -> subprocess.CompletedProcess:
        environment = dict(os.environ)
        environment.update(PATH=f"{self.bin}:{environment['PATH']}", FAKE_STATE=str(self.state))
        environment.update(env)
        return subprocess.run(
            ["sh", "-c", script, "sh", *args], env=environment, capture_output=True, text=True, timeout=60
        )

    def test_pauses_during_configure_and_restores_only_active_timers(self) -> None:
        self.activate(self.TIMERS[0], self.TIMERS[1])  # report-batch was off
        result = self.run_script(textwrap.dedent("""
            pause_sentinel_timers
            for unit in %s; do
                if systemctl is-active --quiet "$unit"; then echo "STILL-ACTIVE $unit"; fi
            done
            echo CONFIGURED
        """ % " ".join(self.TIMERS)))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("CONFIGURED", result.stdout)
        self.assertNotIn("STILL-ACTIVE", result.stdout)
        self.assertTrue(self.is_active(self.TIMERS[0]))
        self.assertTrue(self.is_active(self.TIMERS[1]))
        self.assertFalse(self.is_active(self.TIMERS[2]))
        self.assertFalse(self.paused.exists())

    def test_restores_timers_when_configure_fails(self) -> None:
        self.activate(*self.TIMERS)
        result = self.run_script(textwrap.dedent("""
            pause_sentinel_timers
            echo "migrate failed" >&2
            false
            echo UNREACHABLE
        """))
        self.assertEqual(result.returncode, 1)
        self.assertNotIn("UNREACHABLE", result.stdout)
        for unit in self.TIMERS:
            self.assertTrue(self.is_active(unit), unit)
        self.assertFalse(self.paused.exists())

    def test_restores_timers_the_preinst_already_stopped(self) -> None:
        # preinst stopped them and recorded the list; they are inactive now.
        self.paused.write_text("\n".join(self.TIMERS[:2]) + "\n")
        result = self.run_script("pause_sentinel_timers\nfalse\n")
        self.assertEqual(result.returncode, 1)
        self.assertTrue(self.is_active(self.TIMERS[0]))
        self.assertTrue(self.is_active(self.TIMERS[1]))
        self.assertFalse(self.is_active(self.TIMERS[2]))

    def test_resume_from_recorded_file_alone_for_abort_paths(self) -> None:
        self.paused.write_text(self.TIMERS[2] + "\nnot-a-sentinel.timer\n")
        result = self.run_script("resume_sentinel_timers\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.is_active(self.TIMERS[2]))
        self.assertFalse((self.state / "active.not-a-sentinel.timer").exists())
        self.assertFalse(self.paused.exists())

    def test_waits_for_running_services_then_stops_collector_and_snapshot(self) -> None:
        self.activate(self.TIMERS[0])
        collector = self.state / "activating.argent-sentinel-collector.service"
        collector.touch()
        self.activate("argent-sentinel-dashboard-snapshot.service")
        started = time.monotonic()
        result = self.run_script("pause_sentinel_timers\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertGreaterEqual(time.monotonic() - started, 1.5)
        self.assertFalse(collector.exists())
        self.assertFalse(self.is_active("argent-sentinel-dashboard-snapshot.service"))
        self.assertIn("still active", result.stdout)

    def test_report_batch_in_flight_is_never_stopped(self) -> None:
        report = self.state / "activating.argent-sentinel-report-batch.service"
        report.touch()
        result = self.run_script("pause_sentinel_timers\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(report.exists())
        self.assertIn("report-batch.service is still running", result.stderr)
        calls = (self.state / "calls.log").read_text()
        self.assertNotIn("stop argent-sentinel-report-batch.service", calls)

    def test_failed_restart_does_not_mask_the_original_error(self) -> None:
        self.activate(self.TIMERS[0])
        result = self.run_script("pause_sentinel_timers\nfalse\n", FAKE_START_FAILS="1")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.paused.read_text(), self.TIMERS[0] + "\n")
        result = self.run_script("resume_sentinel_timers\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.is_active(self.TIMERS[0]))
        self.assertFalse(self.paused.exists())

    def test_no_systemd_is_a_no_op(self) -> None:
        self.runtime.rmdir()
        result = self.run_script("pause_sentinel_timers\nresume_sentinel_timers\necho OK\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("OK", result.stdout)
        self.assertFalse((self.state / "calls.log").exists())

    def test_postinst_wiring(self) -> None:
        postinst = (ROOT / "packaging/deb/server.postinst").read_text()
        self.assertIn("trap resume_sentinel_timers EXIT", postinst)
        self.assertLess(
            postinst.index("trap resume_sentinel_timers EXIT"),
            postinst.index("        pause_sentinel_timers\n"),
        )
        # pause happens before the migrate and protection refresh.
        self.assertLess(
            postinst.index("        pause_sentinel_timers\n"),
            postinst.index('/usr/bin/argent-sentinel --config "$CONFIG" migrate'),
        )
        self.assertIn("abort-upgrade|abort-remove|abort-deconfigure", postinst)
        self.assertIn("timer_control _pause", postinst)
        self.assertIn("timer_control _finish", postinst)

    def test_unpack_abort_restores_preinst_units_after_an_interrupted_retry(self) -> None:
        preinst = self.package_hook("server.preinst")
        postrm = self.package_hook("server.postrm")
        active = (*self.TIMERS[:2], "argent-sentinel-api.service", "argent-sentinel-watchdog.timer")
        self.activate(*active)
        for _ in range(2):
            result = self.run_shell(preinst, "upgrade")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(all(not self.is_active(unit) for unit in active))
        self.assertEqual(self.paused.read_text().splitlines(), sorted(active))
        with self.paused.open("a") as handle:
            handle.write("argent-sentinel-other.timer\n")
        result = self.run_shell(postrm, "abort-upgrade")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(all(self.is_active(unit) for unit in active))
        self.assertFalse(self.is_active(self.TIMERS[2]))
        self.assertFalse(self.is_active("argent-sentinel-other.timer"))
        self.assertFalse(self.paused.exists())

    def test_registry_includes_all_packaged_timers(self) -> None:
        self.assertEqual(
            {timer_policy.timer_unit(key) for defaults in timer_policy.DEFAULTS.values() for key in defaults},
            {unit.name for unit in self.units.glob("*.timer")},
        )

    def test_fresh_install_enables_defaults_from_both_packages(self) -> None:
        self.configure("server", {})
        result = self.run_shell("argent-sentinel-timers --role agent _finish && argent-sentinel-timers --role server _finish")
        self.assertEqual(result.returncode, 0, result.stderr)
        for unit in self.units.glob("*.timer"):
            self.assertTrue(self.is_enabled(unit.name), unit.name)
            self.assertTrue(self.is_active(unit.name), unit.name)

    def test_upgrade_keeps_429_and_a_calendar_timer_disabled(self) -> None:
        disabled = ["nginx-429-export", "report-batch"]
        self.configure("server", dict.fromkeys(disabled, False))
        for key in disabled:
            unit = timer_policy.timer_unit(key)
            (self.state / f"enabled.{unit}").touch()
            self.activate(unit)
        self.activate(self.TIMERS[0])
        prepared = self.run_shell(self.package_hook("server.preinst"), "upgrade", "0.5.8.2-1")
        self.assertEqual(prepared.returncode, 0, prepared.stderr)
        self.assertEqual(self.paused.read_text().splitlines(), [self.TIMERS[0]])
        for key in disabled:
            unit = timer_policy.timer_unit(key)
            self.assertFalse(self.is_enabled(unit), unit)
            self.assertFalse(self.is_active(unit), unit)
        configured = self.run_script("pause_sentinel_timers\ntimer_control _finish\ntrap - EXIT\n")
        self.assertEqual(configured.returncode, 0, configured.stderr)
        for key in disabled:
            self.assertFalse(self.is_enabled(timer_policy.timer_unit(key)))
            self.assertFalse(self.is_active(timer_policy.timer_unit(key)))
        self.assertTrue(self.is_active(self.TIMERS[0]))
        self.assertFalse(self.paused.exists())

    def test_abort_filters_old_restore_list_and_respects_a_new_false(self) -> None:
        self.activate(*self.TIMERS)
        aborted = self.run_shell(self.package_hook("server.preinst"), "upgrade", "0.5.8.2-1")
        self.assertEqual(aborted.returncode, 0, aborted.stderr)
        self.configure("server", {"report-batch": False, "nginx-429-export": False})
        with self.paused.open("a") as handle:
            handle.write("argent-sentinel-nginx-429-export.timer\n")
        aborted = self.run_shell(self.package_hook("server.postrm"), "abort-upgrade")
        self.assertEqual(aborted.returncode, 0, aborted.stderr)
        self.assertTrue(self.is_active(self.TIMERS[0]))
        self.assertFalse(self.is_active(self.TIMERS[2]))
        self.assertFalse(self.is_active("argent-sentinel-nginx-429-export.timer"))
        self.assertFalse(self.paused.exists())

    def test_agent_only_host_keeps_a_configured_off_timer_down(self) -> None:
        for unit in self.units.glob("*.timer"):
            if unit.name != "argent-sentinel-agent.timer":
                unit.unlink()
        self.configure("agent", {"agent": False})
        unit = "argent-sentinel-agent.timer"
        self.activate(unit, "argent-sentinel-agent.service")
        (self.state / f"enabled.{unit}").touch()
        prepared = self.run_shell(self.package_hook("agent.preinst"), "upgrade")
        self.assertEqual(prepared.returncode, 0, prepared.stderr)
        aborted = self.run_shell(self.package_hook("agent.postrm"), "abort-upgrade")
        self.assertEqual(aborted.returncode, 0, aborted.stderr)
        finished = self.run_shell("argent-sentinel-timers --role agent _finish")
        self.assertEqual(finished.returncode, 0, finished.stderr)
        status = self.run_shell("argent-sentinel-timers status")
        self.assertEqual(status.returncode, 0, status.stderr)
        self.assertEqual(json.loads(status.stdout), {"agent": {
            "unit": unit, "desired_enabled": False, "source": "config",
            "unit_file_state": "disabled", "active_state": "inactive",
        }})
        self.assertFalse(self.is_active(unit))
        self.assertFalse(self.is_enabled(unit))
        self.assertFalse(self.agent_paused.exists())

    def test_applies_boot_state_without_a_running_systemd_manager(self) -> None:
        self.runtime.rmdir()
        self.configure("server", {"nginx-429-export": False})
        result = self.run_shell("argent-sentinel-timers --role server _finish")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.is_enabled(self.TIMERS[0]))
        self.assertFalse(self.is_active(self.TIMERS[0]))
        self.assertFalse(self.is_enabled("argent-sentinel-nginx-429-export.timer"))

    def test_invalid_configuration_rejects_apply_before_touching_any_units(self) -> None:
        for value in (None, {"nginx-429-export": "false"}, {"nginx-429-exprot": False}, {"agent": False}):
            with self.subTest(value=value):
                self.configure("server", value)
                result = self.run_shell("argent-sentinel-timers apply")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("timers", result.stderr)
        self.assertFalse((self.state / "calls.log").exists())

    def test_both_validate_config_commands_validate_timer_settings(self) -> None:
        for program, filename in (("agent", "agent"), ("collector", "collector")):
            with self.subTest(program=program):
                example = json.loads((ROOT / "config" / f"{filename}.json.example").read_text())
                example["timers"] = {"typo": False}
                path = self.config_dir / f"{filename}.json"
                path.write_text(json.dumps(example))
                result = subprocess.run(
                    [sys.executable, str(ROOT / "src" / f"{program}.py"), "--config", str(path), "validate-config"],
                    text=True, capture_output=True,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("timers.typo", result.stderr)

    def test_manual_apply_respects_mask_and_does_not_bypass_upgrade_pause(self) -> None:
        unit = self.TIMERS[0]
        (self.state / f"masked.{unit}").touch()
        result = self.run_shell("argent-sentinel-timers --timer collector apply")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("masked", result.stderr)
        self.assertFalse(self.is_active(unit))
        self.assertFalse(self.is_enabled(unit))
        self.paused.touch()
        result = self.run_shell("argent-sentinel-timers --timer collector apply")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("paused for package configuration", result.stderr)

    def test_scripts_are_valid_posix_sh(self) -> None:
        for name in ("server.postinst", "server.preinst", "server.postrm",
                     "agent.postinst", "agent.preinst", "agent.postrm"):
            result = subprocess.run(["sh", "-n"], input=self.package_hook(name), capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)


class ReleaseMetadataTests(unittest.TestCase):
    def test_changelog_documents_release_and_rollback(self) -> None:
        text = (ROOT / "CHANGELOG.md").read_text()
        self.assertTrue(text.startswith("## 0.5.8.5"))
        head = text.split("## 0.5.8.4", 1)[0]
        self.assertIn("0.5.8.4-1", head)
        self.assertIn("envelope sender", head)
        self.assertIn("-f", head)
        dovecot = text.split("## 0.5.8.4", 1)[1].split("## 0.5.8.3", 1)[0]
        self.assertIn("0.5.8.3-1", dovecot)
        self.assertIn("dovecot", dovecot)
        self.assertIn("argent-sentinel-maint", dovecot)
        prior = text.split("## 0.5.8.3", 1)[1].split("## 0.5.8.2", 1)[0]
        self.assertIn("0.5.8.2-1", prior)
        self.assertIn("#17", prior)
        self.assertIn("#16", prior)
        self.assertIn("nginx-429-export", prior)
        self.assertIn("collector.json", prior)

    def test_version_files(self) -> None:
        self.assertEqual("0.5.8.5", (ROOT / "VERSION").read_text().strip())
        self.assertIn('APP_VERSION = "0.5.8.5"', (ROOT / "src/collector.py").read_text())
        self.assertIn("0.5.8.5", (ROOT / "packaging/build_debs.py").read_text())


if __name__ == "__main__":
    unittest.main()

# EOF: tests/test_v0582_lock_retry_timers.py
