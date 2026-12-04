#!/usr/bin/env python3
# tests/test_v0590_zfs_replication_watchdog.py
#
# zfs_replication watchdog: fixture-log evaluation and end-to-end runs
# through the real watchdog runner with fake zfs/zpool/systemctl commands
# and a fake mail command (alert, escalation and recovery delivery; no
# real mail is sent).
# EOF

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import watchdog  # noqa: E402
from watchdogs import zfs_replication as zr  # noqa: E402

FIX = ROOT / "tests" / "fixtures" / "zfs_replication"
JOBS = {
    "HIWRITE": {"source": "HIWRITE", "target": "NEST-ARCHIVE-ZFS/HIWRITE-251231"},
    "NEST-ZFS": {"source": "NEST-ZFS", "target": "NEST-ARCHIVE-ZFS/NESTBackup", "skip_parent": True},
}


def ledger(name: str, now: int) -> list[str]:
    out = []
    for line in (FIX / name).read_text().splitlines():
        item = json.loads(line)
        item["epoch"] = now - 60 * int(item.pop("min"))
        out.append(json.dumps(item))
    return out


def render(name: str, now: int) -> str:
    text = (FIX / name).read_text()
    while "{ago:" in text:
        start = text.index("{ago:")
        end = text.index("}", start)
        minutes = int(text[start + 5:end])
        text = text[:start] + str(now - 60 * minutes) + text[end + 1:]
    return text


def source_side(text: str) -> str:
    """Archive snapshot lines renamed to their source datasets (all common)."""
    return (text.replace("NEST-ARCHIVE-ZFS/HIWRITE-251231", "HIWRITE")
            .replace("NEST-ARCHIVE-ZFS/NESTBackup", "NEST-ZFS"))


def datasets(props: str, snaps: str, now: int, config=None, extra_source: str = "") -> dict:
    target = render(snaps, now)
    return zr.build_datasets((FIX / props).read_text().splitlines(),
                             (source_side(target) + extra_source).splitlines(),
                             target.splitlines(), config or CONFIG)


CONFIG = {"jobs": JOBS, "readonly_required": ["NEST-ARCHIVE-ZFS/NESTBackup/"],
          "ledger_file": "/x", "mode": "observe"}


class EvaluateFixtureTests(unittest.TestCase):
    def run_eval(self, name, props="zfs-props-ok.txt", snaps="zfs-snaps-fresh.txt", maint=()):
        now = int(time.time())
        events = zr.parse_ledger(ledger(name, now))
        return zr.evaluate(events, datasets(props, snaps, now), list(maint), CONFIG, now=now)

    def test_counts_attempts_successes_failures_and_skips(self):
        result = self.run_eval("ledger-six-hours.jsonl")
        self.assertEqual(
            result["jobs"]["HIWRITE"]["counts"],
            {"attempt": 7, "success": 1, "failure": 5, "skip": 1},
        )
        self.assertEqual(result["jobs"]["NEST-ZFS"]["counts"]["success"], 1)

    def test_single_skip_is_recorded_not_alerted(self):
        result = self.run_eval("ledger-healthy-single-skip.jsonl")
        self.assertEqual(result["status"], "healthy", result["problems"])
        self.assertEqual(result["jobs"]["HIWRITE"]["consecutive_skips"], 1)
        self.assertEqual(result["jobs"]["HIWRITE"]["counts"]["skip"], 1)
        self.assertTrue(any("lock skip recorded" in n for n in result["notes"]))

    def test_three_consecutive_skips_warn(self):
        result = self.run_eval("ledger-three-skips.jsonl")
        self.assertEqual(result["status"], "warning")
        self.assertIn("HIWRITE: 3 consecutive lock skips", result["problems"])

    def test_failure_warns(self):
        result = self.run_eval("ledger-failure.jsonl")
        self.assertEqual(result["status"], "warning")
        self.assertIn("HIWRITE: last run failed (rc=2)", result["problems"])

    def test_three_hours_without_success_warns(self):
        now = int(time.time())
        events = zr.parse_ledger([
            json.dumps({"epoch": now - 200 * 60, "job": "HIWRITE", "event": "success"}),
            json.dumps({"epoch": now - 30 * 60, "job": "HIWRITE", "event": "attempt"}),
            json.dumps({"epoch": now - 29 * 60, "job": "HIWRITE", "event": "failure", "rc": 1}),
            json.dumps({"epoch": now - 30 * 60, "job": "NEST-ZFS", "event": "attempt"}),
            json.dumps({"epoch": now - 29 * 60, "job": "NEST-ZFS", "event": "success"}),
        ])
        result = zr.evaluate(events, datasets("zfs-props-ok.txt", "zfs-snaps-fresh.txt", now), [], CONFIG, now=now)
        self.assertEqual(result["status"], "warning")
        self.assertTrue(any("no successful replication for 3.3 h" in p for p in result["problems"]))

    def test_six_hours_without_success_escalates(self):
        result = self.run_eval("ledger-six-hours.jsonl")
        self.assertEqual(result["status"], "critical")
        self.assertTrue(any(p.startswith("HIWRITE: no successful replication for 6.6 h") for p in result["problems"]))

    def test_per_dataset_lag(self):
        result = self.run_eval("ledger-healthy-single-skip.jsonl", snaps="zfs-snaps-lagging.txt")
        self.assertEqual(result["lag_hours"]["NEST-ARCHIVE-ZFS/HIWRITE-251231/root"], 6.67)
        self.assertEqual(result["lag_hours"]["NEST-ARCHIVE-ZFS/HIWRITE-251231/var"], 3.33)
        self.assertEqual(result["status"], "critical")
        self.assertIn("NEST-ARCHIVE-ZFS/HIWRITE-251231/var: archive lag 3.3 h", result["problems"])

    def test_unexpected_mount_and_readonly_drift(self):
        result = self.run_eval("ledger-healthy-single-skip.jsonl", props="zfs-props-mounted-drift.txt")
        self.assertEqual(result["mounted"], ["NEST-ARCHIVE-ZFS/HIWRITE-251231/root"])
        self.assertEqual(result["readonly_drift"], ["NEST-ARCHIVE-ZFS/NESTBackup/nest"])
        self.assertEqual(result["status"], "critical")

    def test_missing_and_failed_maintenance(self):
        maint = [
            {"name": "sanoid.service", "ok": False, "age_hours": 0.2, "max_age_hours": 1},
            {"name": "scrub NEST-ARCHIVE-ZFS", "ok": True, "age_hours": 1900.0, "max_age_hours": 840},
            {"name": "sanoid-prune.service", "ok": True, "age_hours": None, "max_age_hours": 2},
        ]
        result = self.run_eval("ledger-healthy-single-skip.jsonl", maint=maint)
        self.assertEqual(result["status"], "warning")
        self.assertIn("maintenance sanoid.service failed", result["problems"])
        self.assertIn("maintenance scrub NEST-ARCHIVE-ZFS last ran 1900.0 h ago", result["problems"])
        self.assertIn("maintenance sanoid-prune.service has never run", result["problems"])

    def test_missing_attempts_warn(self):
        now = int(time.time())
        events = zr.parse_ledger([
            json.dumps({"epoch": now - 150 * 60, "job": "HIWRITE", "event": "attempt"}),
            json.dumps({"epoch": now - 149 * 60, "job": "HIWRITE", "event": "success"}),
        ])
        result = zr.evaluate(events, {}, [], CONFIG, now=now)
        self.assertIn("HIWRITE: no attempt in the last 2 h (schedule missing?)", result["problems"])
        self.assertIn("NEST-ZFS: no replication events recorded", result["problems"])

    def test_packaged_definition_is_disabled_and_valid_once_configured(self):
        definition = json.loads((ROOT / "config/watchdog.d/40-zfs_replication.json").read_text())
        self.assertFalse(definition["enabled"])
        self.assertEqual(definition["mode"], "observe")
        self.assertEqual(definition["jobs"], {})
        self.assertEqual(zr.validate(definition), [])  # disabled + empty jobs is valid
        configured = dict(definition, jobs=JOBS)
        self.assertEqual(zr.validate(configured), [])
        self.assertTrue(zr.validate(dict(definition, enabled=True)))  # enabled + empty jobs is an error


FAKE_ZFS = """#!/bin/sh
case "$*" in
  *snapshot*NEST-ARCHIVE-ZFS*) cat "{dir}/snaps.txt" ;;
  *snapshot*) sed -e 's#NEST-ARCHIVE-ZFS/HIWRITE-251231#HIWRITE#' -e 's#NEST-ARCHIVE-ZFS/NESTBackup#NEST-ZFS#' "{dir}/snaps.txt" ;;
  *) cat "{dir}/props.txt" ;;
esac
"""
FAKE_SYSTEMCTL = """#!/bin/sh
cat "{dir}/systemctl.txt"
"""
FAKE_ZPOOL = """#!/bin/sh
cat "{dir}/zpool.txt"
"""
FAKE_MAIL = """#!/bin/sh
{{ echo "=== $*"; cat; }} >> "{dir}/mail.log"
"""


class RunnerDeliveryTests(unittest.TestCase):
    """Real watchdog runner: state transitions and mail delivery (fake mail)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        for name, body in (("zfs", FAKE_ZFS), ("systemctl", FAKE_SYSTEMCTL),
                           ("zpool", FAKE_ZPOOL), ("mail", FAKE_MAIL)):
            path = self.dir / name
            path.write_text(body.format(dir=self.dir))
            path.chmod(0o755)
        self.config = {
            "state_dir": str(self.dir / "state"),
            "incident_dir": str(self.dir / "incidents"),
            "notifications": {
                "enabled": True,
                "hostname": "nidhoggur.test",
                "mail_command": str(self.dir / "mail"),
                "admin_recipients": ["admin@example.invalid"],
                "emergency_recipients": ["pager@example.invalid"],
            },
        }
        os.makedirs(self.config["state_dir"])
        self.definition = json.loads((ROOT / "config/watchdog.d/40-zfs_replication.json").read_text())
        self.definition.update(
            enabled=True, jobs=JOBS, ledger_file=str(self.dir / "events.jsonl"),
            readonly_required=["NEST-ARCHIVE-ZFS/NESTBackup/"],
            zfs_command=str(self.dir / "zfs"), zpool_command=str(self.dir / "zpool"),
            systemctl_command=str(self.dir / "systemctl"),
            maintenance_units=[{"unit": "sanoid.service", "max_age_hours": 1}],
            scrub_pools=[{"pool": "NEST-ARCHIVE-ZFS", "max_age_days": 35}],
        )

    def tearDown(self):
        self.tmp.cleanup()

    def step(self, ledger_name, props="zfs-props-ok.txt", snaps="zfs-snaps-fresh.txt"):
        now = int(time.time())
        (self.dir / "events.jsonl").write_text("\n".join(ledger(ledger_name, now)) + "\n")
        (self.dir / "props.txt").write_text((FIX / props).read_text())
        (self.dir / "snaps.txt").write_text(render(snaps, now))
        (self.dir / "systemctl.txt").write_text(f"Result=success\nExecMainExitTimestamp=@{now - 600}\n")
        # Full expected-archive status so packaged pool_health (pinned
        # serials, CKSUM baseline) does not disturb delivery tests.
        (self.dir / "zpool.txt").write_text((FIX / "zpool-status-archive-expected.txt").read_text())
        return watchdog.run_watchdog(self.config, self.definition, force=True, notify=True)

    def mails(self):
        path = self.dir / "mail.log"
        if not path.exists():
            return []
        return [block for block in path.read_text().split("=== ") if block]

    def test_alert_escalation_and_recovery_delivery(self):
        state = self.step("ledger-healthy-single-skip.jsonl")
        self.assertEqual(state["status"], "healthy", state["summary"])
        self.assertIn("lock skip recorded", state["summary"])
        self.assertEqual(self.mails(), [])

        state = self.step("ledger-three-skips.jsonl")
        self.assertEqual(state["status"], "warning")
        mails = self.mails()
        self.assertEqual(len(mails), 1)
        self.assertTrue(mails[0].startswith("-s [nidhoggur.test] ZFS replication (Syncoid) watchdog warning admin@example.invalid"))
        self.assertIn("HIWRITE: 3 consecutive lock skips", mails[0])

        state = self.step("ledger-six-hours.jsonl")
        self.assertEqual(state["status"], "critical")
        mails = self.mails()[1:]
        self.assertEqual(len(mails), 2)
        self.assertIn("watchdog critical admin@example.invalid", mails[0])
        self.assertTrue(mails[1].startswith("-s [nidhoggur.test] WATCHDOG CRITICAL pager@example.invalid"))
        self.assertIn("no successful replication for 6.6 h", mails[1])

        state = self.step("ledger-recovered.jsonl")
        self.assertEqual(state["status"], "healthy", state["summary"])
        mails = self.mails()[3:]
        self.assertEqual(len(mails), 2)
        self.assertIn("watchdog healthy admin@example.invalid", mails[0])
        # the emergency recipients that were paged get one all-clear too
        self.assertTrue(mails[1].startswith("-s [nidhoggur.test] WATCHDOG RECOVERED pager@example.invalid"))
        self.assertEqual(state["consecutive_failures"], 0)
        self.assertFalse(state["notification_delivery_failed"])

    def test_mount_and_drift_through_runner(self):
        state = self.step("ledger-healthy-single-skip.jsonl", props="zfs-props-mounted-drift.txt")
        self.assertEqual(state["status"], "critical")
        self.assertIn("unexpected archive mounts: NEST-ARCHIVE-ZFS/HIWRITE-251231/root", state["summary"])
        self.assertIn("read-only drift (readonly=off): NEST-ARCHIVE-ZFS/NESTBackup/nest", state["summary"])
        self.assertEqual(state["public_details"]["lag_hours"]["NEST-ARCHIVE-ZFS/NESTBackup/earthsim"], 0.67)


if __name__ == "__main__":
    unittest.main()

# EOF: tests/test_v0590_zfs_replication_watchdog.py
