#!/usr/bin/env python3
# tests/test_v0591_zfs_replication_rev2.py
#
# zfs_replication rev 2: emergency recovery message, maintenance marker,
# config excludes, scrub vs resilver, pool health with expected OFFLINE
# members, read-only pending, GUID lag and the wrapper ledger format.
# EOF

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

import watchdog  # noqa: E402
from watchdogs import zfs_replication as zr  # noqa: E402
import test_v0590_zfs_replication_watchdog as base  # noqa: E402
from test_v0590_zfs_replication_watchdog import CONFIG, FIX, JOBS, datasets, ledger  # noqa: E402

H = 3600
PARENT = "NEST-ARCHIVE-ZFS/NESTBackup"
HOMEFOLDERS = "NEST-ARCHIVE-ZFS/NESTBackup/nest/homefolders"
SERIALS = ["ZRS21WJV", "ZL2PPP73", "ZL2BN385"]
EXPECTED_STATUS = (FIX / "zpool-status-archive-expected.txt").read_text()
POOL = {"pool": "NEST-ARCHIVE-ZFS", "expected_offline_per_mirror": 1, "expected_offline": SERIALS}


def ev(now, job, event, minutes_ago, **extra):
    return dict({"epoch": now - 60 * minutes_ago, "job": job, "event": event}, **extra)


def hold_events(now, skips=4, success_minutes_ago=250):
    """HIWRITE held by a planned lock for hours; NEST-ZFS healthy."""
    events = [ev(now, "HIWRITE", "attempt", success_minutes_ago + 1), ev(now, "HIWRITE", "success", success_minutes_ago, rc=0)]
    for i in range(skips):
        minutes = 180 - 60 * i
        events += [ev(now, "HIWRITE", "attempt", minutes), ev(now, "HIWRITE", "skip", minutes, rc=0)]
    events += [ev(now, "NEST-ZFS", "attempt", 20), ev(now, "NEST-ZFS", "success", 19, rc=0)]
    return zr.parse_ledger(json.dumps(e) for e in events)


def marker(now, **over):
    data = {"reason": "readonly change", "created_by": "alan", "created_at": now - 600, "expires_at": now + 4 * H}
    data.update(over)
    return data


def assess(now, data, mode=0o600, max_hours=12):
    return zr.assess_marker(json.dumps(data) if not isinstance(data, str) else data, now, max_hours, mode)


def fresh(now, config=CONFIG):
    return datasets("zfs-props-ok.txt", "zfs-snaps-fresh.txt", now, config)


class EmergencyRecoveryTests(base.RunnerDeliveryTests):
    test_alert_escalation_and_recovery_delivery = None  # covered by the base class

    def emergency_mails(self):
        return [m for m in self.mails() if "pager@example.invalid" in m.splitlines()[0]]

    def test_page_then_one_recovery_message_deduped(self):
        self.step("ledger-six-hours.jsonl")
        self.assertEqual(len(self.emergency_mails()), 1)
        self.assertTrue(self.emergency_mails()[0].startswith("-s [nidhoggur.test] WATCHDOG CRITICAL"))
        self.step("ledger-six-hours.jsonl")  # still critical: no second page
        self.assertEqual(len(self.emergency_mails()), 1)
        state = self.step("ledger-recovered.jsonl")
        sms = self.emergency_mails()
        self.assertEqual(len(sms), 2)
        self.assertTrue(sms[1].startswith("-s [nidhoggur.test] WATCHDOG RECOVERED pager@example.invalid"))
        self.assertIn("WATCHDOG RECOVERED", sms[1])
        self.assertFalse(state["emergency_paged"])
        self.assertIn("emergency_recovery", state["notification_deliveries"])
        before = len(self.mails())
        state = self.step("ledger-recovered.jsonl")  # healthy again: nothing more
        self.assertEqual(len(self.mails()), before)
        self.assertNotIn("emergency_recovery", state.get("notification_deliveries", {}))

    def test_warning_only_incident_sends_no_sms_at_all(self):
        self.step("ledger-three-skips.jsonl")
        self.step("ledger-recovered.jsonl")
        self.assertEqual(self.emergency_mails(), [])
        self.assertEqual(len(self.mails()), 2)  # admin warning + admin recovery

    def test_recovery_waits_for_healthy_not_for_a_drop_to_warning(self):
        self.step("ledger-six-hours.jsonl")
        state = self.step("ledger-three-skips.jsonl")  # critical -> warning
        self.assertEqual(state["status"], "warning")
        self.assertEqual(len(self.emergency_mails()), 1)
        self.assertTrue(state["emergency_paged"])
        self.step("ledger-recovered.jsonl")
        self.assertEqual(len(self.emergency_mails()), 2)

    def test_no_sms_recovery_when_the_page_was_never_delivered(self):
        (self.dir / "mail").write_text('#!/bin/sh\ncat >/dev/null; exit 1\n')
        state = self.step("ledger-six-hours.jsonl")
        self.assertTrue(state["notification_delivery_failed"])
        self.assertFalse(state["emergency_paged"])
        self.step("ledger-recovered.jsonl")
        self.assertFalse((self.dir / "mail.log").exists())

    def test_no_notify_run_keeps_the_paged_flag(self):
        self.step("ledger-six-hours.jsonl")
        now = int(time.time())
        (self.dir / "events.jsonl").write_text("\n".join(ledger("ledger-recovered.jsonl", now)) + "\n")
        silent = watchdog.run_watchdog(self.config, self.definition, force=True, notify=False)
        self.assertTrue(silent["emergency_paged"])
        self.assertEqual(len(self.emergency_mails()), 1)

    def test_only_paged_recipients_with_failed_recovery_are_retried(self):
        recipients = ["pager@example.invalid", "second@example.invalid", "third@example.invalid"]
        self.config["notifications"]["emergency_recipients"] = recipients
        fail = {("CRITICAL", recipients[2]), ("RECOVERED", recipients[1])}
        attempts = []

        def mail(args, **kwargs):
            subject, *addresses = args[2:]
            attempts.extend((subject, address) for address in addresses)
            rc = int(any(subject.endswith(event) and address in addresses for event, address in fail))
            return {"returncode": rc}

        with patch("watchdog.run_command", side_effect=mail):
            self.step("ledger-six-hours.jsonl")
            state = self.step("ledger-recovered.jsonl")
            self.assertEqual(state["emergency_recovery_pending"], [recipients[1]])
            self.assertTrue(state["emergency_paged"])
            self.assertTrue(state["notification_delivery_failed"])
            fail.clear()
            state = self.step("ledger-recovered.jsonl")
            self.assertFalse(state["emergency_paged"])
            self.assertFalse(state["notification_delivery_failed"])
            self.step("ledger-recovered.jsonl")
        self.assertEqual(
            [address for subject, address in attempts if subject.endswith("WATCHDOG RECOVERED")],
            [recipients[0], recipients[1], recipients[1]],
        )


class MaintenanceMarkerTests(unittest.TestCase):
    def evaluate(self, now, events, marker_state, config=CONFIG, **kw):
        return zr.evaluate(events, fresh(now, config), [], config, now=now, marker=marker_state, **kw)

    def test_a_skip_keeps_the_previous_failure_until_a_success(self):
        now = int(time.time())
        events = [
            ev(now, "HIWRITE", "success", 30, rc=0),
            ev(now, "HIWRITE", "attempt", 20),
            ev(now, "HIWRITE", "failure", 19, rc=2),
            ev(now, "HIWRITE", "skip", 10, rc=0),
            ev(now, "NEST-ZFS", "attempt", 20),
            ev(now, "NEST-ZFS", "success", 19, rc=0),
        ]
        active = assess(now, marker(now))
        result = self.evaluate(now, zr.parse_ledger(map(json.dumps, events)), active)
        self.assertEqual(result["status"], "warning")
        self.assertIn("HIWRITE: last run failed (rc=2)", result["problems"])
        events.append(ev(now, "HIWRITE", "success", 5, rc=0))
        self.assertEqual(
            self.evaluate(now, zr.parse_ledger(map(json.dumps, events)), active)["status"], "healthy"
        )

    def test_active_marker_mutes_lock_hold_alerts_only(self):
        now = int(time.time())
        events = hold_events(now)
        plain = self.evaluate(now, events, None)
        self.assertEqual(plain["status"], "warning")
        self.assertTrue(any("consecutive lock skips" in p for p in plain["problems"]))
        result = self.evaluate(now, events, assess(now, marker(now)))
        self.assertEqual(result["status"], "healthy", result["problems"])
        self.assertTrue(any("suppressed by maintenance marker" in n and "consecutive lock skips" in n
                            for n in result["notes"]))
        self.assertTrue(any("readonly change; by alan" in n for n in result["notes"]))

    def test_marker_mutes_critical_hours_too_when_held_that_long(self):
        now = int(time.time())
        events = hold_events(now, skips=7, success_minutes_ago=7 * 60 + 40)
        self.assertEqual(self.evaluate(now, events, None)["status"], "critical")
        self.assertEqual(self.evaluate(now, events, assess(now, marker(now)))["status"], "healthy")

    def test_real_failures_are_never_suppressed(self):
        now = int(time.time())
        active = assess(now, marker(now))
        # last run really failed
        events = hold_events(now) + zr.parse_ledger([json.dumps(ev(now, "HIWRITE", "attempt", 5)),
                                                    json.dumps(ev(now, "HIWRITE", "failure", 4, rc=2))])
        result = self.evaluate(now, events, active)
        self.assertEqual(result["status"], "warning")
        self.assertIn("HIWRITE: last run failed (rc=2)", result["problems"])
        self.assertTrue(any("no successful replication" in p for p in result["problems"]))
        # a failure before the skips keeps hours-without-success loud
        early = zr.parse_ledger(json.dumps(e) for e in [
            ev(now, "HIWRITE", "success", 400, rc=0), ev(now, "HIWRITE", "failure", 300, rc=2),
            ev(now, "HIWRITE", "attempt", 90), ev(now, "HIWRITE", "skip", 90, rc=0),
            ev(now, "NEST-ZFS", "attempt", 20), ev(now, "NEST-ZFS", "success", 19, rc=0)])
        self.assertEqual(self.evaluate(now, early, active)["status"], "critical")
        # mounts, drift, pool problems and missing maintenance are untouched
        mounted = datasets("zfs-props-mounted-drift.txt", "zfs-snaps-fresh.txt", now)
        result = zr.evaluate(hold_events(now), mounted, [{"name": "sanoid.service", "ok": False,
                             "age_hours": 1, "max_age_hours": 1}], CONFIG, now=now, marker=active,
                             pools=[{"problems": ["NEST-ARCHIVE-ZFS: x has 6 CKSUM errors"]}])
        self.assertEqual(result["status"], "critical")
        self.assertIn("maintenance sanoid.service failed", result["problems"])
        self.assertTrue(any("CKSUM" in p for p in result["problems"]))
        self.assertTrue(any(p.startswith("read-only drift") for p in result["problems"]))

    def test_marker_mutes_only_the_jobs_it_names_and_its_lag(self):
        now = int(time.time())
        lagging = datasets("zfs-props-ok.txt", "zfs-snaps-lagging.txt", now)  # HIWRITE root 6.7 h behind
        for info in lagging.values():
            info["job"] = "HIWRITE"
        events = hold_events(now)
        scoped = assess(now, marker(now, jobs=["NEST-ZFS"]))
        result = zr.evaluate(events, lagging, [], CONFIG, now=now, marker=scoped)
        self.assertEqual(result["status"], "critical")
        both = assess(now, marker(now, jobs=["HIWRITE"]))
        result = zr.evaluate(events, lagging, [], CONFIG, now=now, marker=both)
        self.assertEqual(result["status"], "healthy", result["problems"])
        self.assertTrue(any("archive lag" in s for s in result["suppressed"]))

    def test_expired_malformed_and_over_long_markers_are_ignored(self):
        now = int(time.time())
        cases = {
            "expired": marker(now, expires_at=now - 1),
            "too_long": marker(now, expires_at=now + 40 * H),
            "too_long ": marker(now, created_at=now - 20 * H, expires_at=now + 2 * H),  # 22 h window
            "invalid": "{not json",
        }
        for label, data in cases.items():
            state = assess(now, data)
            self.assertEqual(state["status"], label.strip(), (label, state))
            result = self.evaluate(now, hold_events(now), state)
            self.assertTrue(any("consecutive lock skips" in p for p in result["problems"]), label)
            self.assertTrue(any("maintenance marker ignored" in n for n in result["notes"]), label)
        for bad in (marker(now, reason=""), marker(now, created_by=""), marker(now, expires_at=None),
                    marker(now, expires_at="soon"), marker(now, jobs="HIWRITE"), [1, 2]):
            self.assertEqual(assess(now, bad)["status"], "invalid", bad)
        self.assertEqual(assess(now, marker(now), mode=0o666)["status"], "invalid")

    def test_iso_expiry_and_cap_are_honoured(self):
        now = int(time.time())
        iso = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(now + 3 * H))
        self.assertEqual(assess(now, marker(now, created_at=None, expires_at=iso))["status"], "active")
        self.assertEqual(assess(now, marker(now, expires_at=now + 5 * H), max_hours=4)["status"], "too_long")

    def test_load_marker_reads_logs_and_ignores_bad_files(self):
        now = int(time.time())
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "maintenance.json"
            config = {"maintenance_marker_file": str(path), "maintenance_marker_max_hours": 12}
            self.assertEqual(zr.load_marker(config, now)["status"], "absent")
            path.write_text(json.dumps(marker(now)))
            path.chmod(0o600)
            self.assertEqual(zr.load_marker(config, now)["status"], "active")
            path.write_text(json.dumps(marker(now, expires_at=now - 5)))
            with self.assertLogs("argent_sentinel.watchdog.zfs_replication", "WARNING") as logs:
                self.assertEqual(zr.load_marker(config, now)["status"], "expired")
            self.assertIn("ignored (expired)", logs.output[0])
            path.write_text("garbage")
            with self.assertLogs("argent_sentinel.watchdog.zfs_replication", "WARNING"):
                self.assertEqual(zr.load_marker(config, now)["status"], "invalid")
            self.assertEqual(zr.load_marker({"maintenance_marker_file": ""}, now)["status"], "absent")


class ExcludeTests(unittest.TestCase):
    """Alan, 2026-12-03: the NESTBackup parent and homefolders are expected."""

    EXCLUDES = [PARENT, HOMEFOLDERS]

    def test_empty_parent_dataset_is_excluded_by_config(self):
        now = int(time.time())
        info = {"job": "NEST-ZFS", "mounted": False, "readonly": False, "state": "ok", "lag_epoch": None}
        data = dict(fresh(now), **{PARENT: info})
        alerting = zr.evaluate([], data, [], dict(CONFIG, jobs={}), now=now)
        self.assertTrue(any(PARENT + ":" in p for p in alerting["problems"]))  # without the exclude it alerts
        config = dict(CONFIG, jobs={}, exclude_datasets=[PARENT])
        result = zr.evaluate([], data, [], config, now=now)
        self.assertEqual(result["status"], "healthy", result["problems"])
        self.assertNotIn(PARENT, result["lag_hours"])
        # exact entry: children of the parent are still watched
        child = dict(data, **{PARENT + "/nest": dict(info, lag_epoch=now - 9 * H, readonly=True)})
        self.assertEqual(zr.evaluate([], child, [], config, now=now)["status"], "critical")

    def test_parent_is_kept_out_by_config_even_without_skip_parent(self):
        now = int(time.time())
        config = {"jobs": {"NEST-ZFS": {"source": "NEST-ZFS", "target": PARENT}}, "exclude_datasets": [PARENT]}
        props = [f"{PARENT}\tno\toff", f"{PARENT}/nest\tno\ton"]
        snaps = [f"{PARENT}/nest@a\t11\t{now - 600}"]
        src = ["NEST-ZFS/nest@a\t11\t%d" % (now - 600)]
        built = zr.build_datasets(props, src, snaps, config)
        self.assertEqual(sorted(built), [PARENT + "/nest"])
        built = zr.build_datasets(props, src, snaps, {"jobs": config["jobs"]})
        self.assertIn(PARENT, built)

    def test_homefolders_without_recent_snapshots_does_not_page(self):
        now = int(time.time())
        info = {"job": "NEST-ZFS", "mounted": False, "readonly": True, "state": "ok",
                "lag_epoch": now - 4798 * H}  # newest snapshot from May 17
        data = dict(fresh(now), **{HOMEFOLDERS: info})
        loud = zr.evaluate([], data, [], dict(CONFIG, jobs={}), now=now)
        self.assertEqual(loud["status"], "critical")
        self.assertTrue(any(HOMEFOLDERS in p for p in loud["problems"]))
        config = dict(CONFIG, jobs={}, exclude_datasets=self.EXCLUDES)
        quiet = zr.evaluate([], data, [], config, now=now)
        self.assertEqual(quiet["status"], "healthy", quiet["problems"])
        self.assertNotIn(HOMEFOLDERS, quiet["lag_hours"])

    def test_homefolders_without_source_is_not_alarmed_in_build(self):
        now = int(time.time())
        config = dict(CONFIG)
        props = [f"{HOMEFOLDERS}\tno\ton", f"{PARENT}/nest\tno\ton"]
        tsnaps = [f"{HOMEFOLDERS}@old\t5\t{now - 4798 * H}", f"{PARENT}/nest@a\t7\t{now - 600}"]
        ssnaps = [f"NEST-ZFS/nest@a\t7\t{now - 600}"]
        built = zr.build_datasets(props, ssnaps, tsnaps, config)
        self.assertEqual(built[HOMEFOLDERS]["state"], "no_source")
        result = zr.evaluate([], built, [], dict(config, jobs={}), now=now)
        self.assertEqual(result["status"], "healthy", result["problems"])
        self.assertEqual(result["no_source"], [HOMEFOLDERS])

    def test_prefix_entries_and_packaged_config_list_both(self):
        self.assertTrue(zr.is_excluded("a/b/c", ["a/b/"]))
        self.assertFalse(zr.is_excluded("a/b", ["a/b/"]))
        self.assertTrue(zr.is_excluded("a/b", ["a/b"]))
        self.assertFalse(zr.is_excluded("a/b/c", ["a/b"]))
        packaged = json.loads((ROOT / "config/watchdog.d/40-zfs_replication.json").read_text())
        self.assertEqual(sorted(packaged["exclude_datasets"]), sorted(self.EXCLUDES))
        self.assertNotIn("NEST-ARCHIVE-ZFS/NESTBackups", json.dumps(packaged))  # stray dataset left alone


    def test_docs_note_both_entries(self):
        text = (ROOT / "docs/watchdogs.md").read_text()
        self.assertIn(PARENT + "`, the parent dataset", text)
        self.assertIn(HOMEFOLDERS, text)
        self.assertIn("exclude_datasets", text)


class ScrubTests(unittest.TestCase):
    def maint(self, status_text, history="", pool="NEST-ARCHIVE-ZFS", max_days=35):
        with tempfile.TemporaryDirectory() as tmp:
            zpool = Path(tmp) / "zpool"
            (Path(tmp) / "status.txt").write_text(status_text)
            (Path(tmp) / "history.txt").write_text(history)
            zpool.write_text(f'#!/bin/sh\ncase "$1" in status) cat {tmp}/status.txt;; history) cat {tmp}/history.txt;; esac\n')
            zpool.chmod(0o755)
            config = {"zpool_command": str(zpool), "scrub_pools": [{"pool": pool, "max_age_days": max_days}]}
            now = int(time.time())
            return now, zr.collect_maintenance(config, now), config

    @staticmethod
    def stamp(now, days):
        return time.strftime("%a %b %d %H:%M:%S %Y", time.localtime(now - days * 86400))

    def run_eval(self, now, items):
        return zr.evaluate([], {}, items, {"jobs": {}}, now=now)

    def test_resilver_is_not_a_scrub_and_none_known_does_not_page(self):
        now, items, _ = self.maint(EXPECTED_STATUS)
        self.assertIsNone(items[0]["age_hours"])
        result = self.run_eval(now, items)
        self.assertEqual(result["status"], "healthy", result["problems"])
        self.assertTrue(any("last scrub of NEST-ARCHIVE-ZFS unknown" in n and "resilvered" in n for n in result["notes"]))
        self.assertIsNone(result["last_scrub"]["NEST-ARCHIVE-ZFS"]["age_hours"])
        self.assertFalse(any("never run" in p for p in result["problems"]))

    def test_last_scrub_is_reported_separately_from_the_resilver_via_history(self):
        stamp = time.strftime("%Y-%m-%d.%H:%M:%S", time.localtime(time.time() - 10 * 86400))
        history = f"{stamp} zpool scrub NEST-ARCHIVE-ZFS\n2026-12-02.12:13:00 zpool online NEST-ARCHIVE-ZFS x\n"
        now, items, _ = self.maint(EXPECTED_STATUS, history)
        self.assertAlmostEqual(items[0]["age_hours"], 240, delta=0.1)
        self.assertEqual(items[0]["source"], "history (start time)")
        result = self.run_eval(now, items)
        self.assertEqual(result["status"], "healthy", result["problems"])
        self.assertEqual(result["last_scrub"]["NEST-ARCHIVE-ZFS"]["source"], "history (start time)")

    def test_history_ignores_other_pools_and_scrub_flags(self):
        history = ("2026-11-01.01:00:00 zpool scrub OTHER\n2026-11-02.01:00:00 zpool scrub -s NEST-ARCHIVE-ZFS\n"
                   "2026-11-03.01:00:00 zpool scrub -w NEST-ARCHIVE-ZFS\n")
        epoch = zr.history_scrub_epoch(history, "NEST-ARCHIVE-ZFS")
        self.assertEqual(time.strftime("%Y-%m-%d", time.localtime(epoch)), "2026-11-03")
        self.assertIsNone(zr.history_scrub_epoch(history, "MISSING"))

    def test_status_scrub_age_and_stale_warning(self):
        now = int(time.time())
        text = f"  pool: P\n  scan: scrub repaired 0B in 01:00:00 with 0 errors on {self.stamp(now, 40)}\n"
        now, items, _ = self.maint(text, pool="P")
        self.assertEqual(items[0]["source"], "status")
        result = self.run_eval(now, items)
        self.assertEqual(result["status"], "warning")
        self.assertTrue(any(p.startswith("maintenance scrub P last ran 9") for p in result["problems"]))
        text = f"  pool: P\n  scan: scrub repaired 0B in 01:00:00 with 0 errors on {self.stamp(now, 9)}\n"
        now, items, _ = self.maint(text, pool="P")
        self.assertEqual(self.run_eval(now, items)["status"], "healthy")

    def test_stale_scrub_in_history_still_warns(self):
        stamp = time.strftime("%Y-%m-%d.%H:%M:%S", time.localtime(time.time() - 50 * 86400))
        now, items, _ = self.maint(EXPECTED_STATUS, f"{stamp} zpool scrub NEST-ARCHIVE-ZFS\n")
        self.assertEqual(self.run_eval(now, items)["status"], "warning")

    def test_scrub_in_progress_is_a_note(self):
        text = "  pool: P\n  scan: scrub in progress since Wed Dec  3 06:00:01 2026\n"
        now, items, _ = self.maint(text, pool="P")
        self.assertTrue(items[0]["in_progress"])
        result = self.run_eval(now, items)
        self.assertEqual(result["status"], "healthy")
        self.assertIn("scrub P: in progress", result["notes"])

    def test_scan_info_shapes(self):
        self.assertEqual(zr.scan_info("  scan: None requested")["kind"], "none")
        self.assertEqual(zr.scan_info("  scan: resilver in progress since Wed Dec  2 12:13:21 2026")["kind"], "resilver")
        info = zr.scan_info("  scan: scrub canceled on Wed Dec  2 12:13:21 2026")
        self.assertTrue(info["canceled"])
        self.assertEqual(zr.scan_info("  scan: scrub repaired 0B in 00:01:00 with 3 errors on Wed Dec  2 12:13:21 2026")["errors"], 3)


class PoolHealthTests(unittest.TestCase):
    def assess(self, text=EXPECTED_STATUS, **spec):
        return zr.assess_pool(text, dict(POOL, **spec))

    def test_one_offline_member_per_mirror_is_the_expected_state(self):
        result = self.assess()
        self.assertEqual(result["problems"], [])
        self.assertEqual(result["state"], "DEGRADED")
        self.assertEqual(len(result["offline"]), 3)
        self.assertTrue(result["expected_offline_only"])
        now = int(time.time())
        evaluated = zr.evaluate([], {}, [], {"jobs": {}}, now=now, pools=[result])
        self.assertEqual(evaluated["status"], "healthy")

    def test_second_offline_member_in_one_mirror_reports(self):
        text = EXPECTED_STATUS.replace("ata-ST16000NE000-2RW103_ZL2HQTKC   ONLINE ", "ata-ST16000NE000-2RW103_ZL2HQTKC   OFFLINE")
        result = self.assess(text)
        self.assertTrue(any("mirror-0 has 2 OFFLINE members" in p for p in result["problems"]), result["problems"])

    def test_unexpected_offline_serial_reports(self):
        text = EXPECTED_STATUS.replace("ZRS21WJV   OFFLINE", "ZRS21WJV   ONLINE ").replace("ZRS1ZD0C   ONLINE ", "ZRS1ZD0C   OFFLINE")
        result = self.assess(text)
        self.assertTrue(any("unexpected OFFLINE member ata-ST16000NT001-3LV101_ZRS1ZD0C" in p for p in result["problems"]))


    def test_packaged_pool_health_accepts_cksum_baseline_pins_serials_and_is_not_a_mute(self):
        packaged = json.loads((ROOT / "config/watchdog.d/40-zfs_replication.json").read_text())
        self.assertEqual(packaged["maintenance_marker_file"], "/var/lib/argentwolf/zfs-syncoid/maintenance.json")
        self.assertEqual(packaged["maintenance_marker_max_hours"], 12)
        self.assertEqual([p["pool"] for p in packaged["pool_health"]], ["NEST-ARCHIVE-ZFS"])
        spec = packaged["pool_health"][0]
        self.assertEqual(spec["expected_offline_per_mirror"], 1)
        self.assertEqual(spec["expected_offline"], SERIALS)
        self.assertEqual(spec["accepted_errors"], {"scsi-35000c500cbb9bca7": {"cksum": 6}})
        # known CKSUM 6 on the live disk is at the baseline and does not alert
        live = EXPECTED_STATUS.replace(
            "scsi-35000c500cbb9bca7             ONLINE       0     0     0",
            "scsi-35000c500cbb9bca7             ONLINE       0     0     6",
        )
        self.assertEqual(zr.assess_pool(live, spec)["problems"], [])
        # a rise above the baseline still reports; READ and WRITE stay unaccepted
        risen = live.replace("ONLINE       0     0     6", "ONLINE       0     0     7")
        self.assertEqual(zr.assess_pool(risen, spec)["problems"],
                         ["NEST-ARCHIVE-ZFS: scsi-35000c500cbb9bca7 has 7 CKSUM errors"])
        for label, text in (
            ("READ", live.replace("ONLINE       0     0     6", "ONLINE       1     0     6")),
            ("WRITE", live.replace("ONLINE       0     0     6", "ONLINE       0     1     6")),
        ):
            problems = zr.assess_pool(text, spec)["problems"]
            self.assertEqual(len(problems), 1, problems)
            self.assertIn(f"1 {label} errors", problems[0])
        # a different serial offline (slice rotation) still alerts
        rotated = live.replace("ZRS21WJV   OFFLINE", "ZRS21WJV   ONLINE ").replace(
            "ZRS1ZD0C   ONLINE ", "ZRS1ZD0C   OFFLINE")
        problems = zr.assess_pool(rotated, spec)["problems"]
        self.assertTrue(any("unexpected OFFLINE member ata-ST16000NT001-3LV101_ZRS1ZD0C" in p for p in problems), problems)
        docs = (ROOT / "docs/watchdogs.md").read_text()
        self.assertIn("CKSUM 6 only", docs)
        self.assertIn("accepted_errors` is a known baseline, not a mute", docs)
        self.assertIn("ZRS21WJV`, `ZL2PPP73` and `ZL2BN385`", docs)

    def test_new_checksum_errors_report_even_with_expected_offline(self):

        real = EXPECTED_STATUS.replace("scsi-35000c500cbb9bca7             ONLINE       0     0     0",
                                       "scsi-35000c500cbb9bca7             ONLINE       0     0     6")
        result = self.assess(real)
        self.assertEqual(result["problems"], ["NEST-ARCHIVE-ZFS: scsi-35000c500cbb9bca7 has 6 CKSUM errors"])
        self.assertFalse(result["expected_offline_only"])
        accepted = self.assess(real, accepted_errors={"scsi-35000c500cbb9bca7": {"cksum": 6}})
        self.assertEqual(accepted["problems"], [])
        grown = real.replace("ONLINE       0     0     6", "ONLINE       0     0     7")
        self.assertTrue(self.assess(grown, accepted_errors={"scsi-35000c500cbb9bca7": {"cksum": 6}})["problems"])

    def test_faulted_unavail_removed_members_and_read_write_errors_report(self):
        for state in ("FAULTED", "UNAVAIL", "REMOVED"):
            text = EXPECTED_STATUS.replace("ZRS1Z4ST   ONLINE ", f"ZRS1Z4ST   {state:<6}")
            problems = self.assess(text)["problems"]
            self.assertTrue(any(f"is {state}" in p for p in problems), (state, problems))
        text = EXPECTED_STATUS.replace("WL20FEWW  ONLINE       0     0     0", "WL20FEWW  ONLINE       2     0     0")
        self.assertTrue(any("2 READ errors" in p for p in self.assess(text)["problems"]))

    def test_data_errors_and_scan_errors_report(self):
        text = EXPECTED_STATUS.replace("No known data errors", "Permanent errors have been detected in the following files:")
        self.assertTrue(any("data errors" in p for p in self.assess(text)["problems"]))
        text = EXPECTED_STATUS.replace("with 0 errors", "with 4 errors")
        self.assertTrue(any("finished with 4 errors" in p for p in self.assess(text)["problems"]))

    def test_other_pools_and_unexplained_degraded_report(self):
        online = "  pool: CACHE\n config:\n\n\tNAME  STATE  READ WRITE CKSUM\n\tCACHE  ONLINE  0 0 0\n\t  mirror-0  ONLINE  0 0 0\n\t    a  ONLINE  0 0 0\n\t    b  ONLINE  0 0 0\n\nerrors: No known data errors\n"
        self.assertEqual(zr.assess_pool(online, {"pool": "CACHE"})["problems"], [])
        offline = online.replace("b  ONLINE", "b  OFFLINE").replace("CACHE  ONLINE", "CACHE  DEGRADED")
        self.assertTrue(zr.assess_pool(offline, {"pool": "CACHE"})["problems"])  # nothing expected offline
        degraded = online.replace("CACHE  ONLINE", "CACHE  DEGRADED")
        self.assertTrue(any("DEGRADED with no expected OFFLINE" in p for p in zr.assess_pool(degraded, {"pool": "CACHE"})["problems"]))
        suspended = online.replace("CACHE  ONLINE", "CACHE  SUSPENDED")
        self.assertTrue(any("pool is SUSPENDED" in p for p in zr.assess_pool(suspended, {"pool": "CACHE"})["problems"]))
        self.assertTrue(zr.assess_pool("", {"pool": "CACHE"})["problems"])

    def test_check_reports_pool_problem_through_the_runner_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            real = EXPECTED_STATUS.replace("scsi-35000c500cbb9bca7             ONLINE       0     0     0",
                                           "scsi-35000c500cbb9bca7             ONLINE       0     0     6")
            (tmp / "zpool.txt").write_text(real)
            zpool = tmp / "zpool"
            zpool.write_text(f"#!/bin/sh\ncat {tmp}/zpool.txt\n")
            zpool.chmod(0o755)
            zfs = tmp / "zfs"
            zfs.write_text("#!/bin/sh\nexit 0\n")
            zfs.chmod(0o755)
            config = dict(CONFIG, ledger_file=str(tmp / "none"), zpool_command=str(zpool), zfs_command=str(zfs),
                          pool_health=[POOL], maintenance_marker_file="")
            result = zr.check({}, config, {})
            self.assertIn("scsi-35000c500cbb9bca7 has 6 CKSUM errors", result["summary"])
            self.assertEqual(result["details"]["pools"][0]["state"], "DEGRADED")


class ReadonlyPendingTests(unittest.TestCase):
    def test_pending_readonly_drift_is_info_not_a_warning(self):
        now = int(time.time())
        events = zr.parse_ledger(ledger("ledger-healthy-single-skip.jsonl", now))
        config = dict(CONFIG, readonly_required=[], readonly_pending=["NEST-ARCHIVE-ZFS/HIWRITE-251231"])
        result = zr.evaluate(events, fresh(now, config), [], config, now=now)
        self.assertEqual(result["status"], "healthy", result["problems"])
        self.assertEqual(len(result["readonly_pending"]), 3)
        self.assertEqual(result["readonly_drift"], [])
        self.assertTrue(any("read-only not yet enforced on 3 datasets (info)" in n for n in result["notes"]))

    def test_moving_the_entry_to_required_enforces_it(self):
        now = int(time.time())
        events = zr.parse_ledger(ledger("ledger-healthy-single-skip.jsonl", now))
        config = dict(CONFIG, readonly_required=["NEST-ARCHIVE-ZFS/HIWRITE-251231"])
        result = zr.evaluate(events, fresh(now, config), [], config, now=now)
        self.assertEqual(result["status"], "warning")
        self.assertEqual(len(result["readonly_drift"]), 3)

    def test_packaged_config_has_no_readonly_entry_for_hiwrite_yet(self):
        packaged = json.loads((ROOT / "config/watchdog.d/40-zfs_replication.json").read_text())
        self.assertNotIn("HIWRITE", json.dumps(packaged.get("readonly_required")))
        self.assertEqual(packaged["readonly_pending"], [])


class GuidLagTests(unittest.TestCase):
    CFG = {"jobs": JOBS}
    PROPS = ["NEST-ARCHIVE-ZFS/HIWRITE-251231\tno\toff", "NEST-ARCHIVE-ZFS/HIWRITE-251231/root\tno\toff"]

    def test_lag_is_the_newest_common_snapshot_not_the_newest_archive_snapshot(self):
        now = int(time.time())
        d = "NEST-ARCHIVE-ZFS/HIWRITE-251231/root"
        src = [f"HIWRITE/root@h1\t101\t{now - 300 * 60}", f"HIWRITE/root@h2\t102\t{now - 120 * 60}",
               f"HIWRITE/root@h3\t103\t{now - 30 * 60}"]
        tgt = [f"{d}@h1\t101\t{now - 300 * 60}"]
        built = zr.build_datasets(self.PROPS, src, tgt, self.CFG)
        self.assertEqual(built[d]["lag_epoch"], now - 300 * 60)
        self.assertEqual(built[d]["missing"], 2)
        result = zr.evaluate([], built, [], dict(self.CFG, jobs={}), now=now)
        self.assertEqual(result["lag_hours"][d], 5.0)
        self.assertEqual(result["missing_snapshots"], {d: 2})
        self.assertTrue(any("archive lag 5.0 h, 2 source snapshots missing" in p for p in result["problems"]))

    def test_same_name_different_guid_is_not_common(self):
        now = int(time.time())
        d = "NEST-ARCHIVE-ZFS/HIWRITE-251231/root"
        src = [f"HIWRITE/root@h1\t101\t{now - 7200}", f"HIWRITE/root@h2\t102\t{now - 60}"]
        tgt = [f"{d}@h1\t101\t{now - 7200}", f"{d}@h2\t999\t{now - 60}"]  # a different snapshot named h2
        built = zr.build_datasets(self.PROPS, src, tgt, self.CFG)
        self.assertEqual(built[d]["lag_epoch"], now - 7200)
        self.assertEqual(built[d]["missing"], 1)

    def test_a_fresh_archive_only_snapshot_does_not_hide_a_stalled_source(self):
        now = int(time.time())
        d = "NEST-ARCHIVE-ZFS/HIWRITE-251231/root"
        src = [f"HIWRITE/root@h1\t101\t{now - 8 * 3600}"]
        tgt = [f"{d}@h1\t101\t{now - 8 * 3600}", f"{d}@local\t555\t{now - 60}"]
        built = zr.build_datasets(self.PROPS, src, tgt, self.CFG)
        result = zr.evaluate([], built, [], dict(self.CFG, jobs={}), now=now)
        self.assertEqual(result["status"], "critical")

    def test_no_common_snapshot_missing_on_target_and_no_source(self):
        now = int(time.time())
        d = "NEST-ARCHIVE-ZFS/HIWRITE-251231/root"
        src = [f"HIWRITE/root@h1\t101\t{now - 60}", f"HIWRITE/var@v1\t201\t{now - 60}"]
        tgt = [f"{d}@x\t900\t{now - 60}", f"NEST-ARCHIVE-ZFS/HIWRITE-251231/extra@e\t300\t{now - 60}"]
        props = self.PROPS + ["NEST-ARCHIVE-ZFS/HIWRITE-251231/extra\tno\toff"]
        built = zr.build_datasets(props, src, tgt, self.CFG)
        self.assertEqual(built[d]["state"], "no_common")
        self.assertEqual(built["NEST-ARCHIVE-ZFS/HIWRITE-251231/var"]["state"], "missing_on_target")
        self.assertEqual(built["NEST-ARCHIVE-ZFS/HIWRITE-251231/extra"]["state"], "no_source")
        result = zr.evaluate([], built, [], dict(self.CFG, jobs={}), now=now)
        text = "; ".join(result["problems"])
        self.assertIn(f"{d}: no snapshot in common with the source", text)
        self.assertIn("HIWRITE-251231/var: dataset missing on the archive", text)
        self.assertNotIn("extra", text)

    def test_collect_datasets_uses_both_sides_through_zfs(self):
        now = int(time.time())
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            zfs = tmp / "zfs"
            calls = tmp / "calls.txt"
            zfs.write_text(f"""#!/bin/sh
echo "$*" >> {calls}
case "$*" in
  *snapshot*NEST-ARCHIVE-ZFS*) printf 'NEST-ARCHIVE-ZFS/HIWRITE-251231@a\\t7\\t{now - 600}\\n' ;;
  *snapshot*) printf 'HIWRITE@a\\t7\\t{now - 600}\\nHIWRITE@b\\t8\\t{now - 60}\\n' ;;
  *) printf 'NEST-ARCHIVE-ZFS/HIWRITE-251231\\tno\\toff\\n' ;;
esac
""")
            zfs.chmod(0o755)
            config = {"jobs": {"HIWRITE": JOBS["HIWRITE"]}, "zfs_command": str(zfs)}
            built = zr.collect_datasets(config)
            info = built["NEST-ARCHIVE-ZFS/HIWRITE-251231"]
            self.assertEqual((info["lag_epoch"], info["missing"]), (now - 600, 1))
            self.assertIn("name,guid,creation", calls.read_text())


class LedgerFormatTests(unittest.TestCase):
    """The module reads exactly what syncoid-ledger.sh (family-infrastructure) writes."""

    def test_wrapper_output_fixture_is_classified(self):
        lines = (FIX / "ledger-from-wrapper.jsonl").read_text().splitlines()
        events = zr.parse_ledger(lines)
        self.assertEqual(len(events), 6)
        self.assertEqual({e["event"] for e in events}, {"attempt", "skip", "success", "failure"})
        now = events[-1]["epoch"] + 60
        hiwrite = zr.job_summary(events, "HIWRITE", now)
        self.assertEqual(hiwrite["counts"], {"attempt": 2, "failure": 1, "skip": 1, "success": 0})
        self.assertEqual(hiwrite["last_outcome"], "failure")
        self.assertEqual(hiwrite["last_rc"], 2)
        nest = zr.job_summary(events, "NEST-ZFS", now)
        self.assertEqual(nest["counts"]["success"], 1)
        self.assertEqual(nest["last_success_epoch"], events[3]["epoch"])
        for item in events:
            self.assertEqual(set(item) - {"epoch", "ts", "job", "event", "run", "host", "rc", "duration_s", "reason"}, set())

    def test_live_wrapper_library_output_if_the_infra_checkout_is_present(self):
        lib = Path.home() / "src/fi-worktrees/infra-20261203-nidhoggur-syncoid-event-log/roles/zfs_syncoid_jobs/files/syncoid-ledger.sh"
        if not lib.exists():
            self.skipTest("family-infrastructure checkout not present")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "events.jsonl"
            script = (f". {lib}; ledger_event HIWRITE attempt; ledger_event HIWRITE skip 0 reason=lock_held; "
                      "ledger_event NEST-ZFS attempt; ledger_end NEST-ZFS 0 $(( $(date +%s) - 5 )); "
                      "ledger_end HIWRITE 3 $(date +%s)")
            subprocess.run(["/bin/bash", "-c", script], check=True,
                           env=dict(os.environ, LEDGER_FILE=str(path), LEDGER_JOURNAL="0"))
            events = zr.parse_ledger(path.read_text().splitlines())
            self.assertEqual([(e["job"], e["event"]) for e in events],
                             [("HIWRITE", "attempt"), ("HIWRITE", "skip"), ("NEST-ZFS", "attempt"),
                              ("NEST-ZFS", "success"), ("HIWRITE", "failure")])
            self.assertEqual(events[1]["reason"], "lock_held")
            self.assertEqual(events[3]["duration_s"], 5)

    def test_read_ledger_is_bounded_and_survives_partial_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "events.jsonl"
            line = json.dumps({"epoch": 1, "job": "HIWRITE", "event": "attempt"}) + "\n"
            path.write_text(line * 10 + '{"epoch": 2, "job": "HI')
            self.assertEqual(len(zr.read_ledger(path)), 10)
            self.assertEqual(zr.read_ledger(Path(tmp) / "missing"), [])


class ValidateTests(unittest.TestCase):
    def test_source_is_required_and_marker_bounds_checked(self):
        base = {"ledger_file": "/x", "mode": "observe", "jobs": {"A": {"target": "t"}}}
        self.assertTrue(any("needs a source" in e for e in zr.validate(base)))
        good = dict(base, jobs=JOBS)
        self.assertEqual(zr.validate(good), [])
        self.assertTrue(zr.validate(dict(good, maintenance_marker_max_hours=1)))
        self.assertTrue(zr.validate(dict(good, maintenance_marker_max_hours=500)))
        self.assertTrue(zr.validate(dict(good, exclude_datasets="oops")))
        self.assertTrue(zr.validate(dict(good, pool_health=[{"nope": 1}])))


class EmptyJobsValidationTests(unittest.TestCase):
    """Packaged jobs: {} must validate while disabled (validate-config on a
    generic install) and must be a clear error once the module is enabled."""

    def packaged(self):
        return json.loads((ROOT / "config/watchdog.d/40-zfs_replication.json").read_text())

    def test_disabled_empty_jobs_passes(self):
        definition = self.packaged()
        self.assertFalse(definition["enabled"])
        self.assertEqual(definition["jobs"], {})
        self.assertEqual(zr.validate(definition), [])
        self.assertEqual(zr.validate(dict(definition, jobs={})), [])

    def test_enabled_empty_jobs_is_a_config_error(self):
        definition = self.packaged()
        errors = zr.validate(dict(definition, enabled=True))
        self.assertTrue(errors)
        self.assertTrue(any("when the module is enabled" in error for error in errors), errors)
        self.assertEqual(zr.validate(dict(definition, enabled=True, jobs=JOBS)), [])
        # a non-object jobs value is always an error, disabled or not
        self.assertTrue(zr.validate(dict(definition, jobs=[])))

    def test_packaged_config_validate_config_passes_without_a_local_override(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = {
                "schema_version": 1,
                "package_config_dir": str(ROOT / "config/watchdog.d"),
                "config_dir": str(root / "local"),  # empty: no operator override
                "state_dir": str(root / "state"),
                "incident_dir": str(root / "incidents"),
                "lock_file": str(root / "lock"),
                "notifications": {
                    "enabled": False,
                    "admin_recipients": [],
                    "emergency_recipients": [],
                },
            }
            definitions = watchdog.load_watchdogs(config)
            self.assertIn("zfs_replication", definitions)
            self.assertEqual(definitions["zfs_replication"]["jobs"], {})
            self.assertFalse(definitions["zfs_replication"]["enabled"])
            self.assertEqual(watchdog.validate_watchdogs(definitions), [])


if __name__ == "__main__":
    unittest.main()

# EOF: tests/test_v0591_zfs_replication_rev2.py
