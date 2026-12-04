#!/usr/bin/env python3
# tests/test_v0592_ipmi_disk_temp_watchdogs.py
#
# ipmi_sensors (fans, chassis cooling fault, full SEL) and disk_temperature
# watchdogs: parsers against real ipmitool / smartctl output, thresholds and
# hysteresis, per-condition dedupe, and end-to-end runs through the real
# watchdog runner with fake ipmitool / smartctl / mail commands (nothing is
# sent, no BMC or disk is touched).
# EOF

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import watchdog  # noqa: E402
import watchdog_runtime as runtime  # noqa: E402
from watchdogs import disk_temperature as dt  # noqa: E402
from watchdogs import ipmi_sensors as ipmi  # noqa: E402

IPMI_FIX = ROOT / "tests" / "fixtures" / "ipmi_sensors"
DISK_FIX = ROOT / "tests" / "fixtures" / "disk_temperature"
IPMI_DEFINITION = json.loads((ROOT / "config/watchdog.d/50-ipmi_sensors.json").read_text())
DISK_DEFINITION = json.loads((ROOT / "config/watchdog.d/60-disk_temperature.json").read_text())


def ipmi_fix(name: str) -> str:
    return (IPMI_FIX / name).read_text()


def disk_fix(name: str) -> str:
    return (DISK_FIX / name).read_text()


def sas(temperature: int, trip: int = 60) -> str:
    text = disk_fix("smartctl-sas-seagate.txt")
    text = text.replace("Current Drive Temperature:     44 C", f"Current Drive Temperature:     {temperature} C")
    return text.replace("Drive Trip Temperature:        60 C", f"Drive Trip Temperature:        {trip} C")


# --------------------------------------------------------------------------
# alert bookkeeping shared by both modules


class ReconcileTests(unittest.TestCase):
    def test_new_and_escalated_conditions_are_announced_once(self):
        first = runtime.reconcile_alerts({"a": 1, "b": 2}, {})
        self.assertEqual(first["announce"], {"a": 1, "b": 2})
        again = runtime.reconcile_alerts({"a": 1, "b": 2}, first["announced"])
        self.assertEqual(again["announce"], {})
        worse = runtime.reconcile_alerts({"a": 2, "b": 2}, again["announced"])
        self.assertEqual(worse["announce"], {"a": 2})

    def test_lower_level_rearms_and_clear_is_reported(self):
        lowered = runtime.reconcile_alerts({"a": 1}, {"a": 2, "b": 2})
        self.assertEqual(lowered["announce"], {})
        self.assertEqual(lowered["announced"], {"a": 1})
        self.assertEqual(lowered["cleared"], ["b"])
        again = runtime.reconcile_alerts({"a": 2}, lowered["announced"])
        self.assertEqual(again["announce"], {"a": 2})

    def test_reset_announces_everything_again_and_junk_is_ignored(self):
        self.assertEqual(runtime.reconcile_alerts({"a": 2}, {"a": 2}, reset=True)["announce"], {"a": 2})
        outcome = runtime.reconcile_alerts({"a": 1}, {"a": "x", "b": None, "c": 3})
        self.assertEqual(outcome["announce"], {"a": 1})
        self.assertEqual(runtime.reconcile_alerts({"a": 1}, "not a map")["announce"], {"a": 1})

    def test_alert_result_flags(self):
        base = dict(healthy_summary="fine", metrics={}, details={}, public_details={}, started=0.0)
        page = runtime.alert_result({"a": {"level": 2, "text": "A bad"}}, {}, **base)
        self.assertEqual((page["status"], page["event"], page["notify_emergency"]), ("critical", "alert-update", True))
        self.assertFalse(page["emergency_clear"])
        email = runtime.alert_result({"a": {"level": 1, "text": "A warm"}}, {}, **base)
        self.assertEqual((email["status"], email["notify_admin"], email["notify_emergency"]), ("warning", True, False))
        self.assertTrue(email["emergency_clear"])
        urgent = runtime.alert_result({"a": {"level": 3, "text": "A hot"}}, {}, **base)
        self.assertTrue(urgent["summary"].startswith("URGENT: "))
        self.assertEqual(urgent["severity"], "urgent")
        quiet = runtime.alert_result({"a": {"level": 2, "text": "A bad"}}, {"runtime": page["runtime"]}, **base)
        self.assertEqual((quiet["event"], quiet["notify_admin"], quiet["notify_emergency"]), ("", False, False))
        recovered = runtime.alert_result({}, {"status": "critical", "runtime": page["runtime"]}, **base)
        self.assertEqual((recovered["status"], recovered["notify_admin"], recovered["event"]), ("healthy", True, ""))
        self.assertEqual(recovered["summary"], "fine")
        retry = runtime.alert_result({"a": {"level": 2, "text": "A bad"}},
                                     {"runtime": page["runtime"], "notification_delivery_failed": True}, **base)
        self.assertEqual(retry["event"], "alert-update")
        retry_recovery = runtime.alert_result(
            {"a": {"level": 1, "text": "A warm"}},
            {"runtime": email["runtime"], "notification_delivery_failed": True,
             "notification_deliveries": {"emergency_recovery": [{"success": False}]}}, **base,
        )
        self.assertEqual(retry_recovery["event"], "")
        self.assertTrue(retry_recovery["emergency_clear"])

    def test_summary_is_capped_for_sms(self):
        alerts = {f"k{i}": {"level": 2, "text": "x" * 50} for i in range(20)}
        result = runtime.alert_result(alerts, {}, healthy_summary="", metrics={}, details={}, public_details={}, started=0.0)
        self.assertLessEqual(len(result["summary"]), 400)
        self.assertTrue(result["summary"].endswith("..."))


# --------------------------------------------------------------------------
# ipmi_sensors: parsers and fan evaluation


class IpmiParseTests(unittest.TestCase):
    def test_real_fan_output(self):
        sensors = ipmi.parse_fans(ipmi_fix("sdr-fan-ok.txt"))
        self.assertEqual([s["name"] for s in sensors], ["CPU_FAN1", "CPU_FAN2", "SYS_FAN1", "SYS_FAN2", "SYS_FAN3"])
        self.assertEqual([s["rpm"] for s in sensors], [3600, 4800, 4800, 5000, 3300])
        self.assertTrue(all(s["status"] == "ok" for s in sensors))

    def test_no_reading_and_junk_lines(self):
        sensors = ipmi.parse_fans(ipmi_fix("sdr-fan-no-reading.txt") + "\nnot a sensor line\n")
        broken = [s for s in sensors if s["name"] == "SYS_FAN2"][0]
        self.assertEqual((broken["status"], broken["rpm"], broken["reading"]), ("ns", None, "No Reading"))
        self.assertEqual(len(sensors), 5)
        self.assertEqual(ipmi.parse_fans(""), [])

    def test_cooling_fault(self):
        self.assertIs(ipmi.parse_cooling_fault(ipmi_fix("chassis-ok.txt")), False)
        self.assertIs(ipmi.parse_cooling_fault(ipmi_fix("chassis-cooling-fault.txt")), True)
        self.assertIsNone(ipmi.parse_cooling_fault("System Power : on\n"))

    def test_sel_info(self):
        clear = ipmi.parse_sel(ipmi_fix("sel-info-clear.txt"))
        self.assertEqual(clear, {"percent_used": 0.0, "free_bytes": 10240, "entries": 0, "overflow": False})
        full = ipmi.parse_sel(ipmi_fix("sel-info-full.txt"))
        self.assertEqual(full, {"percent_used": 100.0, "free_bytes": 0, "entries": 512, "overflow": True})
        self.assertFalse(ipmi.sel_is_full(clear, 100))
        self.assertTrue(ipmi.sel_is_full(full, 100))
        self.assertTrue(ipmi.sel_is_full({"overflow": True}, 100))
        self.assertTrue(ipmi.sel_is_full({"percent_used": 100.0}, 100))
        self.assertFalse(ipmi.sel_is_full({"percent_used": 99.0, "free_bytes": 100}, 100))
        self.assertTrue(ipmi.sel_is_full({"percent_used": 99.0}, 90))
        self.assertTrue(ipmi.sel_is_full({"free_bytes": 0, "entries": 3}, 100))
        self.assertFalse(ipmi.sel_is_full({}, 100))

    def test_failure_classification(self):
        self.assertEqual(ipmi._failure({"timed_out": True})[0], "timeout")
        self.assertEqual(ipmi._failure({"returncode": None, "stderr": "[Errno 2] No such file"})[0], "missing")
        self.assertEqual(ipmi._failure({"returncode": 1, "stderr": "Could not open device at /dev/ipmi0"})[0], "access")
        self.assertEqual(ipmi._failure({"returncode": 1, "stderr": "Get SDR failed"})[0], "failed")


class FanEvaluationTests(unittest.TestCase):
    def evaluate(self, name, **config):
        return ipmi.evaluate_fans(ipmi.parse_fans(ipmi_fix(name)), dict(IPMI_DEFINITION, **config))

    def test_healthy_fans_have_no_alerts(self):
        self.assertEqual(self.evaluate("sdr-fan-ok.txt"), {})

    def test_the_morning_incident_three_fans_at_zero(self):
        alerts = self.evaluate("sdr-fan-three-stopped.txt")
        self.assertEqual(
            sorted(alerts),
            sorted(f"fan:{name}:{kind}" for name in ("CPU_FAN2", "SYS_FAN1", "SYS_FAN2") for kind in ("rpm", "status")),
        )
        self.assertEqual(alerts["fan:CPU_FAN2:rpm"]["text"], "CPU_FAN2 stopped (0 RPM)")
        self.assertTrue(all(item["level"] == runtime.ALERT_PAGE for item in alerts.values()))

    def test_below_700_alerts_700_does_not(self):
        alerts = self.evaluate("sdr-fan-low-rpm.txt")
        self.assertEqual(alerts["fan:CPU_FAN2:rpm"]["text"], "CPU_FAN2 600 RPM (below 700)")
        self.assertIn("fan:CPU_FAN2:status", alerts)
        edge = ipmi.parse_fans("FAN1 | 41h | ok | 29.1 | 700 RPM\nFAN2 | 42h | ok | 29.2 | 699 RPM\n")
        self.assertEqual(list(ipmi.evaluate_fans(edge, IPMI_DEFINITION)), ["fan:FAN2:rpm"])

    def test_threshold_is_configurable(self):
        self.assertEqual(self.evaluate("sdr-fan-low-rpm.txt", min_rpm=500).keys(), {"fan:CPU_FAN2:status"})
        self.assertIn("fan:SYS_FAN3:rpm", self.evaluate("sdr-fan-ok.txt", min_rpm=3400))

    def test_status_not_ok_alerts_even_with_a_good_reading(self):
        sensors = ipmi.parse_fans("FAN1 | 41h | nc | 29.1 | 5000 RPM\n")
        alerts = ipmi.evaluate_fans(sensors, IPMI_DEFINITION)
        self.assertEqual(list(alerts), ["fan:FAN1:status"])
        self.assertIn("status nc", alerts["fan:FAN1:status"]["text"])

    def test_no_reading_is_an_alert_unless_ignored(self):
        alerts = self.evaluate("sdr-fan-no-reading.txt")
        self.assertEqual(list(alerts), ["fan:SYS_FAN2:status"])
        self.assertIn("No Reading", alerts["fan:SYS_FAN2:status"]["text"])
        self.assertEqual(self.evaluate("sdr-fan-no-reading.txt", ignore_sensors=["sys_fan2"]), {})

    def test_expected_sensor_missing(self):
        alerts = self.evaluate("sdr-fan-ok.txt", expected_sensors=["SYS_FAN4", "cpu_fan1"])
        self.assertEqual(list(alerts), ["fan:SYS_FAN4:missing"])

    def test_non_rpm_sensor_is_judged_on_status_only(self):
        sensors = ipmi.parse_fans("Fan Redundancy | 50h | ok | 29.9 | Fully Redundant\n")
        self.assertEqual(ipmi.evaluate_fans(sensors, IPMI_DEFINITION), {})


class IpmiValidateTests(unittest.TestCase):
    def test_packaged_definition_is_valid_and_disabled(self):
        self.assertEqual(ipmi.validate(IPMI_DEFINITION), [])
        self.assertIs(IPMI_DEFINITION["enabled"], False)
        self.assertEqual(IPMI_DEFINITION["interval_seconds"], 60)
        self.assertEqual(IPMI_DEFINITION["min_rpm"], 700)
        self.assertEqual(IPMI_DEFINITION["mode"], "observe")

    def test_bad_settings_are_reported(self):
        for change in ({"mode": "remediate"}, {"min_rpm": 0}, {"min_rpm": "x"}, {"sel_full_percent": 10},
                       {"command_timeout_seconds": 1}, {"ignore_sensors": "FAN1"}, {"expected_sensors": [3]},
                       {"check_sel": "yes"}, {"ipmitool_command": "ipmitool"}):
            self.assertTrue(ipmi.validate(dict(IPMI_DEFINITION, **change)), change)


# --------------------------------------------------------------------------
# disk_temperature: parsers, thresholds, hysteresis


class SmartctlParseTests(unittest.TestCase):
    def test_sas_with_trip_and_stable_id(self):
        info = dt.parse_smartctl(disk_fix("smartctl-sas-seagate.txt"))
        self.assertEqual((info["temperature"], info["trip"], info["kind"]), (44, 60, "scsi"))
        self.assertEqual(info["serial"], "ZL2FL80K0000C133AFHT")
        self.assertEqual(info["id"], "scsi-35000c500cbb9bca7")
        self.assertEqual(info["model"], "ST16000NM002G")
        self.assertFalse(info["standby"])

    def test_ata_uses_attribute_194_not_190_or_other_columns(self):
        info = dt.parse_smartctl(disk_fix("smartctl-ata-seagate.txt"))
        self.assertEqual((info["temperature"], info["trip"], info["kind"]), (37, None, "ata"))
        self.assertEqual((info["serial"], info["model"]), ("WSD4JDSX", "ST8000VN004-2M2101"))
        kingston = dt.parse_smartctl(disk_fix("smartctl-ata-kingston.txt"))
        self.assertEqual(kingston["temperature"], 39)
        self.assertEqual(kingston["serial"], "50026B7686B103A2")

    def test_ata_falls_back_to_190_and_ignores_implausible_194(self):
        original = disk_fix("smartctl-ata-seagate.txt")
        no_194 = original.replace(
            "194 Temperature_Celsius     0x0022   037   067   000    Old_age   Always       -       37 (0 14 0 0 0)", "")
        self.assertEqual(dt.parse_smartctl(no_194)["temperature"], 37)
        junk_194 = original.replace("-       37 (0 14 0 0 0)", "-       255")
        self.assertEqual(dt.parse_smartctl(junk_194)["temperature"], 37)
        junk_both = junk_194.replace("In_the_past 37 (Min/Max 36/67 #254)", "In_the_past 300")
        self.assertIsNone(dt.parse_smartctl(junk_both)["temperature"])

    def test_nvme_uses_composite_not_the_hotter_sensor_lines(self):
        info = dt.parse_smartctl(disk_fix("smartctl-nvme.txt"))
        self.assertEqual((info["temperature"], info["kind"], info["serial"]), (39, "nvme", "215036445304"))

    def test_standby_and_unreadable_output(self):
        info = dt.parse_smartctl(disk_fix("smartctl-standby.txt"))
        self.assertTrue(info["standby"])
        self.assertIsNone(info["temperature"])
        self.assertTrue(dt.parse_smartctl("Device is in SLEEP mode, exit(2)")["standby"])
        self.assertIsNone(dt.parse_smartctl("Smartctl open device: /dev/sdz failed: Permission denied")["temperature"])
        self.assertIsNone(dt.parse_smartctl("")["temperature"])

    def test_scan(self):
        self.assertEqual(dt.parse_scan(disk_fix("smartctl-scan.txt")),
                         [("/dev/sda", "scsi"), ("/dev/sdb", "scsi"), ("/dev/sdc", "scsi"),
                          ("/dev/sdd", "scsi"), ("/dev/nvme0", "nvme")])
        self.assertEqual(dt.parse_scan("# nothing\n"), [])
        self.assertEqual(dt.parse_scan("/dev/sda\n"), [("/dev/sda", None)])


class ThresholdTests(unittest.TestCase):
    def level(self, temperature, trip=None, prior=0, **config):
        return dt.level_for(temperature, trip, dict(DISK_DEFINITION, **config), prior)

    def test_defaults(self):
        self.assertEqual([self.level(t) for t in (49, 50, 54, 55, 57, 58, 70)], [0, 1, 1, 2, 2, 3, 3])

    def test_archive_disk_scenario_55_to_57_against_a_60_trip_is_a_page(self):
        self.assertEqual([self.level(t, 60) for t in (55, 56, 57)], [2, 2, 2])
        self.assertEqual(self.level(58, 60), 3)

    def test_trip_proximity_wins_when_it_comes_first(self):
        self.assertEqual(self.level(53, 55), 3)    # urgent at trip - 2
        self.assertEqual(self.level(52, 55), 1)
        self.assertEqual(self.level(56, 100), 2)   # high trip never delays the fixed limit
        self.assertEqual(self.level(58, 100), 3)
        self.assertEqual(dt.thresholds(55, DISK_DEFINITION), (50.0, 55.0, 53.0))
        self.assertEqual(dt.thresholds(None, DISK_DEFINITION), (50.0, 55.0, 58.0))
        self.assertEqual(self.level(57, 60, trip_margin_celsius=3), 3)
        self.assertEqual(self.level(56, 60, trip_margin_celsius=3), 2)

    def test_hysteresis_holds_a_level_until_two_degrees_below(self):
        self.assertEqual(self.level(53, prior=2), 2)
        self.assertEqual(self.level(52, prior=2), 1)
        self.assertEqual(self.level(48, prior=1), 1)
        self.assertEqual(self.level(47, prior=1), 0)
        self.assertEqual(self.level(56, prior=3), 3)
        self.assertEqual(self.level(55, prior=3), 2)
        self.assertEqual(self.level(53, prior=0), 1)
        self.assertEqual(self.level(53, prior=2, clear_hysteresis_celsius=0), 1)

    def test_thresholds_are_configurable(self):
        self.assertEqual([self.level(t, warn_celsius=40, page_celsius=45, urgent_celsius=50) for t in (39, 40, 45, 50)],
                         [0, 1, 2, 3])


class DiskValidateTests(unittest.TestCase):
    def test_packaged_definition_is_valid_and_disabled(self):
        self.assertEqual(dt.validate(DISK_DEFINITION), [])
        self.assertIs(DISK_DEFINITION["enabled"], False)
        self.assertEqual(DISK_DEFINITION["interval_seconds"], 600)
        self.assertEqual((DISK_DEFINITION["warn_celsius"], DISK_DEFINITION["page_celsius"],
                          DISK_DEFINITION["urgent_celsius"], DISK_DEFINITION["trip_margin_celsius"]), (50, 55, 58, 2))
        self.assertEqual(DISK_DEFINITION["mode"], "observe")

    def test_bad_settings_are_reported(self):
        for change in ({"mode": "remediate"}, {"warn_celsius": 56}, {"page_celsius": 60}, {"urgent_celsius": 120},
                       {"trip_margin_celsius": 50}, {"clear_hysteresis_celsius": -1}, {"command_timeout_seconds": 1},
                       {"devices": ["sda"]}, {"devices": "x"}, {"exclude_devices": [1]}, {"smartctl_command": "smartctl"},
                       {"warn_celsius": "hot"}, {"device_types": {"/dev/sda": "auto"}},
                       {"device_types": {"/dev/sda": "sat,auto"}}, {"device_types": {"sda": "sat"}}):
            self.assertTrue(dt.validate(dict(DISK_DEFINITION, **change)), change)


# --------------------------------------------------------------------------
# end to end through the real runner, with fake commands

FAKE_IPMITOOL = """#!/bin/sh
echo "$*" >> "{dir}/ipmitool.calls"
if [ -f "{dir}/ipmi.fail" ]; then cat "{dir}/ipmi.fail" >&2; exit 1; fi
case "$1" in
  sdr) cat "{dir}/sdr.txt" ;;
  chassis) cat "{dir}/chassis.txt" ;;
  sel) cat "{dir}/sel.txt" ;;
  *) echo "unexpected: $*" >&2; exit 3 ;;
esac
"""
FAKE_SMARTCTL = """#!/bin/sh
echo "$*" >> "{dir}/smartctl.calls"
if [ "$1" = "--scan" ]; then cat "{dir}/scan.txt"; exit 0; fi
for last; do dev=$last; done
name=$(basename "$dev")
if [ -f "{dir}/dev/$name.txt" ]; then
  cat "{dir}/dev/$name.txt"
  [ -f "{dir}/dev/$name.rc" ] && exit $(cat "{dir}/dev/$name.rc")
  exit 0
fi
echo "Smartctl open device: $dev failed: No such device" >&2
exit 2
"""
FAKE_MAIL = """#!/bin/sh
{{ echo "=== $*"; cat; }} >> "{dir}/mail.log"
"""
ADMIN = "admin@example.invalid"
PAGER = "pager@example.invalid"


class RunnerBase(unittest.TestCase):
    definition_file = ""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        (self.dir / "dev").mkdir()
        for name, body in (("ipmitool", FAKE_IPMITOOL), ("smartctl", FAKE_SMARTCTL), ("mail", FAKE_MAIL)):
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
                "admin_recipients": [ADMIN],
                "emergency_recipients": [PAGER],
            },
        }
        os.makedirs(self.config["state_dir"])
        self.definition = json.loads((ROOT / "config/watchdog.d" / self.definition_file).read_text())
        self.definition["enabled"] = True

    def tearDown(self):
        self.tmp.cleanup()

    def put(self, name, text):
        (self.dir / name).write_text(text)

    def run_once(self, notify=True):
        return watchdog.run_watchdog(self.config, self.definition, force=True, notify=notify)

    def mails(self):
        path = self.dir / "mail.log"
        return [block for block in path.read_text().split("=== ") if block] if path.exists() else []

    def admin_mails(self):
        return [m for m in self.mails() if m.splitlines()[0].endswith(ADMIN)]

    def sms(self):
        return [m for m in self.mails() if m.splitlines()[0].endswith(PAGER)]

    def calls(self, name):
        path = self.dir / name
        return path.read_text().splitlines() if path.exists() else []


class IpmiRunnerTests(RunnerBase):
    definition_file = "50-ipmi_sensors.json"

    def setUp(self):
        super().setUp()
        self.definition["ipmitool_command"] = str(self.dir / "ipmitool")
        self.set(fans="sdr-fan-ok.txt", chassis="chassis-ok.txt", sel="sel-info-clear.txt")

    def set(self, fans=None, chassis=None, sel=None):
        for name, fixture, value in (("sdr.txt", "fans", fans), ("chassis.txt", "chassis", chassis), ("sel.txt", "sel", sel)):
            if value:
                self.put(name, ipmi_fix(value))

    def test_ships_disabled_and_a_disabled_module_runs_nothing(self):
        definition = json.loads((ROOT / "config/watchdog.d/50-ipmi_sensors.json").read_text())
        definition["ipmitool_command"] = str(self.dir / "ipmitool")
        state = watchdog.run_watchdog(self.config, definition, force=True, notify=True)
        self.assertEqual(state["status"], "disabled")
        self.assertEqual(self.calls("ipmitool.calls"), [])
        self.assertEqual(self.mails(), [])

    def test_healthy_run_is_silent_and_read_only(self):
        state = self.run_once()
        self.assertEqual(state["status"], "healthy", state["summary"])
        self.assertEqual(state["summary"], "5/5 fans ok, slowest 3300 RPM")
        self.assertEqual(self.mails(), [])
        # only read commands ever reach the BMC
        self.assertEqual(self.calls("ipmitool.calls"), ["sdr type Fan", "chassis status", "sel info"])

    def test_fan_failure_pages_once_then_recovers_with_one_sms(self):
        self.set(fans="sdr-fan-three-stopped.txt")
        state = self.run_once()
        self.assertEqual(state["status"], "critical")
        self.assertIn("CPU_FAN2 stopped (0 RPM)", state["summary"])
        self.assertEqual((len(self.admin_mails()), len(self.sms())), (1, 1))
        self.assertTrue(self.sms()[0].startswith("-s [nidhoggur.test] WATCHDOG CRITICAL pager@example.invalid"))
        self.assertIn("SYS_FAN1 stopped (0 RPM)", self.sms()[0])
        for _ in range(3):  # still failing: no repeats
            self.run_once()
        self.assertEqual((len(self.admin_mails()), len(self.sms())), (1, 1))
        self.set(fans="sdr-fan-ok.txt")
        state = self.run_once()
        self.assertEqual(state["status"], "healthy")
        self.assertEqual(len(self.admin_mails()), 2)
        self.assertIn("watchdog healthy", self.admin_mails()[1])
        self.assertEqual(len(self.sms()), 2)
        self.assertTrue(self.sms()[1].startswith("-s [nidhoggur.test] WATCHDOG RECOVERED pager@example.invalid"))
        self.assertFalse(state["emergency_paged"])
        self.run_once()
        self.assertEqual((len(self.admin_mails()), len(self.sms())), (2, 2))

    def test_a_further_fan_failing_while_already_critical_is_announced(self):
        self.set(fans="sdr-fan-no-reading.txt")
        self.run_once()
        self.assertEqual((len(self.admin_mails()), len(self.sms())), (1, 1))
        self.set(fans="sdr-fan-three-stopped.txt")
        state = self.run_once()
        self.assertEqual(state["event"], "alert-update")
        self.assertEqual((len(self.admin_mails()), len(self.sms())), (2, 2))
        self.assertIn("CPU_FAN2 stopped", self.sms()[1])

    def test_ipmi_access_loss_keeps_the_page_open_until_a_fresh_reading(self):
        self.set(fans="sdr-fan-three-stopped.txt")
        self.run_once()
        self.put("ipmi.fail", "Permission denied\n")
        for _ in range(2):
            state = self.run_once()
            self.assertFalse(state["emergency_clear"])
            self.assertTrue(state["emergency_paged"])
            self.assertEqual(len(self.sms()), 1)
        (self.dir / "ipmi.fail").unlink()
        self.assertEqual(self.run_once()["status"], "critical")
        self.assertEqual(len(self.sms()), 1)
        self.set(fans="sdr-fan-ok.txt")
        self.assertEqual(self.run_once()["status"], "healthy")
        self.assertEqual(len(self.sms()), 2)
        self.assertIn("WATCHDOG RECOVERED", self.sms()[1])

    def test_unknown_chassis_flag_keeps_the_page_open(self):
        self.set(chassis="chassis-cooling-fault.txt")
        self.run_once()
        self.put("chassis.txt", "Cooling/Fan Fault : unknown\n")
        self.assertFalse(self.run_once()["emergency_clear"])
        self.assertEqual(len(self.sms()), 1)
        self.set(chassis="chassis-ok.txt")
        self.assertTrue(self.run_once()["emergency_clear"])
        self.assertEqual(len(self.sms()), 2)

    def test_pulled_fan_lead_reads_no_reading_and_pages(self):
        self.set(fans="sdr-fan-no-reading.txt")
        state = self.run_once()
        self.assertEqual(state["status"], "critical")
        self.assertIn("SYS_FAN2 sensor status ns (No Reading)", state["summary"])
        self.assertEqual(len(self.sms()), 1)

    def test_chassis_cooling_fault_alone_pages(self):
        self.set(chassis="chassis-cooling-fault.txt")
        state = self.run_once()
        self.assertEqual(state["status"], "critical")
        self.assertEqual(state["summary"], "chassis Cooling/Fan Fault is set")
        self.assertEqual((len(self.admin_mails()), len(self.sms())), (1, 1))

    def test_full_sel_sends_one_email_and_no_sms_and_is_never_repeated(self):
        self.set(sel="sel-info-full.txt")
        state = self.run_once()
        self.assertEqual(state["status"], "warning")
        self.assertEqual((len(self.admin_mails()), len(self.sms())), (1, 0))
        self.assertIn("System Event Log is full", self.admin_mails()[0])
        for _ in range(5):
            self.run_once()
        self.assertEqual(len(self.mails()), 1)

    def test_fan_failure_during_a_full_sel_still_alerts(self):
        self.set(sel="sel-info-full.txt")
        self.run_once()
        self.set(fans="sdr-fan-three-stopped.txt")
        state = self.run_once()
        self.assertEqual(state["status"], "critical")
        self.assertEqual((len(self.admin_mails()), len(self.sms())), (2, 1))
        self.assertIn("CPU_FAN2 stopped", self.sms()[0])

    def test_clearing_the_sel_ends_the_warning_without_an_sms(self):
        self.set(sel="sel-info-full.txt")
        self.run_once()
        self.set(sel="sel-info-clear.txt")
        state = self.run_once()
        self.assertEqual(state["status"], "healthy")
        self.assertEqual((len(self.admin_mails()), len(self.sms())), (2, 0))

    def test_sel_check_can_be_turned_off(self):
        self.definition["check_sel"] = False
        self.set(sel="sel-info-full.txt")
        self.assertEqual(self.run_once()["status"], "healthy")
        self.assertNotIn("sel info", self.calls("ipmitool.calls"))

    def test_missing_ipmitool_degrades_to_one_email_not_an_error(self):
        self.definition["ipmitool_command"] = str(self.dir / "does-not-exist")
        state = self.run_once()
        self.assertEqual(state["status"], "warning")
        self.assertIn("NOT being watched", state["summary"])
        self.assertEqual((len(self.admin_mails()), len(self.sms())), (1, 0))
        self.run_once()
        self.assertEqual(len(self.mails()), 1)

    def test_unreadable_bmc_device_is_one_email_level_alert(self):
        self.put("ipmi.fail", "Could not open device at /dev/ipmi0 or /dev/ipmi/0 or /dev/ipmidev/0: Permission denied\n")
        state = self.run_once()
        self.assertEqual(state["status"], "warning")
        self.assertIn("access", state["summary"])
        self.assertEqual((len(self.admin_mails()), len(self.sms())), (1, 0))
        self.assertEqual(self.calls("ipmitool.calls"), ["sdr type Fan"])  # no point trying the rest
        os.unlink(self.dir / "ipmi.fail")
        self.assertEqual(self.run_once()["status"], "healthy")

    def test_a_failing_single_command_is_an_email_level_alert(self):
        self.put("sel.txt", "")
        (self.dir / "ipmitool").write_text(FAKE_IPMITOOL.replace(
            "  sel) cat", "  sel) echo 'Get SEL Info command failed' >&2; exit 1; cat").format(dir=self.dir))
        state = self.run_once()
        self.assertEqual(state["status"], "warning")
        self.assertIn("ipmitool sel failed", state["summary"])
        self.assertEqual(len(self.sms()), 0)

    def test_empty_fan_list_is_reported(self):
        self.put("sdr.txt", "")
        state = self.run_once()
        self.assertEqual(state["status"], "warning")
        self.assertIn("no fan sensors", state["summary"])

    def test_failed_delivery_is_retried_on_the_next_run(self):
        (self.dir / "mail").write_text("#!/bin/sh\ncat >/dev/null; exit 1\n")
        self.set(fans="sdr-fan-three-stopped.txt")
        state = self.run_once()
        self.assertTrue(state["notification_delivery_failed"])
        self.assertFalse(state["emergency_paged"])
        (self.dir / "mail").write_text(FAKE_MAIL.format(dir=self.dir))
        state = self.run_once()
        self.assertEqual((len(self.admin_mails()), len(self.sms())), (1, 1))
        self.assertTrue(state["emergency_paged"])
        self.run_once()
        self.assertEqual((len(self.admin_mails()), len(self.sms())), (1, 1))

    def test_state_file_carries_the_announced_map_only_as_runtime(self):
        self.set(fans="sdr-fan-no-reading.txt")
        state = self.run_once()
        self.assertEqual(state["runtime"], {"announced": {"fan:SYS_FAN2:status": 2}})
        saved = json.loads(watchdog.state_path(self.config, "ipmi_sensors").read_text())
        self.assertEqual(saved["runtime"], state["runtime"])
        self.assertNotIn("announced", saved["public_details"])


class DiskRunnerTests(RunnerBase):
    definition_file = "60-disk_temperature.json"

    def setUp(self):
        super().setUp()
        self.definition["smartctl_command"] = str(self.dir / "smartctl")
        self.definition["device_types"] = {"/dev/sdc": "scsi", "/dev/sdd": "sat", "/dev/sde": "sat"}
        self.put("scan.txt", "/dev/sdc -d scsi # /dev/sdc, SCSI device\n/dev/sdd -d scsi # /dev/sdd, SCSI device\n"
                              "/dev/sde -d scsi # /dev/sde, SCSI device\n/dev/nvme0 -d nvme # /dev/nvme0, NVMe device\n")
        self.disk("sdc", sas(44))
        self.disk("sdd", disk_fix("smartctl-ata-seagate.txt"))
        self.disk("sde", disk_fix("smartctl-standby.txt"), rc=2)
        self.disk("nvme0", disk_fix("smartctl-nvme.txt"))

    def disk(self, name, text, rc=0):
        (self.dir / "dev" / f"{name}.txt").write_text(text)
        (self.dir / "dev" / f"{name}.rc").write_text(str(rc))

    def sdc(self, temperature, trip=60):
        self.disk("sdc", sas(temperature, trip))
        return self.run_once()

    def test_ships_disabled(self):
        definition = json.loads((ROOT / "config/watchdog.d/60-disk_temperature.json").read_text())
        state = watchdog.run_watchdog(self.config, definition, force=True, notify=True)
        self.assertEqual(state["status"], "disabled")
        self.assertEqual(self.calls("smartctl.calls"), [])

    def test_cool_disks_are_silent_and_the_sleeping_one_is_never_woken(self):
        state = self.run_once()
        self.assertEqual(state["status"], "healthy", state["summary"])
        self.assertEqual(state["summary"], "3 disk(s) checked, hottest sdc[ZL2FL80K] 44C, 1 in standby")
        self.assertEqual(state["details"]["standby"], ["/dev/sde"])
        self.assertEqual(state["metrics"]["checked"], 3)
        self.assertEqual(self.mails(), [])
        calls = self.calls("smartctl.calls")
        self.assertEqual(calls[0], "--scan")
        self.assertEqual(calls[1:], [
            "-i -A -d scsi -n standby /dev/sdc",
            "-i -A -d sat -n standby,2,5 /dev/sdd",
            "-i -A -d sat -n standby,2,5 /dev/sde",
            "-i -A -d nvme /dev/nvme0",
        ])

    def test_nvme_is_passed_its_device_type(self):
        self.run_once()
        self.assertIn("-i -A -d nvme /dev/nvme0", self.calls("smartctl.calls"))

    def test_ambiguous_or_missing_device_types_skip_reads(self):
        self.definition["device_types"] = {}
        state = self.run_once()
        self.assertEqual(state["status"], "warning")
        self.assertEqual(state["details"]["unknown_type"], ["/dev/sdc", "/dev/sdd", "/dev/sde"])
        self.assertEqual(self.calls("smartctl.calls"), ["--scan", "-i -A -d nvme /dev/nvme0"])
        self.definition["devices"] = ["/dev/sdc"]
        self.run_once()
        self.assertEqual(len(self.calls("smartctl.calls")), 2)

    def test_unsupported_ata_power_check_never_retries_without_the_guard(self):
        self.definition["devices"] = ["/dev/sdd"]
        self.disk("sdd", "CHECK POWER MODE not implemented, exit(5)\n", rc=5)
        state = self.run_once()
        self.assertEqual(state["status"], "warning")
        self.assertEqual(state["metrics"]["checked"], 0)
        self.assertEqual(self.calls("smartctl.calls"), ["-i -A -d sat -n standby,2,5 /dev/sdd"])

    def test_email_at_50_only(self):
        state = self.sdc(50)
        self.assertEqual(state["status"], "warning")
        self.assertEqual((len(self.admin_mails()), len(self.sms())), (1, 0))
        self.assertIn("sdc[ZL2FL80K] 50C (trip 60C)", self.admin_mails()[0])
        self.assertIn("watchdog warning", self.admin_mails()[0])

    def test_email_and_sms_at_55(self):
        state = self.sdc(55)
        self.assertEqual(state["status"], "critical")
        self.assertEqual(state["severity"], "critical")
        self.assertEqual((len(self.admin_mails()), len(self.sms())), (1, 1))
        self.assertTrue(self.sms()[0].startswith("-s [nidhoggur.test] WATCHDOG CRITICAL pager@example.invalid"))
        self.assertIn("sdc[ZL2FL80K] 55C (trip 60C)", self.sms()[0])
        self.assertNotIn("URGENT", self.sms()[0])

    def test_urgent_at_58_and_within_two_of_a_lower_trip(self):
        state = self.sdc(58)
        self.assertEqual(state["severity"], "urgent")
        self.assertTrue(state["summary"].startswith("URGENT: "))
        self.assertIn("URGENT: sdc", self.sms()[0])
        self.tearDown()
        self.setUp()  # fresh state: a 55 C trip drive at 53 C is urgent although it is below 55
        state = self.sdc(53, trip=55)
        self.assertEqual(state["severity"], "urgent")

    def test_the_archive_disk_scenario_alerts_once_for_55_to_57(self):
        for temperature in (55, 56, 57, 56, 57):
            self.sdc(temperature)
        self.assertEqual((len(self.admin_mails()), len(self.sms())), (1, 1))

    def test_escalation_re_alerts_once_per_level(self):
        for temperature in (52, 52, 56, 56, 59, 59):
            self.sdc(temperature)
        self.assertEqual(len(self.admin_mails()), 3)   # email, page, urgent
        self.assertEqual(len(self.sms()), 2)           # page, urgent
        self.assertIn("URGENT", self.sms()[1])

    def test_a_second_disk_crossing_while_the_first_is_alerting_is_announced(self):
        self.sdc(56)
        self.disk("sdd", disk_fix("smartctl-ata-seagate.txt").replace("-       37 (0 14 0 0 0)", "-       55"))
        state = self.run_once()
        self.assertEqual(state["event"], "alert-update")
        self.assertEqual((len(self.admin_mails()), len(self.sms())), (2, 2))
        self.assertIn("sdd[WSD4JDSX] 55C", self.sms()[1])

    def test_flapping_around_the_page_threshold_does_not_page_repeatedly(self):
        for temperature in (56, 54, 56, 53, 55):
            self.sdc(temperature)
        self.assertEqual(len(self.sms()), 1)

    def test_recovery_sms_when_the_page_level_clears_even_if_a_warning_remains(self):
        self.sdc(56)
        state = self.sdc(51)  # below page level minus hysteresis, still >= 50
        self.assertEqual(state["status"], "warning")
        self.assertEqual(len(self.sms()), 2)
        self.assertTrue(self.sms()[1].startswith("-s [nidhoggur.test] WATCHDOG RECOVERED pager@example.invalid"))
        self.assertEqual(len(self.admin_mails()), 1)  # a drop is not an email
        state = self.sdc(40)
        self.assertEqual(state["status"], "healthy")
        self.assertEqual(len(self.sms()), 2)          # exactly one recovery SMS
        self.assertEqual(len(self.admin_mails()), 2)  # plus the admin recovery report
        self.assertIn("watchdog healthy", self.admin_mails()[1])
        self.sdc(40)
        self.assertEqual((len(self.admin_mails()), len(self.sms())), (2, 2))

    def test_a_cleared_page_can_page_again(self):
        for temperature in (56, 51, 56):
            self.sdc(temperature)
        self.assertEqual(len(self.sms()), 3)   # page, recovered, page

    def test_a_sleeping_disk_needs_a_fresh_reading_to_clear_its_alert(self):
        self.sdc(56)
        self.disk("sdc", disk_fix("smartctl-standby.txt"), rc=2)
        for _ in range(2):
            state = self.run_once()
            self.assertFalse(state["emergency_clear"])
            self.assertTrue(state["emergency_paged"])
            self.assertEqual(len(self.sms()), 1)
        self.assertEqual(self.sdc(44)["status"], "healthy")
        self.assertEqual(len(self.sms()), 2)

    def test_failed_scan_or_disappeared_disk_cannot_clear_the_page(self):
        self.sdc(56)
        command = self.definition["smartctl_command"]
        self.definition["smartctl_command"] = str(self.dir / "does-not-exist")
        self.assertFalse(self.run_once()["emergency_clear"])
        self.definition["smartctl_command"] = command
        scan = (self.dir / "scan.txt").read_text()
        self.put("scan.txt", scan.split("\n", 1)[1])
        self.assertFalse(self.run_once()["emergency_clear"])
        self.assertEqual(len(self.sms()), 1)
        self.put("scan.txt", scan)
        self.assertTrue(self.sdc(44)["emergency_clear"])
        self.assertEqual(len(self.sms()), 2)

    def test_an_unreadable_disk_that_was_alerting_stays_alerting_without_repeats(self):
        self.sdc(56)
        (self.dir / "dev" / "sdc.txt").unlink()
        state = self.run_once()
        self.assertEqual(state["status"], "critical")
        self.assertIn("sdc unreadable (was alerting)", state["summary"])
        self.assertEqual((len(self.admin_mails()), len(self.sms())), (1, 1))
        self.assertEqual(state["details"]["unreadable"][0]["device"], "/dev/sdc")

    def test_one_unreadable_disk_is_a_detail_not_an_alert(self):
        (self.dir / "dev" / "sdc.txt").unlink()
        state = self.run_once()
        self.assertEqual(state["status"], "healthy")
        self.assertEqual(len(state["details"]["unreadable"]), 1)
        self.assertEqual(self.mails(), [])

    def test_no_readable_disk_at_all_is_one_email_level_alert(self):
        for name in ("sdc", "sdd", "nvme0"):
            self.disk(name, "Smartctl open device: /dev/x failed: Permission denied\n", rc=2)
        self.disk("sde", "Smartctl open device: /dev/x failed: Permission denied\n", rc=2)
        state = self.run_once()
        self.assertEqual(state["status"], "warning")
        self.assertIn("no disk temperature could be read", state["summary"])
        self.assertEqual((len(self.admin_mails()), len(self.sms())), (1, 0))
        self.run_once()
        self.assertEqual(len(self.mails()), 1)

    def test_all_disks_asleep_is_healthy(self):
        for name in ("sdc", "sdd", "sde", "nvme0"):
            self.disk(name, disk_fix("smartctl-standby.txt"), rc=2)
        state = self.run_once()
        self.assertEqual(state["status"], "healthy")
        self.assertEqual(state["metrics"]["standby"], 4)

    def test_missing_smartctl_is_one_email_not_an_error(self):
        self.definition["smartctl_command"] = str(self.dir / "does-not-exist")
        state = self.run_once()
        self.assertEqual(state["status"], "warning")
        self.assertIn("NOT watched", state["summary"])
        self.assertIn("missing", state["summary"])
        self.assertEqual((len(self.admin_mails()), len(self.sms())), (1, 0))
        self.run_once()
        self.assertEqual(len(self.mails()), 1)

    def test_explicit_devices_and_excludes(self):
        self.definition["devices"] = ["/dev/sdc", "/dev/sdd"]
        self.definition["exclude_devices"] = ["sdd"]
        self.run_once()
        self.assertEqual(self.calls("smartctl.calls"), ["-i -A -d scsi -n standby /dev/sdc"])
        self.definition["devices"] = []
        self.definition["exclude_devices"] = ["nvme", "sde"]
        (self.dir / "smartctl.calls").unlink()
        self.run_once()
        self.assertEqual(len(self.calls("smartctl.calls")), 3)

    def test_thresholds_from_config_are_used(self):
        self.definition.update(warn_celsius=40, page_celsius=45, urgent_celsius=50)
        state = self.sdc(46)
        self.assertEqual(state["status"], "critical")

    def test_failed_delivery_is_retried(self):
        (self.dir / "mail").write_text("#!/bin/sh\ncat >/dev/null; exit 1\n")
        state = self.sdc(56)
        self.assertTrue(state["notification_delivery_failed"])
        (self.dir / "mail").write_text(FAKE_MAIL.format(dir=self.dir))
        self.sdc(56)
        self.assertEqual((len(self.admin_mails()), len(self.sms())), (1, 1))
        self.sdc(56)
        self.assertEqual((len(self.admin_mails()), len(self.sms())), (1, 1))

    def test_details_list_every_disk_for_the_email_body(self):
        state = self.sdc(56)
        disks = state["details"]["disks"]
        self.assertEqual(sorted(disks), ["/dev/nvme0", "/dev/sdc", "/dev/sdd"])
        self.assertEqual(disks["/dev/sdc"]["id"], "scsi-35000c500cbb9bca7")
        self.assertEqual(disks["/dev/sdc"]["trip_celsius"], 60)
        self.assertIn("scsi-35000c500cbb9bca7", self.admin_mails()[0])

    def test_runner_changes_do_not_alter_modules_without_the_new_fields(self):
        # a result without event/emergency_clear behaves exactly as before
        previous = {"status": "critical", "emergency_paged": True, "consecutive_failures": 1}
        state = {"status": "warning", "consecutive_failures": 2, "notify_admin": False, "notify_emergency": False}
        watchdog.send_state_notifications(self.config, previous, state)
        self.assertNotIn("emergency_recovery", state.get("notification_deliveries", {}))
        self.assertTrue(state["emergency_paged"])


if __name__ == "__main__":
    unittest.main()

# EOF: tests/test_v0592_ipmi_disk_temp_watchdogs.py
