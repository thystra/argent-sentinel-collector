#!/usr/bin/env python3
# tests/test_v0585_envelope_sender.py
#
# Abuse-report envelope sender (0.5.8.5): the three abuse-report sendmail
# call sites (collector incident report, collector network report, hourly
# report batcher) pass "-f <abuse_reporting.from>" when from is a single
# valid addr-spec, and keep the legacy "sendmail -t -oi" argv when from is
# unset or invalid (invalid also logs a warning). sendmail is stubbed;
# nothing is delivered.
# EOF

from __future__ import annotations

import datetime as dt
import importlib.util
import inspect
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


collector_module = load("argent_collector_v0585", ROOT / "src/collector.py")
import sys  # noqa: E402

sys.path.insert(0, str(ROOT / "src"))
report_batcher = load("argent_report_batcher_v0585", ROOT / "src/report_batcher.py")
review_digest = load("argent_review_digest_v0585", ROOT / "src/review_digest.py")

UTC = dt.timezone.utc
FIXED_NOW = dt.datetime(2026, 12, 15, 16, 0, 0, tzinfo=UTC)
SENDMAIL = "/usr/sbin/sendmail"
LEGACY = [SENDMAIL, "-t", "-oi"]
FROM = "abusemail@argentwolf.org"
WITH_FROM = [SENDMAIL, "-f", FROM, "-t", "-oi"]
UNSET = object()


class CompletedSendmail:
    returncode = 0
    stdout = b""
    stderr = b""


class HelperTests(unittest.TestCase):
    def test_valid_from_adds_dash_f(self) -> None:
        for value in (FROM, "a.b+c@example.net", "abuse_reports-1@mail.example.co.uk"):
            with self.subTest(value=value):
                self.assertEqual(
                    [SENDMAIL, "-f", value, "-t", "-oi"],
                    collector_module.sendmail_argv(SENDMAIL, value),
                )

    def test_unset_from_keeps_legacy_argv_without_warning(self) -> None:
        with self.assertNoLogs(collector_module.LOG, level="WARNING"):
            self.assertEqual(LEGACY, collector_module.sendmail_argv(SENDMAIL, None))

    def test_invalid_from_keeps_legacy_argv_and_warns(self) -> None:
        invalid = [
            "",
            "   ",
            "abuse mail@argentwolf.org",
            "abusemail@argentwolf.org\n",
            "abusemail@argentwolf.org\r\nBcc: x@example.net",
            "abusemail@argentwolf.org\x00",
            "abusemail@argentwolf.org\t",
            "Abuse <abusemail@argentwolf.org>",
            "abusemail@argentwolf.org,other@example.net",
            "abusemail@localhost",
            "abusemail",
            ".abuse@argentwolf.org",
            "abuse..mail@argentwolf.org",
            "abusemail@-argentwolf.org",
            "abusé@argentwolf.org",
            "a" * 250 + "@argentwolf.org",
        ]
        for value in invalid:
            with self.subTest(value=value):
                with self.assertLogs(collector_module.LOG, level="WARNING") as logs:
                    self.assertEqual(LEGACY, collector_module.sendmail_argv(SENDMAIL, value))
                self.assertIn("abuse_reporting.from", logs.output[0])

    def test_batcher_uses_shared_helper(self) -> None:
        self.assertIs(sys.modules[report_batcher.Collector.__module__].sendmail_argv, report_batcher.sendmail_argv)
        self.assertEqual(
            inspect.getsource(collector_module.sendmail_argv),
            inspect.getsource(report_batcher.sendmail_argv),
        )


class CallSiteTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.original_utc_now = collector_module.utc_now
        collector_module.utc_now = lambda: FIXED_NOW
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.root = root
        self.config = collector_module.deep_merge(
            collector_module.DEFAULTS,
            {
                "state_db": str(root / "state.sqlite3"),
                "lock_file": str(root / "collector.lock"),
                "incoming_globs": [str(root / "incoming/*.json")],
                "processing_dir": str(root / "processing"),
                "archive_dir": str(root / "archive"),
                "rejected_dir": str(root / "rejected"),
                "abuse_reporting": {
                    "enabled": True,
                    "test_mode": True,
                    "from": FROM,
                    "admin_copy": FROM,
                    "recipient_override": "reports@example.net",
                    "recipient_cooldown_minutes": 0,
                },
            },
        )
        self.collector = collector_module.Collector(self.config)

    def tearDown(self) -> None:
        self.collector.close()
        self.temp.cleanup()
        collector_module.utc_now = self.original_utc_now

    def set_from(self, value) -> None:
        if value is UNSET:
            self.config["abuse_reporting"]["from"] = None
        else:
            self.config["abuse_reporting"]["from"] = value

    def add_incident(self, source_ip: str) -> str:
        incident_uuid = str(uuid.uuid4())
        epoch = int(FIXED_NOW.timestamp()) - 10
        now_text = collector_module.utc_text(FIXED_NOW)
        with self.collector.db.conn:
            self.collector.db.conn.execute(
                """INSERT INTO incidents
                (incident_uuid, source_ip, rule_id, first_seen_epoch, last_seen_epoch,
                 first_seen, last_seen, event_count, distinct_accounts, site_count,
                 network_cidr, decision_status, report_status, created_at, updated_at)
                VALUES (?, ?, 'nginx-hostile-web-probing', ?, ?, ?, ?, 3, 3, 1,
                        ?, 'refused', 'pending', ?, ?)""",
                (
                    incident_uuid,
                    source_ip,
                    epoch,
                    epoch,
                    collector_module.epoch_text(epoch),
                    collector_module.epoch_text(epoch),
                    collector_module.candidate_network(source_ip),
                    now_text,
                    now_text,
                ),
            )
        return incident_uuid

    enrichment = {
        "network_cidr": "203.0.113.0/24",
        "network_name": "controlled test",
        "asn": 64496,
        "asn_holder": "controlled test",
        "abuse_emails": ["abuse@example.net"],
        "network_class": "hosting",
    }

    # --- the three call sites -------------------------------------------------
    def incident_report(self):
        incident = self.collector.db.incident(self.add_incident("203.0.113.10"))
        self.collector.source_protection_status = lambda source_ip: ("unprotected", "test")
        return self.collector.send_abuse_report(incident, self.enrichment, ["reports@example.net"])

    def network_report(self):
        incident_uuid = self.add_incident("203.0.113.20")
        now_text = collector_module.utc_text(FIXED_NOW)
        with self.collector.db.conn:
            self.collector.db.conn.execute(
                """INSERT OR REPLACE INTO network_cases
                (network_cidr, status, hostile_ips, incident_count, event_count,
                 active_days, first_seen, last_seen, updated_at)
                VALUES ('203.0.113.0/24', 'blocked', 1, 1, 3, 1, ?, ?, ?)""",
                (now_text, now_text, now_text),
            )
            self.collector.db.conn.execute(
                "INSERT OR REPLACE INTO network_case_incidents (network_cidr, incident_uuid) VALUES ('203.0.113.0/24', ?)",
                (incident_uuid,),
            )
        self.collector.enrich = lambda source_ip: dict(self.enrichment)
        return self.collector.send_network_report("203.0.113.0/24")

    def batch_report(self):
        incident = self.collector.db.incident(self.add_incident("203.0.113.30"))
        candidate = {
            "incident": incident,
            "enrichment": dict(self.enrichment),
            "registered_cidr": "203.0.113.0/24",
        }
        with mock.patch.object(report_batcher, "_materialize_xarf", return_value=({}, [], [])):
            return report_batcher.send_batch(
                self.collector, "203.0.113.0/24", "web", ["reports@example.net"], [candidate]
            )

    def argv_for(self, call, value):
        self.set_from(value)
        with mock.patch.object(
            collector_module.subprocess, "run", return_value=CompletedSendmail()
        ) as sendmail, mock.patch.object(
            report_batcher.subprocess, "run", return_value=CompletedSendmail()
        ) as batch_sendmail:
            if value not in (UNSET, FROM) and value is not None:
                with self.assertLogs(collector_module.LOG, level="WARNING"):
                    result = call()
            else:
                result = call()
        self.assertEqual("sent", result[0], result)
        calls = sendmail.call_args_list + batch_sendmail.call_args_list
        self.assertEqual(1, len(calls))
        self.assertFalse(calls[0].kwargs.get("shell", False))
        return list(calls[0].args[0])


SITES = {
    "incident_report": CallSiteTestCase.incident_report,
    "network_report": CallSiteTestCase.network_report,
    "batch_report": CallSiteTestCase.batch_report,
}


def make_test(site, value, expected):
    def test(self) -> None:
        self.assertEqual(expected, self.argv_for(SITES[site].__get__(self), value))
    return test


for _site in SITES:
    setattr(CallSiteTestCase, f"test_{_site}_from_set", make_test(_site, FROM, WITH_FROM))
    setattr(CallSiteTestCase, f"test_{_site}_from_unset", make_test(_site, UNSET, LEGACY))
    setattr(CallSiteTestCase, f"test_{_site}_from_empty", make_test(_site, "", LEGACY))
    setattr(CallSiteTestCase, f"test_{_site}_from_spaces", make_test(_site, "abuse mail@argentwolf.org", LEGACY))
    setattr(CallSiteTestCase, f"test_{_site}_from_newline", make_test(_site, FROM + "\n", LEGACY))


class DigestTests(unittest.TestCase):
    """Daily review digest uses the same helper and semantics."""

    def argv_for(self, value, expect_warning):
        reporting = {"sendmail_path": SENDMAIL, "from": None if value is UNSET else value}
        config = {
            "daily_review": {"recipient": "postmaster@argentwolf.org"},
            "abuse_reporting": reporting,
        }
        with mock.patch.object(
            review_digest.subprocess, "run", return_value=CompletedSendmail()
        ) as sendmail:
            if expect_warning:
                with self.assertLogs(collector_module.LOG, level="WARNING"):
                    review_digest.send_digest(config, "digest body\n")
            else:
                review_digest.send_digest(config, "digest body\n")
        sendmail.assert_called_once()
        self.assertFalse(sendmail.call_args.kwargs.get("shell", False))
        return list(sendmail.call_args.args[0])

    def test_digest_from_valid(self) -> None:
        self.assertEqual(WITH_FROM, self.argv_for(FROM, False))

    def test_digest_from_null(self) -> None:
        self.assertEqual(LEGACY, self.argv_for(UNSET, False))

    def test_digest_from_invalid_empty(self) -> None:
        self.assertEqual(LEGACY, self.argv_for("", True))

    def test_digest_from_invalid_spaces(self) -> None:
        self.assertEqual(LEGACY, self.argv_for("abuse mail@argentwolf.org", True))

    def test_digest_from_invalid_newline(self) -> None:
        self.assertEqual(LEGACY, self.argv_for(FROM + "\n", True))

    def test_digest_uses_shared_helper(self) -> None:
        src = (ROOT / "src/review_digest.py").read_text()
        self.assertIn('collector.sendmail_argv(sendmail, reporting.get("from"))', src)
        self.assertNotIn('[sendmail, "-t", "-oi"]', src)


class SourceTests(unittest.TestCase):
    def test_all_three_call_sites_use_helper(self) -> None:
        collector_src = (ROOT / "src/collector.py").read_text()
        batcher_src = (ROOT / "src/report_batcher.py").read_text()
        self.assertEqual(2, collector_src.count('sendmail_argv(settings'))
        self.assertEqual(1, batcher_src.count('sendmail_argv(settings'))
        for src in (collector_src, batcher_src):
            self.assertNotIn('"sendmail_path"]), "-t", "-oi"', src)
            self.assertNotIn("'sendmail_path']), '-t', '-oi'", src)
        self.assertIn("sendmail_argv", inspect.getsource(report_batcher))


if __name__ == "__main__":
    unittest.main()
