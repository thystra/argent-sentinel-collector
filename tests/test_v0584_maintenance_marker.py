#!/usr/bin/env python3
# tests/test_v0584_maintenance_marker.py
#
# Shared maintenance-marker helper (0.5.8.4): zfs_replication parity, ignore
# reasons, the Dovecot 6 h cap, the argent-sentinel-maint CLI, and the
# Dovecot apt hook (VersionHelper v3 parser, created_by detection,
# clear-only-own-marker, never failing apt) plus its packaging.
# EOF

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import apt_dovecot_maint as hook  # noqa: E402
import watchdog_maintenance as wm  # noqa: E402
from watchdogs import dovecot  # noqa: E402
from watchdogs import zfs_replication as zr  # noqa: E402

H = 3600
NOW = 1_800_000_000

CONFIG_HEADER = """VERSION 3
APT::Architecture=amd64
APT::Build-Essential::=build-essential
APT::Install-Recommends=1
Dir=/
Dir::Cache::archives=archives/
DPkg::Pre-Install-Pkgs::=/usr/lib/argent-sentinel/apt-dovecot-maint pre || cat >/dev/null || true
DPkg::Tools::Options::/usr/lib/argent-sentinel/apt-dovecot-maint=
DPkg::Tools::Options::/usr/lib/argent-sentinel/apt-dovecot-maint::Version=3
Unattended-Upgrade::Allowed-Origins::=Ubuntu:resolute-security

"""
V = "1:2.3.21+dfsg1-3ubuntu2"
V2 = "1:2.3.21+dfsg1-3ubuntu2.1"
UPGRADE = CONFIG_HEADER + f"""dovecot-core {V} amd64 same < {V2} amd64 same /var/cache/apt/archives/dovecot-core_1%3a2.3.21+dfsg1-3ubuntu2.1_amd64.deb
dovecot-imapd {V} amd64 same < {V2} amd64 same /var/cache/apt/archives/dovecot-imapd_1%3a2.3.21+dfsg1-3ubuntu2.1_amd64.deb
libssl3t64 3.0.13-0ubuntu3.4 amd64 same < 3.0.13-0ubuntu3.5 amd64 same /var/cache/apt/archives/libssl3t64_3.0.13-0ubuntu3.5_amd64.deb
dovecot-core {V} amd64 same < {V2} amd64 same **CONFIGURE**
dovecot-imapd {V} amd64 same < {V2} amd64 same **CONFIGURE**
"""
INSTALL = CONFIG_HEADER + f"""dovecot-lmtpd - - none < {V2} amd64 same /var/cache/apt/archives/dovecot-lmtpd_1%3a2.3.21+dfsg1-3ubuntu2.1_amd64.deb
dovecot-lmtpd - - none < {V2} amd64 same **CONFIGURE**
"""
REMOVE = CONFIG_HEADER + f"""dovecot-sieve {V} amd64 same > - - none **REMOVE**
"""
REINSTALL = CONFIG_HEADER + f"""dovecot-core {V2} amd64 same = {V2} amd64 same /var/cache/apt/archives/dovecot-core_1%3a2.3.21+dfsg1-3ubuntu2.1_amd64.deb
dovecot-core {V2} amd64 same = {V2} amd64 same **CONFIGURE**
"""
UNRELATED = CONFIG_HEADER + """nginx 1.26.3-2ubuntu1 amd64 none < 1.26.3-2ubuntu1.1 amd64 none /var/cache/apt/archives/nginx_1.26.3-2ubuntu1.1_amd64.deb
libdovecot-dev-doc 1.0 all none < 1.1 all none /var/cache/apt/archives/libdovecot-dev-doc_1.1_all.deb
dovecot 1:2.3 all none < 1:2.4 all none /var/cache/apt/archives/dovecot_1%3a2.4_all.deb
nginx 1.26.3-2ubuntu1 amd64 none < 1.26.3-2ubuntu1.1 amd64 none **CONFIGURE**
"""


def marker(now=NOW, **over):
    data = {"reason": "dovecot upgrade", "created_by": "alan", "created_at": now - 60, "expires_at": now + H}
    data.update(over)
    return data


class SharedHelperParityTests(unittest.TestCase):
    def test_zfs_uses_the_shared_judge(self) -> None:
        self.assertIs(zr.assess_marker, wm.assess_marker)
        self.assertIs(zr._parse_time, wm.parse_time)

    def test_zfs_results_unchanged(self) -> None:
        samples = [marker(), marker(expires_at=NOW - 1), marker(expires_at=NOW + 40 * H), marker(reason=""),
                   marker(jobs=["HIWRITE"]), marker(jobs="HIWRITE"), marker(expires_at="soon"),
                   marker(created_at=None, expires_at="2027-01-15T08:00:00+00:00"), [1, 2]]
        for data in samples:
            for mode in (0o600, 0o664, None):
                result = zr.assess_marker(json.dumps(data), NOW, 12, mode)
                self.assertEqual(result, wm.assess_marker(json.dumps(data), NOW, 12, mode))
        self.assertEqual(zr.assess_marker(json.dumps(marker(expires_at=NOW + 10 * H)), NOW, 12, 0o600)["status"], "active")

    def test_zfs_load_marker_defaults_and_logger(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "m.json"
            path.write_text(json.dumps(marker(int(time.time()), expires_at=int(time.time()) + 11 * H)))
            path.chmod(0o600)
            self.assertEqual(zr.load_marker({"maintenance_marker_file": str(path)}, int(time.time()))["status"], "active")
            path.chmod(0o620)
            with self.assertLogs("argent_sentinel.watchdog.zfs_replication", "WARNING") as logs:
                zr.load_marker({"maintenance_marker_file": str(path)}, int(time.time()))
            self.assertIn("zfs_replication: maintenance marker", logs.output[0])
        self.assertEqual(zr.DEFAULT_MARKER, "/var/lib/argentwolf/zfs-syncoid/maintenance.json")
        self.assertEqual(zr.load_marker({"maintenance_marker_file": ""}, NOW), {"status": "absent"})


class IgnoreReasonTests(unittest.TestCase):
    def load(self, data, mode=0o644, max_hours=6):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "dovecot.json"
            path.write_text(data if isinstance(data, str) else json.dumps(data))
            path.chmod(mode)
            config = {"maintenance_marker_file": str(path), "maintenance_marker_max_hours": max_hours}
            return wm.load_marker(config, NOW, default_file="", default_max_hours=6,
                                  logger=dovecot.LOG, label="dovecot")

    def test_each_ignore_reason_is_logged(self) -> None:
        cases = {
            "expired": (marker(expires_at=NOW - 1), 0o644, "expired"),
            "invalid json": ("{not json", 0o644, "not valid JSON"),
            "missing field": (marker(created_by=""), 0o644, "created_by are required"),
            "no expiry": (marker(expires_at=None), 0o644, "expires_at is required"),
            "group writable": (marker(), 0o664, "group or world writable"),
            "world writable": (marker(), 0o646, "group or world writable"),
            "too long": (marker(expires_at=NOW + 6 * H + 60), 0o644, "more than 6 h"),
        }
        for label, (data, mode, problem) in cases.items():
            with self.subTest(label):
                with self.assertLogs("argent_sentinel.watchdog.dovecot", "WARNING") as logs:
                    result = self.load(data, mode)
                self.assertNotEqual(result["status"], "active")
                self.assertIn(problem, result["problem"])
                self.assertIn("dovecot: maintenance marker", logs.output[0])
                detail = wm.marker_status_detail(result, "/x")
                self.assertTrue(detail["ignored"])
                self.assertIn(problem, detail["ignored_reason"])

    def test_max_hours_cap(self) -> None:
        self.assertEqual(self.load(marker(expires_at=NOW + 6 * H - 120))["status"], "active")
        self.assertEqual(self.load(marker(created_at=NOW - 5 * H, expires_at=NOW + 2 * H))["status"], "too_long")
        self.assertEqual(self.load(marker(expires_at=NOW + 2 * H), max_hours=1)["status"], "too_long")
        packaged = json.loads((ROOT / "config/watchdog.d/70-dovecot.json").read_text())
        self.assertEqual(dovecot.validate(dict(packaged, maintenance_marker_max_hours=6)), [])
        self.assertTrue(dovecot.validate(dict(packaged, maintenance_marker_max_hours=6.5)))
        self.assertTrue(dovecot.validate(dict(packaged, maintenance_marker_max_hours=0)))

    def test_active_detail(self) -> None:
        detail = wm.marker_status_detail(self.load(marker()), "/m")
        self.assertEqual((detail["status"], detail["ignored"], detail["reason"], detail["created_by"]),
                         ("active", False, "dovecot upgrade", "alan"))
        self.assertEqual(detail["expires_epoch"], NOW + H)


class CliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "maintenance" / "dovecot.json"
        self.base = ["dovecot", "--config", str(Path(self.tmp.name) / "absent.json"), "--marker-file", str(self.path)]

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with patch("sys.stdout", out), patch("sys.stderr", err):
            try:
                code = wm.main(self.base + list(args))
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def test_set_and_clear(self) -> None:
        code, out, _ = self.run_cli("--for", "30m", "--reason", "dovecot 2.4 upgrade", "--by", "alan")
        self.assertEqual(code, 0, out)
        data = json.loads(self.path.read_text())
        self.assertEqual((data["reason"], data["created_by"]), ("dovecot 2.4 upgrade", "alan"))
        self.assertEqual(data["expires_at"] - data["created_at"], 1800)
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o644)
        self.assertFalse(self.path.parent.stat().st_mode & 0o022)
        status = wm.load_marker_file(str(self.path), int(time.time()), 6)
        self.assertEqual(status["status"], "active")
        code, out, _ = self.run_cli("--show")
        self.assertEqual(json.loads(out)["status"], "active")
        code, out, _ = self.run_cli("--clear")
        self.assertEqual(code, 0)
        self.assertFalse(self.path.exists())
        code, out, _ = self.run_cli("--clear")
        self.assertEqual(code, 0)
        self.assertIn("no maintenance marker", out)

    def test_default_one_hour_and_caps(self) -> None:
        self.assertEqual(self.run_cli("--reason", "x")[0], 0)
        data = json.loads(self.path.read_text())
        self.assertEqual(data["expires_at"] - data["created_at"], 3600)
        self.assertEqual(self.run_cli("--for", "7h", "--reason", "x")[0], 2)
        self.assertEqual(self.run_cli("--for", "6h", "--reason", "x")[0], 0)
        self.assertEqual(self.run_cli("--for", "soon", "--reason", "x")[0], 2)
        self.assertEqual(self.run_cli("--for", "30m")[0], 2)  # reason required
        self.assertEqual(wm.parse_duration("1h30m"), 5400)
        self.assertEqual(wm.parse_duration("45"), 2700)

    def test_rejects_bad_ids_and_symlinks(self) -> None:
        self.assertEqual(wm.main.__name__, "main")
        out = io.StringIO()
        with patch("sys.stderr", out), self.assertRaises(SystemExit):
            wm.main(["../etc", "--reason", "x"])
        self.path.parent.mkdir(parents=True)
        os.symlink("/etc/passwd", self.path)
        self.assertEqual(self.run_cli("--reason", "x")[0], 1)

    def test_marker_path_from_watchdog_definition(self) -> None:
        self.assertEqual(wm.marker_target("dovecot", None),
                         (Path("/var/lib/argent-sentinel/watchdogs/maintenance/dovecot.json"), 6.0))
        with tempfile.TemporaryDirectory() as tmp:
            local = Path(tmp) / "watchdog.d"
            local.mkdir()
            (local / "22-dovecot.json").write_text(json.dumps({"id": "dovecot", "module": "dovecot",
                                                               "maintenance_marker_file": f"{tmp}/m.json",
                                                               "maintenance_marker_max_hours": 2}))
            config = Path(tmp) / "watchdog.json"
            config.write_text(json.dumps({"schema_version": 1, "package_config_dir": str(ROOT / "config/watchdog.d"),
                                          "config_dir": str(local), "notifications": {"enabled": False,
                                          "admin_recipients": [], "emergency_recipients": []}}))
            self.assertEqual(wm.marker_target("dovecot", str(config)), (Path(f"{tmp}/m.json"), 2.0))
            self.assertEqual(wm.marker_target("zfs_replication", str(config)),
                             (Path("/var/lib/argentwolf/zfs-syncoid/maintenance.json"), 12.0))


class AptHookParserTests(unittest.TestCase):
    def test_upgrade(self) -> None:
        entries = hook.parse_versionhelper(UPGRADE)
        self.assertEqual([(e["package"], e["action"]) for e in entries][:3],
                         [("dovecot-core", "upgrade"), ("dovecot-imapd", "upgrade"), ("libssl3t64", "upgrade")])
        self.assertEqual([e["package"] for e in hook.dovecot_changes(entries)], ["dovecot-core", "dovecot-imapd"])

    def test_install_remove_reinstall(self) -> None:
        self.assertEqual([(e["package"], e["action"]) for e in hook.dovecot_changes(hook.parse_versionhelper(INSTALL))],
                         [("dovecot-lmtpd", "install")])
        self.assertEqual([(e["package"], e["action"]) for e in hook.dovecot_changes(hook.parse_versionhelper(REMOVE))],
                         [("dovecot-sieve", "remove")])
        self.assertEqual([(e["package"], e["action"]) for e in hook.dovecot_changes(hook.parse_versionhelper(REINSTALL))],
                         [("dovecot-core", "reinstall")])

    def test_without_dovecot_packages(self) -> None:
        entries = hook.parse_versionhelper(UNRELATED)
        self.assertEqual(len(entries), 4)
        self.assertEqual(hook.dovecot_changes(entries), [])
        # configuration lines mentioning the hook are never read as packages
        self.assertEqual(hook.dovecot_changes(hook.parse_versionhelper(CONFIG_HEADER)), [])
        self.assertEqual(hook.parse_versionhelper(""), [])

    def test_older_protocols(self) -> None:
        v2 = "VERSION 2\nAPT::Architecture=amd64\n\ndovecot-core 1:2.3 < 1:2.4 /var/cache/apt/archives/dovecot-core_1%3a2.4_amd64.deb\n"
        self.assertEqual(hook.dovecot_changes(hook.parse_versionhelper(v2))[0]["action"], "upgrade")
        v1 = "/var/cache/apt/archives/dovecot-pop3d_1%3a2.4_amd64.deb\n"
        self.assertEqual(hook.dovecot_changes(hook.parse_versionhelper(v1))[0]["package"], "dovecot-pop3d")


class AptHookBehaviourTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "maintenance" / "dovecot.json"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_pre_sets_marker_only_for_dovecot(self) -> None:
        self.assertEqual(hook.pre(UNRELATED, marker_path=str(self.path), now=NOW, creator="apt"), {"action": "none"})
        self.assertFalse(self.path.exists())
        result = hook.pre(UPGRADE, marker_path=str(self.path), now=NOW, creator="unattended-upgrades")
        self.assertEqual(result["action"], "set")
        data = json.loads(self.path.read_text())
        self.assertEqual(data["created_by"], "unattended-upgrades")
        self.assertEqual(data["hook"], "apt-dovecot-maint")
        self.assertEqual(data["expires_at"] - data["created_at"], 1800)
        self.assertIn("dovecot-core (upgrade)", data["reason"])
        self.assertEqual(data["packages"], ["dovecot-core", "dovecot-imapd"])
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o644)
        self.assertEqual(wm.assess_marker(self.path.read_text(), NOW, 6, 0o644)["status"], "active")

    def test_post_clears_only_its_own_marker(self) -> None:
        hook.pre(REMOVE, marker_path=str(self.path), now=NOW, creator="apt")
        self.assertEqual(hook.post(marker_path=str(self.path))["action"], "cleared")
        self.assertFalse(self.path.exists())
        self.assertEqual(hook.post(marker_path=str(self.path)), {"action": "none"})
        for operator in (marker(), marker(created_by="apt"), dict(marker(), hook="apt-dovecot-maint")):
            with self.subTest(operator=operator):
                wm.write_marker(self.path, operator)
                self.assertEqual(hook.post(marker_path=str(self.path))["action"], "kept-operator-marker")
                self.assertTrue(self.path.exists())

    def test_pre_keeps_an_active_operator_marker(self) -> None:
        now = int(time.time())
        wm.write_marker(self.path, marker(now, expires_at=now + 3 * H))
        result = hook.pre(UPGRADE, marker_path=str(self.path), now=now, creator="apt")
        self.assertEqual(result["action"], "kept-operator-marker")
        self.assertEqual(json.loads(self.path.read_text())["created_by"], "alan")
        wm.write_marker(self.path, marker(now, expires_at=now - 5))  # expired: replaced
        self.assertEqual(hook.pre(UPGRADE, marker_path=str(self.path), now=now, creator="apt")["action"], "set")

    def test_created_by_detection_from_process_ancestry(self) -> None:
        def proc(tree):
            root = Path(self.tmp.name) / f"proc{len(tree)}"
            for pid, (ppid, argv) in tree.items():
                (root / str(pid)).mkdir(parents=True)
                (root / str(pid) / "cmdline").write_bytes(b"\0".join(a.encode() for a in argv) + b"\0")
                (root / str(pid) / "stat").write_text(f"{pid} ({os.path.basename(argv[0])[:15]}) S {ppid} 1 1 0 -1")
            return str(root)

        uu = proc({40: (30, ["/bin/sh", "-c", "/usr/lib/argent-sentinel/apt-dovecot-maint pre"]),
                   30: (20, ["/usr/bin/python3", "/usr/bin/unattended-upgrade"]), 20: (1, ["/lib/systemd/systemd"])})
        self.assertEqual(hook.detect_creator(uu, 40), "unattended-upgrades")
        apt = proc({41: (31, ["/bin/sh", "-c", "x"]), 31: (21, ["apt-get", "install", "--reinstall", "dovecot-core"]),
                    21: (11, ["sudo", "apt-get"]), 11: (1, ["-bash"])})
        self.assertEqual(hook.detect_creator(apt, 41), "apt")
        self.assertEqual(hook.detect_creator("/nonexistent", 999), "apt")

    def test_errors_always_exit_zero_and_drain_stdin(self) -> None:
        blocker = Path(self.tmp.name) / "file"
        blocker.write_text("not a directory")
        logged = []
        with patch.object(hook, "log", lambda message, priority="user.notice": logged.append((priority, message))):
            for env_path in (str(blocker / "dovecot.json"),):
                stream = io.StringIO(UPGRADE)
                with patch.dict(os.environ, {"ARGENT_SENTINEL_DOVECOT_MARKER": env_path}):
                    self.assertEqual(hook.main(["pre"], stdin=stream), 0)
                self.assertEqual(stream.read(), "")  # fully drained
            self.assertTrue(any(p == "user.err" for p, _ in logged))
            with patch.object(hook, "pre", side_effect=RuntimeError("boom")):
                stream = io.StringIO(UPGRADE)
                self.assertEqual(hook.main(["pre"], stdin=stream), 0)
                self.assertEqual(stream.read(), "")
            with patch.object(hook, "post", side_effect=KeyboardInterrupt()):
                self.assertEqual(hook.main(["post"]), 0)
            self.assertEqual(hook.main(["bogus"]), 0)
            self.assertEqual(hook.main([]), 0)

    def test_script_exits_zero_as_a_process(self) -> None:
        blocker = Path(self.tmp.name) / "file"
        blocker.write_text("x")
        env = dict(os.environ, ARGENT_SENTINEL_DOVECOT_MARKER=str(blocker / "dovecot.json"), PATH="/nonexistent")
        result = subprocess.run([sys.executable, str(ROOT / "src/apt_dovecot_maint.py"), "pre"], input=UPGRADE,
                                text=True, capture_output=True, env=env, timeout=60, cwd=str(ROOT / "src"))
        self.assertEqual(result.returncode, 0, result.stderr)
        env["ARGENT_SENTINEL_DOVECOT_MARKER"] = str(self.path)
        result = subprocess.run([sys.executable, str(ROOT / "src/apt_dovecot_maint.py"), "pre"], input=INSTALL,
                                text=True, capture_output=True, env=env, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(self.path.read_text())["created_by"], "apt")
        result = subprocess.run([sys.executable, str(ROOT / "src/apt_dovecot_maint.py"), "post"],
                                text=True, capture_output=True, env=env, timeout=60, stdin=subprocess.DEVNULL)
        self.assertEqual(result.returncode, 0)
        self.assertFalse(self.path.exists())


class PackagingTests(unittest.TestCase):
    def test_apt_conf(self) -> None:
        text = (ROOT / "packaging/apt/80argent-sentinel-dovecot-maint").read_text()
        helper = "/usr/lib/argent-sentinel/apt-dovecot-maint"
        self.assertIn(f'DPkg::Pre-Install-Pkgs {{ "{helper} pre || cat >/dev/null || true"; }};', text)
        self.assertIn(f'DPkg::Tools::Options::{helper}::Version "3";', text)
        self.assertIn(f'DPkg::Post-Invoke {{ "if [ -x {helper} ]; then {helper} post </dev/null || true; fi"; }};', text)

    def test_build_installs_cli_hook_and_conffile(self) -> None:
        text = (ROOT / "packaging/build_debs.py").read_text()
        for needle in ('("watchdog_maintenance.py", "watchdog_maintenance.py")',
                       '("apt_dovecot_maint.py", "apt_dovecot_maint.py")',
                       '("argent-sentinel-maint", "usr/sbin/argent-sentinel-maint")',
                       'root / "etc/apt/apt.conf.d/80argent-sentinel-dovecot-maint"',
                       'root / "usr/lib/argent-sentinel/apt-dovecot-maint"',
                       'debian / "conffiles"'):
            self.assertIn(needle, text)
        for wrapper, target in (("argent-sentinel-maint", "/usr/lib/argent-sentinel/watchdog_maintenance.py"),
                                ("argent-sentinel-apt-dovecot-maint", "/usr/lib/argent-sentinel/apt_dovecot_maint.py")):
            path = ROOT / "packaging/bin" / wrapper
            self.assertIn(target, path.read_text())
            self.assertTrue(os.access(path, os.X_OK))

    def test_watchdog_unit_is_unchanged(self) -> None:
        unit = (ROOT / "packaging/systemd/argent-sentinel-watchdog.service").read_text()
        self.assertIn("ProtectSystem=strict", unit)
        self.assertIn("ReadWritePaths=/var/lib/argent-sentinel/watchdogs", unit)


if __name__ == "__main__":
    unittest.main()
