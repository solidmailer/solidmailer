"""Isolated package policy tests. No system package or service changes."""
from contextlib import nullcontext
import importlib.util
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch, call

spec = importlib.util.spec_from_file_location("host", Path(__file__).resolve().parents[1] / "src/components/host.py")
host = importlib.util.module_from_spec(spec)
spec.loader.exec_module(host)


class Updates(unittest.TestCase):
    def test_managed_socket_version_reporting(self):
        # Exercise the actual embedded APT configuration step in a private directory.
        installer = (Path(__file__).resolve().parents[1] / "install_solidmailer.sh").read_text()
        options = installer.split("<<'OPTIONS'\n", 1)[1].split("\nOPTIONS", 1)[0] + "\n"
        script = installer.split('python3 -I - "$sm_av_conf/scanning" <<\'PY\'\n', 1)[1].split("\nPY", 1)[0]
        self.assertIn('conf=Path("/etc/clamav/clamd.conf")', script)
        script = script.replace('conf=Path("/etc/clamav/clamd.conf")', 'conf=Path("clamd.conf")')
        with tempfile.TemporaryDirectory() as folder:
            conf = Path(folder) / "clamd.conf"
            (Path(folder) / "scanning").write_text(options)
            for setting in ("EnableVersionCommand false", "EnableVersionCommand true", ""):
                conf.write_text("EnableShutdownCommand false\nTCPSocket 3310\n" + setting + "\n")
                subprocess.run([sys.executable, "-I", "-", "scanning"], input=script, text=True, cwd=folder, check=True)
                rendered = conf.read_text()
                self.assertIn("EnableShutdownCommand false", rendered)
                self.assertIn("LocalSocketMode 660", rendered)
                self.assertNotIn("TCPSocket", rendered)
                self.assertEqual(rendered.count("EnableVersionCommand"), int(bool(setting)))
                if setting:
                    self.assertIn("EnableVersionCommand yes", rendered)

    def test_exact_candidate_security_origin(self):
        text = """clamav-daemon:
  Installed: 1.4.5-1
  Candidate: 1.4.7-2
  Version table:
     1.4.7-2 500
        500 https://mirror/archive noble-updates/main amd64 Packages
     1.4.6-2 500
        500 https://mirror/security noble-security/main amd64 Packages
 *** 1.4.5-1 100
        100 /var/lib/dpkg/status"""
        self.assertEqual(host.apt_versions(text), ("1.4.5-1", "1.4.7-2", False))
        self.assertTrue(host.apt_versions(text.replace("noble-updates", "noble-security"))[2])
        self.assertFalse(host.apt_versions(text.replace("noble-updates", "noble-security-fake"))[2])
        self.assertEqual(host.apt_versions("Installed: (none)\nCandidate: (none)"), (None, None, False))

    def test_rejects_removals_installs_and_unapproved_changes(self):
        for line in ("Remv other [2]", "Inst bash [1] (2 stable)",
                     "Inst rspamd (3 stable)", "Inst rspamd [3] (4 stable)\nRemv database",
                     "Inst rspamd [3] (4 stable)\nInst other [1] (2 stable)"):
            with self.assertRaises(host.Failure):
                host.apt_plan(line, "rspamd", False)
        text = "Inst clamav-daemon [1.4.4] (1.4.5 noble)\nInst libclamav12:amd64 [1.4.4] (1.4.5 noble)"
        with patch.object(host, "query", return_value=("1.4.4", "1.4.5", True)):
            host.apt_plan(text, "clamav", True)
        with patch.object(host, "query", return_value=("1.4.4", "1.4.5", False)):
            with self.assertRaises(host.Failure):
                host.apt_plan(text, "clamav", True)

    def test_postgresql_major_and_targets_are_never_inferred(self):
        for manager, packages in host.PACKAGES.items():
            for value in ("20.0", "1:20.0", "19", "190.1"):
                with self.assertRaises(host.Failure):
                    host.upgrade(manager, "postgresql", [(packages[2][0], value)], False)
            with self.assertRaises(host.Failure):
                host.upgrade(manager, "rspamd", [("other", "1.0")], False)
        self.assertTrue(host.pg19("1:19.1-1"))
        with self.assertRaises(host.Failure):
            host.apt_plan("Inst postgresql-19 [19.0] (20.1 stable)", "postgresql", False)

    def test_scheduled_updates_never_include_postgresql(self):
        state = {"automatic":True, "security_supported":True}
        plans = {"postgresql":[("postgresql-19","19.1",True)],
                 "clamav":[("clamav-daemon","1.5.6",True),("clamav","1.5.6",False)],
                 "rspamd":[("rspamd","4.1",False)]}
        with patch.object(host,"lock",return_value=nullcontext()), patch.object(host,"save"), \
                patch.object(host,"refresh"), patch.object(host,"inspect",return_value=plans), \
                patch.object(host,"upgrade") as upgrade, patch.object(host,"restart") as restart, \
                patch.object(host,"wait_healthy") as health, \
                patch.object(host,"query",return_value=("1.5.6","1.5.6",False)):
            host.process(state,"daily","apt",True,900)
            upgrade.assert_called_once_with("apt","clamav",[("clamav-daemon","1.5.6")],True)
            restart.assert_called_once_with("clamav","apt",True)
            self.assertEqual(health.call_args_list,[call("clamav",0),call("clamav",600)])
            state["automatic"]=False
            host.process(state,"daily","apt",True,1800)
            self.assertEqual(upgrade.call_count,1)

    def test_health_failure_stops_changes(self):
        with patch.object(host,"wait_healthy",side_effect=host.Failure("health_failed")), \
                patch.object(host,"upgrade") as upgrade:
            with self.assertRaises(host.Failure):
                host.apply({}, "apt", True, "rspamd", [("rspamd","4.1",True)], False)
            upgrade.assert_not_called()

    def test_apk_policy_and_rolling_restrictions(self):
        self.assertEqual(host.apk_versions("rspamd policy:\n  4.3-r1:\n    https://mirror/community\n  4.2-r0:\n    lib/apk/db/installed"),
                         ("4.2-r0","4.3-r1",False))
        for manager in ("pacman", "apk", "zypper"):
            with self.assertRaises(host.Failure):
                host.upgrade(manager, "rspamd", [("rspamd","4.2")], True)
        with patch.object(host,"query",return_value=("4.0","4.2",False)), patch.object(host,"newer",return_value=True):
            for manager,distro,managed in [("pacman","arch",["rspamd"]),("zypper","opensuse-tumbleweed",["rspamd"]),("apt","debian",[])]:
                self.assertEqual(host.inspect({"managed":managed,"distro":distro},manager),{})

    def test_cache_integrity_and_source_timestamp(self):
        with tempfile.TemporaryDirectory() as name:
            path=Path(name)
            target=path/("0"*40+".map")
            target.write_bytes(struct.pack("=8sQQQQ",b"rmcd2001",40,1234,0,0)+b"data")
            os.utime(target,(1235,1235))
            self.assertEqual(host.map_times(path),(1234,1235))
            target.write_bytes(b"malformed")
            (path/("1"*40+".map")).symlink_to("/dev/zero")
            self.assertEqual(host.map_times(path),(0,0))

    def test_only_empty_owned_marker_names_are_used(self):
        with tempfile.TemporaryDirectory() as name, patch.object(host,"DATA",Path(name)), \
                patch.object(host.pwd, "getpwnam") as user:
            user.return_value.pw_uid=os.getuid()
            folder=Path(name)
            (folder/".component-arbitrary").touch()
            (folder/".component-clamav").write_text("extra arguments")
            (folder/".component-enable").symlink_to("/dev/null")
            self.assertIsNone(host.pending())
            check=folder/".component-check"
            check.touch()
            os.utime(check,(1,1))
            self.assertIsNone(host.pending())
            check.touch()
            self.assertEqual(host.pending(),"check")
            self.assertIsNone(host.pending())


    def test_scanner_restart_rollback_and_boundaries(self):
        for malformed in ("tune-rspamd-0-0", "tune-rspamd-1-public", "tune-clamav-17-0-3-12"):
            self.assertNotIn(malformed, host.TUNING)
        with tempfile.TemporaryDirectory() as folder:
            paths = [Path(folder) / name for name in ("clamd.conf", "freshclam.conf")]
            old = ["MaxThreads 3\nUser clamav\n", "Checks 12\n"]
            for path, text in zip(paths, old):
                path.write_text(text)
            state = {"managed": ["clamav"]}
            with patch.object(host, "scanner_files", return_value=paths), \
                 patch.object(host, "original", side_effect=lambda p: (p.read_text(), 0o644, os.getgid())), \
                 patch.object(host.os, "chown"), patch.object(host, "restart") as restart, \
                 patch.object(host, "wait_healthy", side_effect=[None,host.Failure("health_failed"),None,None,None]):
                with self.assertRaisesRegex(host.Failure, "scanner_restored"):
                    host.tune(state, "tune-clamav-8-200-2-8", "apt", True)
                self.assertEqual([p.read_text() for p in paths], old)
                self.assertEqual(restart.call_count, 2)
                host.tune(state, "tune-clamav-8-200-2-8", "apt", True)
                self.assertIn("MaxRecursion 8", paths[0].read_text())
                self.assertIn("User clamav", paths[0].read_text())
                self.assertEqual(paths[1].read_text(), "Checks 8\n")
                with self.assertRaisesRegex(host.Failure, "manual_only"):
                    host.tune(state, "tune-rspamd-1-0", "apt", True)


if __name__ == "__main__":
    unittest.main()
