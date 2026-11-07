import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("UNTECH_HOME", tempfile.mkdtemp(prefix="untech-home-"))

import untech
from untech import config, pe_analysis, yara_engine
from untech.procmon import ProcessMonitor
from untech.scanner import Scanner
from untech.signatures import SignatureDB, eicar_bytes

PKG = Path(untech.__file__).parent


class SelfDetectionTests(unittest.TestCase):
    """UNTECH ne doit jamais se prendre pour un logiciel malveillant."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.db = SignatureDB(self.tmp / "s.db")

    def fake_binary(self) -> Path:
        # l'exécutable compilé contient les chaînes de tous les modules : on les rassemble derrière un en-tête MZ
        blob = b"MZ" + b"\0" * 62 + b"".join(f.read_bytes() for f in sorted(PKG.glob("*.py")))
        exe = self.tmp / "UntechTotalSecurity.exe"
        exe.write_bytes(blob)
        return exe

    @unittest.skipIf(yara_engine.yara is None, "yara-python absent")
    def test_own_binary_not_detected_by_builtin_rules(self):
        exe = self.fake_binary()
        eng = yara_engine.YaraEngine(self.tmp / "yara")
        self.assertIsNone(eng.match(exe), "les règles intégrées détectent UNTECH lui-même")
        det = Scanner(self.db, yara=eng, pe_heuristics=pe_analysis.pefile is not None).scan_file(exe)
        self.assertIsNone(det, f"UNTECH se détecte lui-même : {det}")

    def test_builtin_rules_not_in_clear_text(self):
        source = (PKG / "yara_engine.py").read_text(encoding="utf-8")
        for s in ("vssadmin delete shadows", "wbadmin delete catalog", "api.telegram.org/bot"):
            self.assertNotIn(s, source)

    def test_exclusions_apply_to_single_file_scans(self):
        install = self.tmp / "Program Files" / "UNTECH Total Security"
        install.mkdir(parents=True)
        own = install / "UntechTotalSecurity.exe"
        own.write_bytes(eicar_bytes())                    # même un vrai positif est ignoré dans le dossier d'UNTECH
        s = Scanner(self.db, exclude=[install])
        self.assertIsNone(s.scan_file(own))
        other = self.tmp / "ailleurs.com"
        other.write_bytes(eicar_bytes())
        self.assertIsNotNone(s.scan_file(other))

    def test_process_monitor_never_kills_itself_or_excluded(self):
        install = self.tmp / "install"
        install.mkdir()
        own = install / "UntechTotalSecurity.exe"
        own.write_bytes(eicar_bytes())
        evil = self.tmp / "evil.com"
        evil.write_bytes(eicar_bytes())
        killed = []
        procs = {os.getpid(): str(evil), 1001: str(own), 1002: str(evil)}
        mon = ProcessMonitor(Scanner(self.db, exclude=[install]), lambda d, p, k: None,
                             lister=lambda: dict(procs), killer=lambda pid: killed.append(pid) or True,
                             skip_dirs=[])
        mon.poll_once()
        self.assertEqual(killed, [1002])


class RunCmdTests(unittest.TestCase):
    def test_stdin_is_always_provided(self):
        """Un service Windows n'a pas d'entrée standard : chaque commande doit en recevoir une vide."""
        with mock.patch("subprocess.run") as run:
            config.run_cmd(["icacls", "x"], capture_output=True)
            kwargs = run.call_args.kwargs
            self.assertIs(kwargs["stdin"], subprocess.DEVNULL)
            self.assertTrue(kwargs["capture_output"])
            config.run_cmd(["sc", "start", "x"])
            kwargs = run.call_args.kwargs
            self.assertIs(kwargs["stdout"], subprocess.DEVNULL)
            self.assertIs(kwargs["stderr"], subprocess.DEVNULL)

    def test_no_direct_subprocess_calls_left(self):
        for f in PKG.glob("*.py"):
            if f.name == "config.py":
                continue
            self.assertNotIn("subprocess.run(", f.read_text(encoding="utf-8"), f.name)
            self.assertNotIn("subprocess.Popen(", f.read_text(encoding="utf-8"), f.name)

    def test_run_cmd_works_without_stdin(self):
        r = config.run_cmd(["python3", "-c", "import sys; print(sys.stdin.read() == '')"], capture_output=True,
                           text=True)
        self.assertEqual(r.stdout.strip(), "True")


if __name__ == "__main__":
    unittest.main()
