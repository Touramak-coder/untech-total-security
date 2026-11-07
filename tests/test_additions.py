import io
import os
import tempfile
import unittest
import zipfile
from datetime import datetime
from pathlib import Path

os.environ.setdefault("UNTECH_HOME", tempfile.mkdtemp(prefix="untech-home-"))

from untech import hardening, schedule, software, webprotect
from untech.parental import ParentalControl
from untech.scanner import SUSPECT, THREAT, Scanner
from untech.signatures import SignatureDB, eicar_bytes

WINGET_FR = (
    "\r-\r\\\r|\r \r"
    "Nom                       ID                          Version       Disponible    Source\n"
    "-----------------------------------------------------------------------------------------\n"
    "Mozilla Firefox (x64 fr)  Mozilla.Firefox             131.0         132.0.1       winget\n"
    "7-Zip 23.01 (x64)         7zip.7zip                   23.01         24.08         winget\n"
    "Logiciel à version inco…  Editeur.Logiciel            Unknown       2.0           winget\n"
    "3 mises à niveau disponibles.\n"
    "1 package(s) have version numbers that cannot be determined.\n"
)
WINGET_EMPTY = "Aucune mise à niveau disponible.\n"


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.scanner = Scanner(SignatureDB(self.tmp / "s.db"))

    def _zip(self, members: dict) -> bytes:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            for n, d in members.items():
                z.writestr(n, d)
        return buf.getvalue()

    def test_threat_inside_zip_and_nested(self):
        f = self.tmp / "colis.zip"
        f.write_bytes(self._zip({"lisezmoi.txt": "ok", "outil.com": eicar_bytes()}))
        det = self.scanner.scan_file(f)
        self.assertEqual((det.severity, det.source), (THREAT, "Archive"))
        self.assertIn("colis.zip › outil.com", det.threat)
        inner = self._zip({"a/b/virus.com": eicar_bytes()})
        g = self.tmp / "double.zip"
        g.write_bytes(self._zip({"interieur.zip": inner}))
        det = self.scanner.scan_file(g)
        self.assertIn("double.zip › interieur.zip › a/b/virus.com", det.threat)

    def test_suspect_and_clean_zip(self):
        f = self.tmp / "facture.zip"
        f.write_bytes(self._zip({"Facture.pdf.exe": b"MZ"}))
        self.assertEqual(self.scanner.scan_file(f).severity, SUSPECT)
        g = self.tmp / "photos.zip"
        g.write_bytes(self._zip({"a.jpg": b"\xff\xd8" + os.urandom(1000)}))
        self.assertIsNone(self.scanner.scan_file(g))
        h = self.tmp / "casse.zip"
        h.write_bytes(b"PK\x03\x04 pas une vraie archive")
        self.assertIsNone(self.scanner.scan_file(h))

    def test_allowlist_and_exclusions(self):
        import hashlib
        f = self.tmp / "faux-positif.com"
        f.write_bytes(eicar_bytes())
        self.assertIsNotNone(self.scanner.scan_file(f))
        self.scanner.allowed_hashes.add(hashlib.sha256(eicar_bytes()).hexdigest())
        self.assertIsNone(self.scanner.scan_file(f))
        self.scanner.allowed_hashes.clear()
        (self.tmp / "exclu").mkdir()
        (self.tmp / "exclu" / "x.com").write_bytes(eicar_bytes())
        self.scanner.set_exclusions([self.tmp / "exclu"])
        rep = self.scanner.scan([str(self.tmp)])
        self.assertEqual([Path(d.path).name for d in rep.detections], ["faux-positif.com"])


class ScheduleTests(unittest.TestCase):
    def test_weekly_and_catch_up(self):
        cfg = {"enabled": True, "frequency": "weekly", "weekday": 6, "time": "12:00", "mode": "quick"}
        sun_noon = datetime(2026, 11, 8, 12, 0)             # dimanche
        self.assertEqual(schedule.last_slot(sun_noon, cfg), sun_noon)
        self.assertEqual(schedule.last_slot(datetime(2026, 11, 8, 11, 59), cfg), datetime(2026, 11, 1, 12, 0))
        self.assertTrue(schedule.is_due(sun_noon, cfg, None))
        self.assertFalse(schedule.is_due(sun_noon, cfg, "2026-11-08T12:00:30"))
        self.assertTrue(schedule.is_due(datetime(2026, 11, 10, 9, 0), cfg, "2026-11-02T10:00:00"))   # rattrapage
        self.assertFalse(schedule.is_due(datetime(2026, 11, 10, 9, 0), cfg, "2026-11-09T08:00:00"))
        self.assertFalse(schedule.is_due(sun_noon, {**cfg, "enabled": False}, None))
        self.assertEqual(schedule.describe(cfg), "Analyse rapide chaque dimanche à 12:00")

    def test_daily(self):
        cfg = {"enabled": True, "frequency": "daily", "time": "20:30", "mode": "full"}
        self.assertEqual(schedule.last_slot(datetime(2026, 11, 9, 8, 0), cfg), datetime(2026, 11, 8, 20, 30))
        self.assertTrue(schedule.is_due(datetime(2026, 11, 9, 20, 31), cfg, "2026-11-09T08:00:00"))
        self.assertIn("complète tous les jours", schedule.describe(cfg))

    def test_new_drives(self):
        self.assertEqual(schedule.new_drives(None, {"E:\\"}), set())        # premier relevé
        self.assertEqual(schedule.new_drives({"E:\\"}, {"E:\\", "F:\\"}), {"F:\\"})
        self.assertEqual(schedule.new_drives({"E:\\"}, set()), set())


class HardeningTests(unittest.TestCase):
    def test_parse_and_score(self):
        pref = {"AttackSurfaceReductionRules_Ids": [hardening.RECOMMENDED_ASR[0].upper(), hardening.RECOMMENDED_ASR[1]],
                "AttackSurfaceReductionRules_Actions": [1, 2],
                "EnableControlledFolderAccess": 1, "PUAProtection": 1, "EnableNetworkProtection": 0,
                "MAPSReporting": 2, "CloudBlockLevel": 2}
        st = hardening.parse_preferences(pref, {"IsTamperProtected": True})
        self.assertTrue(st.asr_enabled(hardening.RECOMMENDED_ASR[0]))
        self.assertFalse(st.asr_enabled(hardening.RECOMMENDED_ASR[1]))     # audit seulement
        self.assertTrue(st.cfa and st.pua and st.cloud and not st.network)
        self.assertEqual(st.score, (4, len(hardening.RECOMMENDED_ASR) + 4))
        one = hardening.parse_preferences({"AttackSurfaceReductionRules_Ids": hardening.RECOMMENDED_ASR[2],
                                           "AttackSurfaceReductionRules_Actions": 1})
        self.assertTrue(one.asr_enabled(hardening.RECOMMENDED_ASR[2]))       # valeur seule (non liste)
        self.assertFalse(hardening.parse_preferences(None).available)

    def test_guids_valid(self):
        for g, label, _ in hardening.ASR_RULES:
            self.assertRegex(g, r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
        self.assertEqual(len(hardening.ASR_IDS), len(hardening.ASR_RULES))

    def test_script(self):
        s = hardening.apply_script(["a-1"], ["b-2"], {"cfa": True, "pua": False, "cloud": True},
                                   [r"C:\Program Files\UNTECH Total Security\UntechTotalSecurity.exe"])
        self.assertIn("-AttackSurfaceReductionRules_Ids @('a-1') -AttackSurfaceReductionRules_Actions @('Enabled')", s)
        self.assertIn("@('b-2') -AttackSurfaceReductionRules_Actions @('Disabled')", s)
        self.assertIn("-EnableControlledFolderAccess Enabled", s)
        self.assertIn(r"ControlledFolderAccessAllowedApplications 'C:\Program Files\UNTECH Total Security\UntechTotalSecurity.exe'", s)
        self.assertIn("-PUAProtection Disabled", s)
        self.assertIn("-CloudBlockLevel High", s)


class WebTests(unittest.TestCase):
    def test_profiles(self):
        self.assertIn("'9.9.9.9','149.112.112.112','2620:fe::fe'", webprotect.dns_script("quad9"))
        self.assertIn("ResetServerAddresses", webprotect.dns_script("off"))
        self.assertEqual(webprotect.detect_profile(["192.168.1.1"]), None)
        self.assertEqual(webprotect.detect_profile(["1.1.1.2", "1.0.0.2"]), "cloudflare")
        self.assertEqual(webprotect.detect_profile(["2620:FE::FE"]), "quad9")

    def test_parental_falls_back_to_web_profile(self):
        tmp = Path(tempfile.mkdtemp())
        pc = ParentalControl(tmp / "p.json", tmp / "u.json")
        pc.cfg.update(enabled=True, dns_filter=True)
        pc.mark_applied([])
        pc.cfg["enabled"] = False
        s = pc.apply_script(Path("C:/h"), fallback_profile="quad9")
        self.assertIn("'9.9.9.9'", s)
        self.assertNotIn("ResetServerAddresses", s)


class WingetTests(unittest.TestCase):
    def test_parse_french_table(self):
        ups = software.parse_upgrade_table(WINGET_FR)
        self.assertEqual([u.id for u in ups], ["Mozilla.Firefox", "7zip.7zip", "Editeur.Logiciel"])
        ff = ups[0]
        self.assertEqual((ff.name, ff.version, ff.available, ff.source),
                         ("Mozilla Firefox (x64 fr)", "131.0", "132.0.1", "winget"))
        self.assertEqual(software.parse_upgrade_table(WINGET_EMPTY), [])

    def test_parse_english_without_source(self):
        ups = software.parse_upgrade_table(
            "Name            Id                   Version  Available\n"
            "--------------------------------------------------------\n"
            "Notepad++       Notepad++.Notepad++  8.6      8.7.1\n")
        self.assertEqual((ups[0].id, ups[0].available, ups[0].source), ("Notepad++.Notepad++", "8.7.1", ""))


if __name__ == "__main__":
    unittest.main()
