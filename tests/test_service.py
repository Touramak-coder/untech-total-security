import os
import socket
import struct
import tempfile
import time
import unittest
from datetime import datetime, timedelta
from pathlib import Path

os.environ.setdefault("UNTECH_HOME", tempfile.mkdtemp(prefix="untech-home-"))

from untech import ipc
from untech.core import PRIVILEGED, PUBLIC, ProtectionCore
from untech.signatures import eicar_bytes


def wait(cond, timeout=10.0):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.05)
    return False


class CoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.core = ProtectionCore(self.tmp / "home")
        self.core.settings.set("realtime_enabled", False)

    def tearDown(self):
        self.core.stop()

    def test_scan_job_and_quarantine(self):
        d = self.tmp / "dossier"
        d.mkdir()
        (d / "virus.com").write_bytes(eicar_bytes())
        (d / "ok.txt").write_text("ok")
        job = self.core.scan_start("roots", roots=[str(d)])
        self.assertTrue(wait(lambda: not self.core.scan_status(job)["running"]))
        st = self.core.scan_status(job)
        self.assertEqual(st["report"]["files_scanned"], 2)
        det = st["report"]["detections"][0]
        self.assertEqual(det["severity"], "Menace")
        self.assertEqual(self.core.status()["last_scan_summary"], "2 fichiers, 1 détection(s)")
        self.core.quarantine_add(det["path"], det["threat"], det["source"])
        items = self.core.quarantine_list()
        self.assertEqual(len(items), 1)
        self.core.quarantine_restore(items[0]["id"])
        self.assertTrue((d / "virus.com").exists())

    def test_allow_and_settings(self):
        f = self.tmp / "fp.com"
        f.write_bytes(eicar_bytes())
        det = self.core.scanner.scan_file(f)
        self.core.allow(det.sha256, "fp.com")
        self.assertIsNone(self.core.scanner.scan_file(f))
        s = self.core.update_settings({"exclusions": [str(self.tmp / "x")], "pe_heuristics": False,
                                       "inconnu": 1, "realtime_enabled": True})
        self.assertEqual(s["exclusions"], [str(self.tmp / "x")])
        self.assertFalse(self.core.scanner.pe_heuristics)
        self.assertNotIn("inconnu", s)
        self.assertFalse(self.core.settings.get("realtime_enabled"))     # seulement via set_realtime

    def test_realtime_events_and_auto_quarantine(self):
        watch = self.tmp / "dl"
        watch.mkdir()
        self.core.update_settings({"watched_folders": [str(watch)]})
        self.core.set_realtime(True)
        self.core.monitor.interval = 0.1
        self.assertTrue(self.core.status()["realtime"])
        time.sleep(0.3)
        (watch / "piege.com").write_bytes(eicar_bytes())
        self.assertTrue(wait(lambda: any(e["kind"] == "threat" for e in self.core.events_since(0)["events"])))
        ev = [e for e in self.core.events_since(0)["events"] if e["kind"] == "threat"][0]
        self.assertTrue(ev["notify"])
        self.assertEqual(ev["title"], "Menace bloquée")
        self.assertEqual(len(self.core.quarantine_list()), 1)
        last = self.core.events_since(0)["last"]
        self.assertEqual(self.core.events_since(last)["events"], [])
        self.core.set_realtime(False)
        self.assertFalse(self.core.status()["realtime"])

    def test_schedule_and_usb(self):
        now = datetime(2026, 11, 8, 13, 0)
        self.assertIsNone(self.core.check_schedule(now))               # premier passage : attente
        self.core.update_settings({"schedule": {"enabled": True, "frequency": "daily", "weekday": 0,
                                                "time": "12:00", "mode": "quick"},
                                   "scheduled_last_run": (now - timedelta(days=1)).isoformat()})
        job = self.core.check_schedule(now)
        self.assertIsNotNone(job)
        self.assertTrue(wait(lambda: not self.core.scan_status(job)["running"], 120))
        self.assertIsNone(self.core.check_schedule(now))               # déjà fait aujourd'hui
        usb = self.tmp / "usb"
        usb.mkdir()
        (usb / "x.com").write_bytes(eicar_bytes())
        self.assertIsNone(self.core.check_usb(set()))
        job = self.core.check_usb({str(usb)})
        self.assertTrue(wait(lambda: not self.core.scan_status(job)["running"]))
        self.assertEqual(self.core.scan_status(job)["report"]["isolated"], 1)
        kinds = [e["kind"] for e in self.core.events_since(0)["events"]]
        self.assertIn("usb", kinds)
        self.assertIn("scan", kinds)

    def test_cancel(self):
        big = self.tmp / "beaucoup"
        big.mkdir()
        for i in range(3000):
            (big / f"f{i}.txt").write_text("x")
        job = self.core.scan_start("roots", roots=[str(big)])
        self.core.scan_cancel(job)
        self.assertTrue(wait(lambda: not self.core.scan_status(job)["running"]))
        self.assertTrue(self.core.scan_status(job)["report"]["cancelled"])

    def test_method_lists(self):
        for m in PUBLIC:
            self.assertTrue(callable(getattr(self.core, m)), m)
        self.assertLessEqual(PRIVILEGED, PUBLIC)


class IpcTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.core = ProtectionCore(self.tmp / "home", service_mode=True)
        self.core.settings.set("realtime_enabled", False)
        self.key = os.urandom(32)
        self.allowed = {"ok": True}
        self.server = ipc.CoreServer(self.core, 0, self.key, verify=lambda peer: self.allowed["ok"])
        self.port = self.server.address[1]
        self.server.start()

    def tearDown(self):
        self.server.stop()
        self.core.stop()

    def test_roundtrip_and_errors(self):
        r = ipc.RemoteCore(self.port, self.key)
        self.assertTrue(r.ping()["service"])
        self.assertEqual(r.status()["quarantine"], 0)
        with self.assertRaises(ipc.RemoteError):
            r.scan_status("inconnu")
        with self.assertRaises(AttributeError):
            r.stop                                         # non exposé
        f = self.tmp / "v.com"
        f.write_bytes(eicar_bytes())
        job = r.scan_start("roots", roots=[str(f)])
        self.assertTrue(wait(lambda: not r.scan_status(job)["running"]))
        self.assertEqual(len(r.scan_status(job)["report"]["detections"]), 1)

    def test_privileged_needs_verified_client(self):
        r = ipc.RemoteCore(self.port, self.key)
        self.assertTrue(r.update_settings({"usb_scan": False}) is not None)
        self.allowed["ok"] = False
        with self.assertRaises(ipc.RemoteError) as cm:
            r.set_realtime(False)
        self.assertIn("refusée", str(cm.exception))
        self.assertEqual(r.status()["version"], self.core.status()["version"])   # lecture toujours permise

    def test_wrong_key_rejected(self):
        bad = ipc.RemoteCore(self.port, b"mauvaise-cle")
        with self.assertRaises(ipc.ServiceUnavailable):
            bad.ping()
        self.assertTrue(ipc.RemoteCore(self.port, self.key).ping()["ok"])       # le serveur tient bon

    def test_unavailable(self):
        free = socket.socket()
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
        free.close()
        with self.assertRaises(ipc.ServiceUnavailable):
            ipc.RemoteCore(port, self.key, timeout=0.5).ping()

    def test_config_file_and_connect(self):
        home = self.tmp / "svc"
        home.mkdir()
        self.assertIsNone(ipc.connect_service(home))
        ipc.write_ipc_config(home, self.port)
        cfg = ipc.read_ipc_config(home)
        self.assertEqual(len(bytes.fromhex(cfg["key"])), 32)
        self.assertIsNone(ipc.connect_service(home))                     # clé différente du serveur
        (home / "ipc.json").write_text(f'{{"port": {self.port}, "key": "{self.key.hex()}"}}')
        self.assertIsNotNone(ipc.connect_service(home))

    def test_reconnect_after_service_restart(self):
        """Le service redémarre avec une nouvelle clé : l'ancien client échoue proprement, puis
        connect_service() relit ipc.json et se reconnecte."""
        home = self.tmp / "svc2"
        home.mkdir()
        (home / "ipc.json").write_text(f'{{"port": {self.port}, "key": "{self.key.hex()}"}}')
        client = ipc.connect_service(home)
        self.assertTrue(client.ping()["ok"])
        self.server.stop()
        new_key = os.urandom(32)
        self.server = ipc.CoreServer(self.core, 0, new_key)
        self.server.start()
        client.address = ("127.0.0.1", self.server.address[1])     # même port réutilisé par le service
        with self.assertRaises(ipc.ServiceUnavailable):
            client.ping()
        (home / "ipc.json").write_text(f'{{"port": {self.server.address[1]}, "key": "{new_key.hex()}"}}')
        fresh = ipc.connect_service(home)
        self.assertTrue(fresh.ping()["ok"])

    def test_tcp_table_parsing(self):
        rows = [(5, 0x0100007F, socket.htons(52000), 0x0100007F, socket.htons(47815), 1234),
                (5, 0x0100007F, socket.htons(47815), 0x0100007F, socket.htons(52000), 999)]
        table = struct.pack("<I", len(rows)) + b"".join(struct.pack("<6I", *r) for r in rows)
        self.assertEqual(ipc.find_owner(table, 52000, 47815), 1234)
        self.assertIsNone(ipc.find_owner(table, 52001, 47815))


if __name__ == "__main__":
    unittest.main()
