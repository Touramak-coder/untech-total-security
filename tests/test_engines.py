import io
import json
import os
import socket
import struct
import tempfile
import threading
import unittest
import urllib.error
import zipfile
from pathlib import Path

os.environ.setdefault("UNTECH_HOME", tempfile.mkdtemp(prefix="untech-home-"))

from untech import pe_analysis, secretstore, virustotal, yara_engine
from untech.clamav import ClamAV
from untech.procmon import ProcessMonitor
from untech.scanner import SUSPECT, THREAT, Scanner
from untech.signatures import EICAR_SHA256, SignatureDB, eicar_bytes


def make_pe(section=b".text", imports=None, payload=b"", characteristics=0x60000020, timestamp=1700000000):
    """Construit un petit exécutable Windows 64 bits valide (pour les tests)."""
    imports = imports or {}
    rva = 0x1000
    n = len(imports)
    desc_size = 20 * (n + 1)
    blob = bytearray(desc_size)
    descs = []
    for dll, funcs in imports.items():
        ilt_off = len(blob)
        blob += bytes(8 * (len(funcs) + 1))
        name_offs = []
        for f in funcs:
            name_offs.append(len(blob))
            blob += b"\0\0" + f.encode() + b"\0"
            if len(blob) % 2:
                blob += b"\0"
        dll_off = len(blob)
        blob += dll.encode() + b"\0"
        for i, off in enumerate(name_offs):
            struct.pack_into("<Q", blob, ilt_off + 8 * i, rva + off)
        descs.append((rva + ilt_off, rva + dll_off))
    for i, (ilt, name) in enumerate(descs):
        struct.pack_into("<IIIII", blob, 20 * i, ilt, 0, 0, name, ilt)
    ep_off = len(blob)
    blob += b"\xc3" + payload
    raw = bytes(blob) + bytes((-len(blob)) % 0x200)
    dos = bytearray(0x40)
    dos[:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    coff = struct.pack("<HHIIIHH", 0x8664, 1, timestamp, 0, 0, 0xF0, 0x22)
    opt = struct.pack("<HBBIIIII", 0x20B, 14, 0, len(raw), 0, 0, rva + ep_off, rva)
    opt += struct.pack("<QII", 0x140000000, 0x1000, 0x200)
    opt += struct.pack("<HHHHHHI", 6, 0, 0, 0, 6, 0, 0)
    opt += struct.pack("<IIIHH", 0x1000 + ((len(raw) + 0xFFF) // 0x1000) * 0x1000, 0x200, 0, 2, 0x8160)
    opt += struct.pack("<QQQQII", 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    dirs = [(0, 0)] * 16
    dirs[1] = (rva, desc_size) if imports else (0, 0)
    opt += b"".join(struct.pack("<II", a, b) for a, b in dirs)
    sec = struct.pack("<8sIIIIIIHHI", section.ljust(8, b"\0"), len(raw), rva, len(raw), 0x200,
                      0, 0, 0, 0, characteristics)
    header = bytes(dos) + b"PE\0\0" + coff + opt + sec
    return header + bytes(0x200 - len(header)) + raw


BENIGN = {"kernel32.dll": ["CreateFileW", "ReadFile", "WriteFile", "CloseHandle", "GetLastError",
                           "HeapAlloc", "HeapFree", "GetProcessHeap", "ExitProcess", "GetModuleHandleW",
                           "GetCommandLineW", "Sleep"]}
INJECT = {"kernel32.dll": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "OpenProcess"]}


class FakeAmsi:
    available = True

    def scan(self, data, name):
        return b"MALVEILLANT" in data


class FakeCloud:
    available = True

    def __init__(self, results):
        self.results, self.calls = results, []

    def lookup(self, sha):
        self.calls.append(sha)
        return self.results.get(sha)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.db = SignatureDB(self.tmp / "sig.db")


class HashStoreTests(Base):
    def test_feed_zip_and_text(self):
        hashes = [f"{i:064x}" for i in range(1, 30001)]
        text = "# MalwareBazaar\n" + "\n".join(hashes)
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("full_sha256.txt", text)

        class Resp(io.BytesIO):
            def __enter__(self): return self
            def __exit__(self, *a): pass

        added = self.db.update_full(opener=lambda req, timeout: Resp(buf.getvalue()))
        self.assertEqual(added, 30000)
        self.assertTrue(self.db.has_full_db)
        self.assertLess(self.db.age_hours(), 1)
        self.assertEqual(self.db.lookup(hashes[123]), "Logiciel malveillant (MalwareBazaar)")
        again = self.db.update_from_feed(opener=lambda req, timeout: Resp(text.encode()))
        self.assertEqual(again, 0)                         # pas de doublons
        self.assertEqual(len(SignatureDB(self.tmp / "sig.db")), 30001)

    def test_migrates_legacy_json(self):
        legacy = self.tmp / "old.json"
        legacy.write_text(json.dumps({"updated": "2026-01-01T10:00", "sha256": {"a" * 64: "Vieux"}}))
        db = SignatureDB(self.tmp / "old.db")
        self.assertEqual(db.lookup("A" * 64), "Vieux")
        self.assertFalse(legacy.exists())


@unittest.skipIf(pe_analysis.pefile is None, "pefile absent")
class PeTests(Base):
    def test_clean_pe(self):
        score, reasons = pe_analysis.analyze(make_pe(imports=BENIGN))
        self.assertLess(score, pe_analysis.SUSPECT_THRESHOLD, reasons)

    def test_injector_packed(self):
        data = make_pe(section=b"UPX0", imports=INJECT)
        score, reasons = pe_analysis.analyze(data)
        self.assertGreaterEqual(score, pe_analysis.SUSPECT_THRESHOLD)
        self.assertTrue(any("injection" in r for r in reasons))
        self.assertTrue(any("UPX" in r for r in reasons))
        f = self.tmp / "outil.exe"
        f.write_bytes(data)
        det = Scanner(self.db).scan_file(f)
        self.assertEqual((det.severity, det.source), (SUSPECT, "Analyse des exécutables"))

    def test_high_entropy_and_writable_entry(self):
        payload = os.urandom(20000)
        score, reasons = pe_analysis.analyze(make_pe(imports=BENIGN, payload=payload,
                                                     characteristics=0xE0000020))
        self.assertTrue(any("entropie" in r for r in reasons))
        self.assertTrue(any("modifiable" in r for r in reasons))

    def test_not_pe(self):
        self.assertEqual(pe_analysis.analyze(b"MZ pas un vrai PE"), (0, []))


@unittest.skipIf(yara_engine.yara is None, "yara-python absent")
class YaraTests(Base):
    def test_builtin_and_downloaded_rules(self):
        eng = yara_engine.YaraEngine(self.tmp / "yara")
        self.assertGreaterEqual(eng.rule_count, 3)
        note = self.tmp / "LISEZMOI.txt"
        note.write_text("Your files have been encrypted! Send bitcoin to our .onion site to decrypt.")
        label, suspect = eng.match(note)
        self.assertIn("Ransom_Note", label)
        self.assertFalse(suspect)
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("signature-base-master/yara/mal_test.yar",
                       'rule MAL_Test_Family { meta: description = "Famille de test" '
                       'strings: $a = "SENTINELLE-TEST-MALWARE" condition: $a }')
            z.writestr("signature-base-master/yara/susp_test.yar",
                       'rule SUSP_Test_Name { condition: filename == "bizarre.bin" }')
            z.writestr("signature-base-master/yara/casse.yar", "rule { pas valide")
            z.writestr("signature-base-master/README.md", "x")
        ok, failed = eng.install_zip(buf.getvalue())
        self.assertEqual((ok, failed), (2, 1))
        bad = self.tmp / "x.dat"
        bad.write_bytes(b"...SENTINELLE-TEST-MALWARE...")
        det = Scanner(self.db, yara=eng).scan_file(bad)
        self.assertEqual((det.severity, det.source), (THREAT, "YARA"))
        self.assertIn("Famille de test", det.threat)
        odd = self.tmp / "bizarre.bin"
        odd.write_bytes(b"rien")
        self.assertEqual(Scanner(self.db, yara=eng).scan_file(odd).severity, SUSPECT)
        reloaded = yara_engine.YaraEngine(self.tmp / "yara")      # règles compilées en cache
        self.assertEqual(reloaded.rule_count, eng.rule_count)


class FakeClamd(threading.Thread):
    def __init__(self):
        super().__init__(daemon=True)
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen()
        self.port = self.sock.getsockname()[1]

    def run(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                cmd = b""
                while not cmd.endswith(b"\0"):
                    cmd += conn.recv(1)
                if cmd == b"zPING\0":
                    conn.sendall(b"PONG\0")
                    continue
                data = b""
                while True:
                    size = struct.unpack("!L", self._exact(conn, 4))[0]
                    if size == 0:
                        break
                    data += self._exact(conn, size)
                if b"CLAM-TEST" in data:
                    conn.sendall(b"stream: Win.Trojan.Test-1 FOUND\0")
                elif b"PUA-TEST" in data:
                    conn.sendall(b"stream: PUA.Win.Tool.Test FOUND\0")
                else:
                    conn.sendall(b"stream: OK\0")

    @staticmethod
    def _exact(conn, n):
        out = b""
        while len(out) < n:
            out += conn.recv(n - len(out))
        return out


class ClamTests(Base):
    def test_clamd_protocol(self):
        srv = FakeClamd()
        srv.start()
        clam = ClamAV(port=srv.port)
        self.assertTrue(clam.available)
        self.assertEqual(clam.scan_bytes(b"x" * 200000 + b"CLAM-TEST"), "Win.Trojan.Test-1")
        self.assertIsNone(clam.scan_bytes(b"propre"))
        s = Scanner(self.db, clamav=clam)
        f = self.tmp / "a.exe"
        f.write_bytes(b"CLAM-TEST")
        self.assertEqual(s.scan_file(f).threat, "ClamAV : Win.Trojan.Test-1")
        g = self.tmp / "b.exe"
        g.write_bytes(b"PUA-TEST")
        self.assertEqual(s.scan_file(g).severity, SUSPECT)
        srv.sock.close()

    def test_unavailable(self):
        self.assertFalse(ClamAV(port=1).available)


class AmsiAndCloudTests(Base):
    def test_amsi(self):
        f = self.tmp / "script.ps1"
        f.write_text("Write-Host MALVEILLANT")
        det = Scanner(self.db, amsi=FakeAmsi()).scan_file(f)
        self.assertEqual(det.source, "Microsoft Defender (AMSI)")
        g = self.tmp / "photo.jpg"
        g.write_text("MALVEILLANT")                     # fichier non risqué : AMSI non sollicité
        self.assertIsNone(Scanner(self.db, amsi=FakeAmsi()).scan_file(g))

    def test_cloud_verdicts(self):
        import hashlib
        bad, meh, ok = b"MZ bad", b"MZ meh", b"MZ ok"
        h = lambda b: hashlib.sha256(b).hexdigest()
        cloud = FakeCloud({h(bad): virustotal.VtResult(40, 0, 70, "trojan.agent"),
                           h(meh): virustotal.VtResult(3, 0, 70, ""),
                           h(ok): virustotal.VtResult(0, 0, 70, "")})
        s = Scanner(self.db, cloud=cloud)
        files = {}
        for name, data in (("bad.exe", bad), ("meh.exe", meh), ("ok.exe", ok)):
            files[name] = self.tmp / name
            files[name].write_bytes(data)
        self.assertIsNone(s.scan_file(files["bad.exe"]))                  # cloud non demandé
        self.assertEqual(cloud.calls, [])
        det = s.scan_file(files["bad.exe"], use_cloud=True)
        self.assertEqual((det.severity, det.source), (THREAT, "VirusTotal"))
        self.assertIn("40/70", det.threat)
        self.assertEqual(s.scan_file(files["meh.exe"], use_cloud=True).severity, SUSPECT)
        self.assertIsNone(s.scan_file(files["ok.exe"], use_cloud=True))

    @unittest.skipIf(pe_analysis.pefile is None, "pefile absent")
    def test_cloud_clears_pe_false_positive(self):
        import hashlib
        data = make_pe(section=b"UPX0", imports=INJECT)
        f = self.tmp / "legit.exe"
        f.write_bytes(data)
        cloud = FakeCloud({hashlib.sha256(data).hexdigest(): virustotal.VtResult(0, 0, 72, "")})
        self.assertIsNone(Scanner(self.db, cloud=cloud).scan_file(f, use_cloud=True))

    def test_virustotal_client(self):
        calls = []

        class Resp(io.BytesIO):
            def __enter__(self): return self
            def __exit__(self, *a): pass

        def opener(req, timeout):
            calls.append(req)
            sha = req.full_url.rsplit("/", 1)[1]
            if sha == "0" * 64:
                raise urllib.error.HTTPError(req.full_url, 404, "x", {}, None)
            if sha == "1" * 64:
                raise urllib.error.HTTPError(req.full_url, 401, "x", {}, None)
            return Resp(json.dumps({"data": {"attributes": {
                "last_analysis_stats": {"malicious": 61, "suspicious": 1, "undetected": 10, "harmless": 0},
                "popular_threat_classification": {"suggested_threat_label": "virus.eicar/test"}}}}).encode())

        vt = virustotal.VirusTotal("cle", per_minute=6000, opener=opener)
        r = vt.lookup(EICAR_SHA256)
        self.assertEqual((r.malicious, r.total), (61, 72))
        self.assertIn("virus.eicar/test", r.summary)
        self.assertEqual(calls[0].get_header("X-apikey"), "cle")
        vt.lookup(EICAR_SHA256)
        self.assertEqual(len(calls), 1)                                  # cache
        self.assertIsNone(vt.lookup("0" * 64))
        with self.assertRaises(virustotal.VtError):
            vt.lookup("1" * 64)
        slow = virustotal.VirusTotal("cle", per_minute=1, opener=opener)
        slow.lookup("2" * 64)
        self.assertIsNone(slow.lookup("3" * 64, max_wait=0))             # quota/minute respecté
        self.assertFalse(virustotal.VirusTotal("").available)

    def test_secretstore(self):
        stored = secretstore.protect("ma-clé-secrète")
        self.assertNotIn("ma-clé", stored)
        self.assertEqual(secretstore.unprotect(stored), "ma-clé-secrète")
        self.assertEqual(secretstore.unprotect(None), "")


class ProcMonTests(Base):
    def test_kills_malicious_process(self):
        evil = self.tmp / "evil.exe"
        evil.write_bytes(eicar_bytes())
        good = self.tmp / "good.exe"
        good.write_bytes(b"MZ ok")
        system_dir = self.tmp / "Windows"
        system_dir.mkdir()
        sysfile = system_dir / "evil2.exe"
        sysfile.write_bytes(eicar_bytes())
        procs = {10: str(good), 11: str(evil), 12: str(sysfile)}
        killed, found = [], []
        mon = ProcessMonitor(Scanner(self.db), lambda d, pid, k: found.append((Path(d.path).name, pid, k)),
                             lister=lambda: dict(procs), killer=lambda pid: killed.append(pid) or True,
                             skip_dirs=[str(system_dir)])
        mon.poll_once()
        self.assertEqual(found, [("evil.exe", 11, True)])
        self.assertEqual(killed, [11])
        mon.poll_once()
        self.assertEqual(len(found), 1)                     # même processus : pas de nouvelle alerte
        procs[13] = str(evil)                               # relancé : de nouveau arrêté
        mon.poll_once()
        self.assertEqual(killed, [11, 13])
        self.assertEqual(mon.checked, 2)                    # verdict mis en cache par fichier


if __name__ == "__main__":
    unittest.main()
