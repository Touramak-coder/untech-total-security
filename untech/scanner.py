"""Moteur d'analyse multi-moteurs.

Ordre (du plus rapide au plus lent) : empreintes SHA-256, motifs, Microsoft Defender via AMSI,
ClamAV, règles YARA, MpCmdRun, heuristiques de noms et de scripts, analyse des exécutables,
puis réputation en ligne VirusTotal.
"""
from __future__ import annotations

import hashlib
import io
import os
import threading
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

from . import pe_analysis
from .signatures import (EXEC_EXT, SCRIPT_EXT, SCRIPT_THRESHOLD, SignatureDB,
                         name_heuristics, script_heuristics)

THREAT = "Menace"
SUSPECT = "Suspect"

DOC_EXT = {".doc", ".docm", ".dot", ".dotm", ".xls", ".xlsm", ".xlsb", ".xla", ".xlam", ".ppt",
           ".pptm", ".rtf", ".pdf", ".one", ".chm", ".svg", ".html", ".htm", ".xll"}
ARCHIVE_EXT = {".zip", ".rar", ".7z", ".cab", ".gz", ".tar", ".iso", ".img", ".vhd", ".vhdx"}
RISKY_EXT = EXEC_EXT | SCRIPT_EXT | DOC_EXT | ARCHIVE_EXT | {".sys", ".ocx", ".msp", ".appx", ".msix"}


@dataclass
class Detection:
    path: str
    threat: str
    severity: str
    source: str
    sha256: str = ""


@dataclass
class ScanReport:
    files_scanned: int = 0
    errors: int = 0
    cancelled: bool = False
    duration: float = 0.0
    detections: list[Detection] = field(default_factory=list)


class Scanner:
    CHUNK = 1024 * 1024
    PATTERN_WINDOW = 2 * 1024 * 1024       # octets examinés pour motifs / scripts
    FULL_READ = 32 * 1024 * 1024           # fichiers lus entièrement (AMSI, YARA, PE)
    MAX_HASH_SIZE = 300 * 1024 * 1024
    DEFENDER_EXT = EXEC_EXT | {".zip", ".rar", ".7z", ".docm", ".xlsm", ".pptm"}
    SKIP_DIRS = {"$recycle.bin", "system volume information", "winsxs", "$windows.~bt",
                 "$windows.~ws", "windowsapps"}

    ARCHIVE_MAX_MEMBERS = 2000
    ARCHIVE_MAX_TOTAL = 256 * 1024 * 1024      # protection contre les « bombes zip »
    ARCHIVE_MAX_DEPTH = 2

    def __init__(self, sigdb: SignatureDB, defender=None, exclude=(), yara=None, amsi=None,
                 clamav=None, cloud=None, pe_heuristics: bool = True, allowed_hashes=None):
        self.sigdb = sigdb
        self.defender = defender
        self.yara = yara
        self.amsi = amsi
        self.clamav = clamav
        self.cloud = cloud
        self.pe_heuristics = pe_heuristics
        self.allowed_hashes: set[str] = {h.lower() for h in (allowed_hashes or ())}
        self.set_exclusions(exclude)

    def set_exclusions(self, paths) -> None:
        out = set()
        for e in paths:
            out.add(os.path.normcase(os.path.abspath(str(e))))
            try:   # forme longue : Windows fournit parfois « C:\\PROGRA~1\\… »
                out.add(os.path.normcase(os.path.realpath(str(e))))
            except OSError:
                pass
        self.exclude = sorted(out)

    def engines(self) -> list[tuple[str, bool, str]]:
        """(nom, actif, détail) de chaque moteur, pour l'interface."""
        y = self.yara
        return [
            ("Empreintes de logiciels malveillants", True, f"{len(self.sigdb):,} empreintes".replace(",", " ")),
            ("Microsoft Defender (AMSI)", bool(self.amsi and self.amsi.available),
             "analyse en mémoire" if self.amsi and self.amsi.available else "indisponible"),
            ("Règles YARA", bool(y and y.rules is not None),
             f"{y.rule_count} règles" if y and y.rules is not None else "module yara-python absent"),
            ("ClamAV", bool(self.clamav and self.clamav.available),
             "service clamd connecté" if self.clamav and self.clamav.available else "non installé ou arrêté"),
            ("Analyse des exécutables", self.pe_heuristics and pe_analysis.pefile is not None,
             "structure, imports, signature numérique"),
            ("VirusTotal (en ligne)", bool(self.cloud and self.cloud.available),
             "plus de 70 antivirus" if self.cloud and self.cloud.available else "clé API non configurée"),
        ]

    # ------------------------------------------------------------------ fichier
    def _read(self, p: Path):
        size = p.stat().st_size
        if size <= self.FULL_READ:
            data = p.read_bytes()
            return data, data[: self.PATTERN_WINDOW], hashlib.sha256(data).hexdigest()
        sha = hashlib.sha256() if size <= self.MAX_HASH_SIZE else None
        head = bytearray()
        with open(p, "rb") as f:
            while chunk := f.read(self.CHUNK):
                if len(head) < self.PATTERN_WINDOW:
                    head += chunk[: self.PATTERN_WINDOW - len(head)]
                if sha is None:
                    if len(head) >= self.PATTERN_WINDOW:
                        break
                else:
                    sha.update(chunk)
        return None, bytes(head), sha.hexdigest() if sha else ""

    def scan_file(self, path, use_defender: bool = True, use_cloud: bool = False) -> Detection | None:
        if self.exclude and self._excluded(str(path)):        # dossier d'UNTECH, quarantaine, exclusions
            return None
        p = Path(path)
        data, head, digest = self._read(p)
        ext = p.suffix.lower()
        is_pe = head[:2] == b"MZ"
        risky = is_pe or ext in RISKY_EXT

        def threat(name, source):
            return Detection(str(p), name, THREAT, source, digest)

        if digest and digest in self.allowed_hashes:          # fichier autorisé par l'utilisateur
            return None

        if digest and (name := self.sigdb.lookup(digest)):
            return threat(name, "Signature")
        if name := self.sigdb.match_pattern(head):
            return threat(name, "Signature")

        if risky and data is not None and self.amsi is not None and self.amsi.available:
            if self.amsi.scan(data, p.name):
                name = None
                if self.defender is not None and use_defender:
                    name = self.defender.scan_file(p)
                return threat(name or "Détecté par Microsoft Defender", "Microsoft Defender (AMSI)")

        suspect: Detection | None = None
        if risky and self.clamav is not None and self.clamav.available:
            try:
                name = self.clamav.scan_bytes(data) if data is not None else self.clamav.scan_file(p)
            except OSError:
                name = None
            if name:
                if name.upper().startswith("PUA."):
                    suspect = Detection(str(p), f"ClamAV : {name}", SUSPECT, "ClamAV", digest)
                else:
                    return threat(f"ClamAV : {name}", "ClamAV")

        if self.yara is not None:
            hit = self.yara.match(p, data)
            if hit:
                label, is_suspect = hit
                if not is_suspect:
                    return threat(label, "YARA")
                suspect = suspect or Detection(str(p), label, SUSPECT, "YARA", digest)

        if data is not None and data[:4] == b"PK\x03\x04" and ext in (".zip", ".jar"):
            inner = self._scan_zip(data, p.name, 1)
            if inner:
                name, severity = inner
                if severity == THREAT:
                    return threat(name, "Archive")
                suspect = suspect or Detection(str(p), name, SUSPECT, "Archive", digest)

        amsi_on = self.amsi is not None and self.amsi.available
        if use_defender and not amsi_on and self.defender is not None and ext in self.DEFENDER_EXT:
            if name := self.defender.scan_file(p):
                return threat(name, "Microsoft Defender")

        if not suspect and (reason := name_heuristics(p)):
            suspect = Detection(str(p), f"Fichier déguisé : {reason}", SUSPECT, "Heuristique", digest)
        if not suspect and ext in SCRIPT_EXT:
            score, reasons = script_heuristics(head)
            if score >= SCRIPT_THRESHOLD:
                suspect = Detection(str(p), "Script suspect : " + ", ".join(reasons), SUSPECT,
                                    "Heuristique", digest)
        pe_suspect = False
        if not suspect and is_pe and data is not None and self.pe_heuristics:
            score, reasons = pe_analysis.analyze(data)
            if score >= pe_analysis.SUSPECT_THRESHOLD and not pe_analysis.is_trusted_signed(str(p)):
                suspect = Detection(str(p), "Exécutable suspect : " + ", ".join(reasons), SUSPECT,
                                    "Analyse des exécutables", digest)
                pe_suspect = True

        if use_cloud and risky and digest and self.cloud is not None and self.cloud.available:
            from .virustotal import SUSPECT_MIN, THREAT_MIN, VtError
            try:
                vt = self.cloud.lookup(digest)
            except VtError:
                vt = None
            if vt is not None:
                if vt.malicious >= THREAT_MIN:
                    return threat(vt.summary, "VirusTotal")
                if vt.malicious >= SUSPECT_MIN and not suspect:
                    suspect = Detection(str(p), vt.summary, SUSPECT, "VirusTotal", digest)
                elif vt.malicious == 0 and vt.total >= 40 and pe_suspect:
                    suspect = None          # l'heuristique se trompait : 0 détection sur VirusTotal
        return suspect

    # ---------------------------------------------------------------- archives
    def _scan_member(self, data: bytes, name: str) -> tuple[str, str] | None:
        digest = hashlib.sha256(data).hexdigest()
        if digest in self.allowed_hashes:
            return None
        if hit := self.sigdb.lookup(digest):
            return hit, THREAT
        if hit := self.sigdb.match_pattern(data[: self.PATTERN_WINDOW]):
            return hit, THREAT
        ext = os.path.splitext(name)[1].lower()
        risky = data[:2] == b"MZ" or ext in RISKY_EXT
        if risky and self.amsi is not None and self.amsi.available and self.amsi.scan(data, name):
            return "Détecté par Microsoft Defender", THREAT
        if self.yara is not None:
            hit = self.yara.match(Path(name), data)
            if hit:
                return hit[0], SUSPECT if hit[1] else THREAT
        if ext in SCRIPT_EXT:
            score, reasons = script_heuristics(data[: self.PATTERN_WINDOW])
            if score >= SCRIPT_THRESHOLD:
                return "Script suspect : " + ", ".join(reasons), SUSPECT
        if reason := name_heuristics(Path(name)):
            return f"Fichier déguisé : {reason}", SUSPECT
        return None

    def _scan_zip(self, data: bytes, label: str, depth: int) -> tuple[str, str] | None:
        """Analyse le contenu d'une archive zip ; renvoie (description, gravité) du pire élément."""
        try:
            z = zipfile.ZipFile(io.BytesIO(data))
        except (zipfile.BadZipFile, ValueError):
            return None
        worst, total = None, 0
        with z:
            for info in z.infolist()[: self.ARCHIVE_MAX_MEMBERS]:
                if info.is_dir() or info.flag_bits & 0x1:          # dossier ou membre chiffré
                    continue
                if info.file_size > self.FULL_READ or total + info.file_size > self.ARCHIVE_MAX_TOTAL:
                    continue
                try:
                    member = z.read(info)
                except (zipfile.BadZipFile, RuntimeError, ValueError, NotImplementedError, OSError):
                    continue
                total += len(member)
                where = f"{label} › {info.filename}"
                if member[:4] == b"PK\x03\x04" and depth < self.ARCHIVE_MAX_DEPTH:
                    hit = self._scan_zip(member, where, depth + 1)
                    hit = (hit[0], hit[1]) if hit else None
                else:
                    hit = self._scan_member(member, info.filename)
                    hit = (f"{hit[0]} (dans {where})", hit[1]) if hit else None
                if hit:
                    if hit[1] == THREAT:
                        return hit
                    worst = worst or hit
        return worst

    # --------------------------------------------------------------- dossiers
    def _excluded(self, path: str) -> bool:
        n = os.path.normcase(os.path.abspath(path))
        return any(n == e or n.startswith(e + os.sep) for e in self.exclude)

    def iter_files(self, roots, report: ScanReport | None = None):
        for root in roots:
            if self._excluded(root):
                continue
            if os.path.isfile(root):
                yield root
                continue

            def onerror(_err):
                if report is not None:
                    report.errors += 1

            for dirpath, dirnames, filenames in os.walk(root, onerror=onerror):
                dirnames[:] = [d for d in dirnames
                               if d.lower() not in self.SKIP_DIRS
                               and not self._excluded(os.path.join(dirpath, d))]
                for name in filenames:
                    full = os.path.join(dirpath, name)
                    if not os.path.islink(full) and not self._excluded(full):
                        yield full

    def scan(self, roots, progress=None, cancel: threading.Event | None = None,
             use_defender: bool = True, use_cloud: bool = False) -> ScanReport:
        report = ScanReport()
        start = last = time.monotonic()
        for path in self.iter_files(roots, report):
            if cancel is not None and cancel.is_set():
                report.cancelled = True
                break
            try:
                det = self.scan_file(path, use_defender, use_cloud)
            except (OSError, ValueError, MemoryError):
                report.errors += 1
                continue
            report.files_scanned += 1
            if det:
                report.detections.append(det)
            now = time.monotonic()
            if progress and now - last > 0.1:
                last = now
                progress(report.files_scanned, path, len(report.detections))
        report.duration = time.monotonic() - start
        if progress:
            progress(report.files_scanned, "", len(report.detections))
        return report
