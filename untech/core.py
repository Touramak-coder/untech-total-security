"""Moteur de protection d'UNTECH Total Security.

Il tourne dans le service Windows (droits SYSTEM, dès le démarrage de l'ordinateur) ou, à défaut,
directement dans l'interface. Toutes ses méthodes publiques renvoient des données simples
(dictionnaires, listes, textes) pour pouvoir être appelées à distance par l'interface.
"""
from __future__ import annotations

import os
import sys
import threading
import time
import uuid
from collections import deque
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

from . import schedule, secretstore
from .amsi import Amsi
from .clamav import ClamAV
from .config import (IS_WINDOWS, VERSION, Settings, all_users_quick_roots, all_users_watched_folders,
                     default_watched_folders, full_scan_roots, is_frozen, quick_scan_roots)
from .defender import Defender
from .procmon import ProcessMonitor
from .quarantine import Quarantine
from .realtime import RealtimeMonitor
from .scanner import THREAT, Detection, Scanner
from .signatures import SignatureDB
from .virustotal import VirusTotal, VtError
from .yara_engine import YaraEngine

# Réglages gérés par le moteur (les autres restent propres à l'interface).
CORE_KEYS = ("realtime_enabled", "auto_quarantine", "use_defender", "watched_folders", "last_scan",
             "last_scan_summary", "auto_update", "pe_heuristics", "schedule", "scheduled_last_run",
             "usb_scan", "exclusions", "allowed_hashes")
# Méthodes qui réduisent la protection : réservées à l'interface officielle quand le service tourne.
PRIVILEGED = {"set_realtime", "update_settings", "quarantine_restore", "allow", "set_vt_key"}
PUBLIC = {"ping", "status", "events_since", "get_settings", "scan_start", "scan_status", "scan_cancel",
          "quarantine_list", "quarantine_add", "quarantine_delete", "quarantine_clear",
          "update_signatures", "update_yara", "import_file", "recheck_clamav", "vt_lookup"} | PRIVILEGED


def _now() -> str:
    return datetime.now().isoformat(timespec="seconds")


def _fmt_int(n: int) -> str:
    return f"{n:,}".replace(",", " ")


class ScanJob:
    def __init__(self, label: str, auto: bool):
        self.id = uuid.uuid4().hex[:12]
        self.label = label
        self.auto = auto
        self.cancel = threading.Event()
        self.running = True
        self.files = 0
        self.current = ""
        self.found = 0
        self.report: dict | None = None
        self.error: str | None = None
        self.started = time.monotonic()


class ProtectionCore:
    def __init__(self, home: Path, service_mode: bool = False, logger=None):
        self.home = Path(home)
        self.home.mkdir(parents=True, exist_ok=True)
        self.service_mode = service_mode
        self.logger = logger
        self.settings = Settings(self.home / "settings.json")
        self.sigdb = SignatureDB(self.home / "signatures.db")
        self.quarantine = Quarantine(self.home / "quarantine")
        self.defender = Defender()
        self.amsi = Amsi()
        self.yara = YaraEngine(self.home / "yara")
        self.clamav = ClamAV()
        self.cloud = VirusTotal(self._vt_key())
        exclude = [self.quarantine.dir]
        if is_frozen():
            exclude.append(os.path.dirname(sys.executable))       # ne s'analyse pas lui-même
        self._base_exclusions = exclude
        self.scanner = Scanner(self.sigdb, exclude=exclude, yara=self.yara, amsi=self.amsi,
                               clamav=self.clamav, cloud=self.cloud,
                               pe_heuristics=bool(self.settings.get("pe_heuristics")))
        self._apply_settings()
        self.monitor: RealtimeMonitor | None = None
        self.procmon: ProcessMonitor | None = None
        self._lock = threading.RLock()
        self._events: deque = deque(maxlen=600)
        self._event_id = 0
        self._jobs: dict[str, ScanJob] = {}
        self._usb_seen: set[str] | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._next_update_check = 0.0
        self.started_at = _now()

    # ================================================================ cycle de vie
    def start(self, housekeeping: bool = True) -> None:
        if self.settings.get("realtime_enabled"):
            self._start_realtime()
        if housekeeping:
            self._thread = threading.Thread(target=self._loop, daemon=True, name="untech-maintenance")
            self._thread.start()
        self.emit("log", "Moteur de protection démarré" + (" (service Windows)" if self.service_mode else ""))

    def stop(self) -> None:
        self._stop.set()
        self._stop_realtime()
        for job in list(self._jobs.values()):
            job.cancel.set()

    def _loop(self) -> None:
        tick = 0
        while not self._stop.wait(4):
            tick += 1
            try:
                self.check_usb()
                if tick % 8 == 0:                      # toutes les 30 secondes environ
                    self.check_schedule(datetime.now())
                    self.check_updates()
            except Exception as exc:  # noqa: BLE001 – la maintenance ne doit jamais s'arrêter
                self.emit("log", f"Erreur de maintenance : {exc}", "warn")

    # ================================================================ événements
    def emit(self, kind: str, text: str, level: str = "info", notify: bool = False,
             title: str = "", detection: Detection | None = None, action: str | None = None) -> None:
        if self.logger is not None and kind != "checked":
            (self.logger.warning if level in ("bad", "warn") else self.logger.info)(text)
        with self._lock:
            self._event_id += 1
            self._events.append({"id": self._event_id, "time": _now(), "kind": kind, "text": text,
                                 "level": level, "notify": notify, "title": title, "action": action,
                                 "detection": asdict(detection) if detection else None})

    def events_since(self, after: int = 0) -> dict:
        with self._lock:
            events = [e for e in self._events if e["id"] > after]
            return {"events": events, "last": self._event_id}

    def ping(self) -> dict:
        return {"ok": True, "service": self.service_mode, "version": VERSION}

    # ================================================================ état
    def status(self) -> dict:
        y = self.yara
        return {
            "service": self.service_mode, "version": VERSION, "started": self.started_at,
            "realtime": self.realtime_active, "procmon": self.procmon is not None,
            "watched": self.watched_folders(),
            "engines": [list(e) for e in self.scanner.engines()],
            "signatures": len(self.sigdb), "signatures_updated": self.sigdb.updated,
            "signatures_full": self.sigdb.has_full_db, "signatures_age": self.sigdb.age_hours(),
            "yara_available": y.available, "yara_rules": y.rule_count if y.rules is not None else 0,
            "yara_updated": y.updated, "vt": self.cloud.available,
            "quarantine": len(self.quarantine),
            "last_scan": self.settings.get("last_scan"),
            "last_scan_summary": self.settings.get("last_scan_summary"),
            "busy": self.busy,
        }

    # ================================================================ réglages
    def get_settings(self) -> dict:
        out = {k: self.settings.get(k) for k in CORE_KEYS}
        out["vt_key_set"] = self.cloud.available
        out["watched_effective"] = self.watched_folders()
        return out

    def update_settings(self, changes: dict) -> dict:
        restart = False
        for key, value in changes.items():
            if key not in CORE_KEYS or key == "realtime_enabled":
                continue
            self.settings.set(key, value)
            restart |= key == "watched_folders"
        self._apply_settings()
        if restart and self.realtime_active:
            self._start_realtime()
        return self.get_settings()

    def _apply_settings(self) -> None:
        s = self.settings
        self.scanner.set_exclusions(list(self._base_exclusions) + list(s.get("exclusions") or []))
        self.scanner.allowed_hashes = {a["sha256"] for a in s.get("allowed_hashes") or []}
        self.scanner.pe_heuristics = bool(s.get("pe_heuristics"))
        use = s.get("use_defender") and self.defender.available
        self.scanner.defender = self.defender if use else None

    def _vt_key(self) -> str:
        try:
            return secretstore.unprotect(self.settings.get("vt_key"))
        except (OSError, ValueError):
            return ""

    def set_vt_key(self, key: str) -> bool:
        key = (key or "").strip()
        if not key:
            self.settings.set("vt_key", None)
            self.cloud.api_key = ""
            return False
        VirusTotal(key).test_key()                     # lève VtError si la clé est refusée
        self.settings.set("vt_key", secretstore.protect(key))
        self.cloud.api_key = key
        return True

    # ================================================================ temps réel
    @property
    def realtime_active(self) -> bool:
        return self.monitor is not None and self.monitor.is_alive()

    def watched_folders(self) -> list[str]:
        custom = self.settings.get("watched_folders")
        if custom:
            return list(custom)
        return all_users_watched_folders() if self.service_mode else default_watched_folders()

    def set_realtime(self, enabled: bool) -> bool:
        self.settings.set("realtime_enabled", bool(enabled))
        if enabled:
            if not self.realtime_active:
                self._start_realtime()
        else:
            self._stop_realtime()
            self.emit("log", "Protection en temps réel désactivée", "warn", notify=True,
                      title="Protection désactivée")
        return self.realtime_active

    def _start_realtime(self) -> None:
        self._stop_realtime()
        folders = self.watched_folders()
        self.monitor = RealtimeMonitor(folders, self.scanner, on_detection=self._on_file_detection,
                                       on_checked=lambda p: self.emit("checked", f"Analysé, aucun problème : {p}"))
        self.monitor.start()
        if IS_WINDOWS:
            self.procmon = ProcessMonitor(self.scanner, self._on_process_detection)
            self.procmon.start()
        self.emit("log", f"Protection activée – {len(folders)} dossier(s) surveillé(s)"
                  + (" + programmes lancés" if self.procmon else ""))

    def _stop_realtime(self) -> None:
        if self.procmon:
            self.procmon.stop()
            self.procmon = None
        if self.monitor:
            self.monitor.stop()
            self.monitor = None

    def _on_file_detection(self, det: Detection) -> None:
        name = os.path.basename(det.path)
        if det.severity == THREAT and self.settings.get("auto_quarantine"):
            try:
                self.quarantine.add(det.path, det.threat, det.source)
            except OSError as exc:
                self.emit("threat", f"MENACE {det.threat} : {det.path} (quarantaine impossible : {exc})", "bad",
                          notify=True, title="Menace détectée", detection=det)
            else:
                self.emit("threat", f"MENACE bloquée et mise en quarantaine : {det.path} ({det.threat})", "bad",
                          notify=True, title="Menace bloquée", detection=det)
        else:
            level = "bad" if det.severity == THREAT else "warn"
            self.emit("suspect", f"{det.severity.upper()} : {det.path} ({det.threat})", level, notify=True,
                      title=f"Fichier {det.severity.lower()} : {name}", detection=det, action="quarantine")

    def _on_process_detection(self, det: Detection, pid: int, killed: bool) -> None:
        state = "arrêté" if killed else "n'a pas pu être arrêté"
        self.emit("process", f"PROGRAMME DANGEREUX {state} : {det.path} ({det.threat})", "bad", notify=True,
                  title="Programme dangereux " + ("arrêté" if killed else "détecté"), detection=det)
        if self.settings.get("auto_quarantine"):
            def isolate():
                for _ in range(6):                    # le fichier reste verrouillé quelques instants
                    time.sleep(1.2)
                    try:
                        self.quarantine.add(det.path, det.threat, det.source)
                        self.emit("log", f"Mis en quarantaine : {det.path}")
                        return
                    except FileNotFoundError:
                        return
                    except OSError:
                        continue
                self.emit("log", f"Quarantaine impossible : {det.path}", "warn")
            threading.Thread(target=isolate, daemon=True).start()

    # ================================================================ analyses
    @property
    def busy(self) -> bool:
        return any(j.running for j in self._jobs.values())

    def _roots(self, mode: str, roots) -> list[str]:
        if mode == "roots":
            return [str(r) for r in roots or []]
        if mode == "quick":
            return all_users_quick_roots() if self.service_mode else quick_scan_roots()
        if mode == "full":
            return full_scan_roots()
        raise ValueError(f"Mode d'analyse inconnu : {mode}")

    def scan_start(self, mode: str, roots=None, label: str = "Analyse", auto: bool = False,
                   use_defender: bool = True) -> str:
        targets = self._roots(mode, roots)
        if not targets:
            raise ValueError("Rien à analyser.")
        job = ScanJob(label, auto)
        self._jobs[job.id] = job
        for old in [k for k, j in self._jobs.items() if not j.running and k != job.id][:-5]:
            del self._jobs[old]

        def progress(n, path, found):
            job.files, job.current, job.found = n, path, found

        def run():
            try:
                report = self.scanner.scan(targets, progress, job.cancel, use_defender and mode != "full")
                job.report = {"files_scanned": report.files_scanned, "errors": report.errors,
                              "cancelled": report.cancelled, "duration": report.duration,
                              "detections": [asdict(d) for d in report.detections]}
                self._scan_finished(job, report)
            except Exception as exc:  # noqa: BLE001
                job.error = str(exc)
                self.emit("log", f"{label} : erreur ({exc})", "warn")
            finally:
                job.running = False
        threading.Thread(target=run, daemon=True, name=f"untech-scan-{job.id}").start()
        return job.id

    def _scan_finished(self, job: ScanJob, report) -> None:
        n = len(report.detections)
        summary = f"{_fmt_int(report.files_scanned)} fichiers, " + ("aucune menace" if n == 0 else f"{n} détection(s)")
        job.report["summary"] = summary
        if not report.cancelled:
            self.settings.set("last_scan", _now())
            self.settings.set("last_scan_summary", summary)
        isolated = 0
        if job.auto and self.settings.get("auto_quarantine"):
            for d in report.detections:
                if d.severity == THREAT:
                    try:
                        self.quarantine.add(d.path, d.threat, d.source)
                        isolated += 1
                    except OSError:
                        pass
        job.report["isolated"] = isolated
        if job.auto:
            if n:
                msg = f"{n} élément(s) dangereux ou suspect(s) trouvé(s)."
                if isolated:
                    msg += f" {isolated} mis en quarantaine."
                if n - isolated:
                    msg += " Ouvrez UNTECH › Analyse pour décider des autres."
                self.emit("scan", f"{job.label} : {summary}", "bad", notify=True, title=f"{job.label} terminée")
                self.emit("log", msg, "bad")
            else:
                self.emit("scan", f"{job.label} : {summary}", "ok", notify=True, title=f"{job.label} terminée")
        else:
            self.emit("log", f"{job.label} : {summary}")

    def scan_status(self, job_id: str) -> dict:
        job = self._jobs.get(job_id)
        if not job:
            raise ValueError("Analyse inconnue.")
        return {"id": job.id, "label": job.label, "running": job.running, "files": job.files,
                "current": job.current, "found": job.found, "report": job.report, "error": job.error,
                "elapsed": time.monotonic() - job.started}

    def scan_cancel(self, job_id: str) -> None:
        job = self._jobs.get(job_id)
        if job:
            job.cancel.set()

    def check_schedule(self, now: datetime) -> str | None:
        cfg = {**schedule.DEFAULT_SCHEDULE, **(self.settings.get("schedule") or {})}
        last = self.settings.get("scheduled_last_run")
        if last is None:                     # première utilisation : on attend la prochaine échéance
            self.settings.set("scheduled_last_run", now.isoformat(timespec="seconds"))
            return None
        if schedule.is_due(now, cfg, last) and not self.busy:
            self.settings.set("scheduled_last_run", now.isoformat(timespec="seconds"))
            self.emit("log", "Analyse programmée lancée")
            return self.scan_start(cfg["mode"], label="Analyse programmée", auto=True)
        return None

    def check_usb(self, drives: set[str] | None = None) -> str | None:
        current = schedule.removable_drives() if drives is None else drives
        new = schedule.new_drives(self._usb_seen, current)
        self._usb_seen = current
        if not new or not self.settings.get("usb_scan"):
            return None
        names = ", ".join(sorted(new))
        if self.busy:
            self.emit("usb", f"Clé USB détectée ({names}) : une analyse est déjà en cours.", notify=True,
                      title="Clé USB détectée")
            return None
        self.emit("usb", f"Clé USB détectée : analyse de {names} en cours…", notify=True, title="Clé USB détectée")
        return self.scan_start("roots", roots=sorted(new), label="Analyse de la clé USB", auto=True)

    # ================================================================ mises à jour
    def check_updates(self, force: bool = False) -> None:
        if not force and (time.monotonic() < self._next_update_check or not self.settings.get("auto_update")):
            return
        self._next_update_check = time.monotonic() + 3 * 3600
        age = self.sigdb.age_hours()
        if age is None or age > 12:
            try:
                n = self.sigdb.update_from_feed()
                self.emit("log", f"Mise à jour automatique : {_fmt_int(n)} nouvelle(s) empreinte(s)")
            except Exception as exc:  # noqa: BLE001
                self.emit("log", f"Mise à jour des empreintes impossible : {exc}", "warn")
        if self.yara.available:
            upd = self.yara.updated
            if not upd or (datetime.now() - datetime.fromisoformat(upd)).days >= 7:
                try:
                    self.yara.update_from_url()
                    self.emit("log", f"Règles YARA mises à jour : {self.yara.rule_count} règles")
                except Exception as exc:  # noqa: BLE001
                    self.emit("log", f"Mise à jour YARA impossible : {exc}", "warn")

    def update_signatures(self, kind: str = "recent") -> int:
        return self.sigdb.update_full() if kind == "full" else self.sigdb.update_from_feed()

    def update_yara(self) -> dict:
        ok, failed = self.yara.update_from_url()
        return {"files": ok, "failed": failed, "rules": self.yara.rule_count}

    def import_file(self, path: str) -> str:
        if path.lower().endswith((".yar", ".yara")):
            if not self.yara.available:
                raise ValueError("Le module YARA n'est pas installé.")
            self.yara.import_rules(Path(path))
            return f"Règles importées : {self.yara.rule_count} règles actives."
        return f"{_fmt_int(self.sigdb.import_file(Path(path)))} empreinte(s) importée(s)."

    def recheck_clamav(self) -> bool:
        self.clamav._checked_at = 0
        return self.clamav.available

    def vt_lookup(self, sha256: str) -> str:
        try:
            vt = self.cloud.lookup(sha256, max_wait=60)
        except VtError as exc:
            return str(exc)
        return vt.summary if vt else "VirusTotal : fichier inconnu"

    # ================================================================ quarantaine
    def quarantine_list(self) -> list[dict]:
        return self.quarantine.items()

    def quarantine_add(self, path: str, threat: str = "", source: str = "") -> dict:
        entry = self.quarantine.add(path, threat, source)
        self.emit("log", f"Mis en quarantaine : {path}")
        return entry

    def quarantine_restore(self, item_id: str) -> str:
        dest = self.quarantine.restore(item_id)
        self.emit("log", f"Restauré depuis la quarantaine : {dest}", "warn")
        return str(dest)

    def quarantine_delete(self, item_id: str) -> None:
        self.quarantine.delete(item_id)

    def quarantine_clear(self) -> int:
        return self.quarantine.clear()

    def allow(self, sha256: str, name: str) -> None:
        allowed = list(self.settings.get("allowed_hashes") or [])
        if sha256 and sha256 not in {a["sha256"] for a in allowed}:
            allowed.append({"sha256": sha256, "name": name})
            self.settings.set("allowed_hashes", allowed)
        self._apply_settings()
