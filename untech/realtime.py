"""Protection en temps réel : surveille les dossiers et analyse chaque nouveau fichier."""
from __future__ import annotations

import os
import threading
from typing import Callable

from .scanner import Detection, Scanner

PARTIAL_SUFFIXES = (".crdownload", ".part", ".partial", ".tmp", ".download", ".opdownload")


class RealtimeMonitor(threading.Thread):
    def __init__(self, folders, scanner: Scanner, on_detection: Callable[[Detection], None],
                 on_checked: Callable[[str], None] | None = None,
                 interval: float = 2.0, max_depth: int = 3):
        super().__init__(daemon=True, name="sentinelle-realtime")
        self.folders = list(folders)
        self.scanner = scanner
        self.on_detection = on_detection
        self.on_checked = on_checked
        self.interval = interval
        self.max_depth = max_depth
        self.files_checked = 0
        self._stop_evt = threading.Event()
        self._known: dict[str, tuple] = {}
        self._pending: dict[str, tuple] = {}

    def _snapshot(self) -> dict[str, tuple]:
        snap: dict[str, tuple] = {}

        def walk(folder: str, depth: int):
            try:
                with os.scandir(folder) as it:
                    for e in it:
                        try:
                            if e.is_symlink():
                                continue
                            if e.is_dir():
                                if depth < self.max_depth:
                                    walk(e.path, depth + 1)
                            elif e.is_file() and not e.name.lower().endswith(PARTIAL_SUFFIXES):
                                st = e.stat()
                                snap[e.path] = (st.st_size, st.st_mtime_ns)
                        except OSError:
                            continue
            except OSError:
                pass

        for f in self.folders:
            walk(f, 0)
        return snap

    def prime(self) -> None:
        """Mémorise l'état actuel : seuls les fichiers nouveaux ou modifiés seront analysés."""
        self._known = self._snapshot()
        self._pending.clear()

    def poll_once(self) -> None:
        snap = self._snapshot()
        for path, sig in snap.items():
            if self._known.get(path) == sig:
                continue
            if self._pending.get(path) == sig:      # taille stable : téléchargement terminé
                del self._pending[path]
                self._known[path] = sig
                self._check(path)
            else:
                self._pending[path] = sig
        for d in (self._known, self._pending):
            for path in [p for p in d if p not in snap]:
                del d[path]

    def _check(self, path: str) -> None:
        try:
            det = self.scanner.scan_file(path, use_cloud=True)
        except (OSError, ValueError):
            return
        self.files_checked += 1
        if det:
            self.on_detection(det)
        elif self.on_checked:
            self.on_checked(path)

    def run(self) -> None:
        self.prime()
        while not self._stop_evt.wait(self.interval):
            try:
                self.poll_once()
            except Exception:  # la surveillance ne doit jamais s'arrêter sur une erreur
                continue

    def stop(self) -> None:
        self._stop_evt.set()
