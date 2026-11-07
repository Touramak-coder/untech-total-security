"""Nettoyage : fichiers temporaires, caches des navigateurs, corbeille."""
from __future__ import annotations

import os
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

from .config import IS_WINDOWS


@dataclass
class CleanCategory:
    key: str
    label: str
    paths: list[Path] = field(default_factory=list)
    special: str | None = None      # "recycle" pour la corbeille
    size: int = 0
    count: int = 0


def _glob(base: Path, pattern: str) -> list[Path]:
    return [p for p in base.glob(pattern) if p.is_dir()] if base.is_dir() else []


def categories() -> list[CleanCategory]:
    cats = [CleanCategory("temp", "Fichiers temporaires de l'utilisateur", [Path(tempfile.gettempdir())])]
    local = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData/Local"))
    if IS_WINDOWS:
        cats.append(CleanCategory("wintemp", "Fichiers temporaires de Windows",
                                  [Path(os.environ.get("SystemRoot", r"C:\Windows")) / "Temp"]))
    browsers = [
        ("chrome", "Cache de Google Chrome", local / "Google/Chrome/User Data"),
        ("edge", "Cache de Microsoft Edge", local / "Microsoft/Edge/User Data"),
        ("brave", "Cache de Brave", local / "BraveSoftware/Brave-Browser/User Data"),
    ]
    for key, label, base in browsers:
        paths = _glob(base, "*/Cache/Cache_Data") + _glob(base, "*/Code Cache")
        if paths:
            cats.append(CleanCategory(key, label, paths))
    ff = _glob(local / "Mozilla/Firefox/Profiles", "*/cache2")
    if ff:
        cats.append(CleanCategory("firefox", "Cache de Mozilla Firefox", ff))
    if IS_WINDOWS:
        cats.append(CleanCategory("recycle", "Corbeille", special="recycle"))
    return cats


def _iter_old_files(root: Path, min_age: float):
    limit = time.time() - min_age
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            full = os.path.join(dirpath, name)
            try:
                st = os.lstat(full)
            except OSError:
                continue
            if st.st_mtime <= limit:
                yield full, st.st_size


def _recycle_info() -> tuple[int, int]:
    import ctypes

    class SHQUERYRBINFO(ctypes.Structure):
        _fields_ = [("cbSize", ctypes.c_ulong), ("i64Size", ctypes.c_longlong),
                    ("i64NumItems", ctypes.c_longlong)]

    info = SHQUERYRBINFO()
    info.cbSize = ctypes.sizeof(info)
    if ctypes.windll.shell32.SHQueryRecycleBinW(None, ctypes.byref(info)) != 0:
        return 0, 0
    return int(info.i64Size), int(info.i64NumItems)


def analyze(cats: list[CleanCategory], min_age: float = 3600) -> list[CleanCategory]:
    for c in cats:
        c.size = c.count = 0
        if c.special == "recycle":
            try:
                c.size, c.count = _recycle_info()
            except Exception:
                pass
            continue
        for root in c.paths:
            for _path, size in _iter_old_files(root, min_age):
                c.size += size
                c.count += 1
    return cats


def clean(cats: list[CleanCategory], min_age: float = 3600) -> tuple[int, int, int]:
    """Supprime les fichiers ; renvoie (octets libérés, fichiers supprimés, échecs)."""
    freed = deleted = failed = 0
    for c in cats:
        if c.special == "recycle":
            try:
                import ctypes
                size, count = _recycle_info()
                # SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND
                if ctypes.windll.shell32.SHEmptyRecycleBinW(None, None, 0x7) == 0:
                    freed += size
                    deleted += count
            except Exception:
                failed += 1
            continue
        for root in c.paths:
            for path, size in list(_iter_old_files(root, min_age)):
                try:
                    os.remove(path)
                    freed += size
                    deleted += 1
                except OSError:
                    failed += 1          # fichier en cours d'utilisation
            for dirpath, dirs, files in os.walk(root, topdown=False):
                if Path(dirpath) != root and not dirs and not files:
                    try:
                        os.rmdir(dirpath)
                    except OSError:
                        pass
    return freed, deleted, failed


def human_size(n: float) -> str:
    for unit in ("o", "Ko", "Mo", "Go"):
        if n < 1024 or unit == "Go":
            return f"{n:.0f} {unit}" if unit == "o" else f"{n:.1f} {unit}".replace(".", ",")
        n /= 1024
    return f"{n} o"
