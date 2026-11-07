"""Chemins, paramètres et utilitaires communs."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

APP_NAME = "UNTECH Total Security"
SHORT_NAME = "UNTECH"
APP_DIR = "UNTECH Total Security"
USER_AGENT = "UNTECH-Total-Security"
VERSION = "2.0.0"
IS_WINDOWS = sys.platform == "win32"
# Empêche l'ouverture d'une fenêtre console pour les sous-processus (Windows).
NO_WINDOW = 0x08000000 if IS_WINDOWS else 0


def run_cmd(args, **kwargs) -> subprocess.CompletedProcess:
    """subprocess.run adapté aux services Windows : un service n'a pas d'entrée standard, et Python
    échouerait (« The handle is invalid ») en essayant de la transmettre. On fournit donc toujours une
    entrée vide, et la fenêtre de console reste masquée."""
    kwargs.setdefault("stdin", subprocess.DEVNULL)
    kwargs.setdefault("creationflags", NO_WINDOW)
    if not kwargs.get("capture_output"):
        kwargs.setdefault("stdout", subprocess.DEVNULL)
        kwargs.setdefault("stderr", subprocess.DEVNULL)
    return subprocess.run(args, **kwargs)


def is_frozen() -> bool:
    """Vrai pour l'exécutable compilé (Nuitka définit __compiled__, PyInstaller sys.frozen)."""
    return bool(getattr(sys, "frozen", False)) or "__compiled__" in globals()


def data_dir() -> Path:
    """Dossier de données de l'application (%LOCALAPPDATA%\\UNTECH Total Security)."""
    override = os.environ.get("UNTECH_HOME")
    if override:
        path = Path(override)
    elif IS_WINDOWS:
        path = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / APP_NAME
    else:
        path = Path.home() / ".local" / "share" / "untech-total-security"
    path.mkdir(parents=True, exist_ok=True)
    return path


def service_data_dir() -> Path:
    """Dossier du service (C:\\ProgramData\\UNTECH Total Security), partagé par tous les comptes."""
    override = os.environ.get("UNTECH_SERVICE_HOME")
    if override:
        path = Path(override)
    elif IS_WINDOWS:
        path = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / APP_DIR
    else:
        path = Path.home() / ".local" / "share" / "untech-total-security" / "service"
    path.mkdir(parents=True, exist_ok=True)
    return path


IPC_PORT = 47815          # service ⇄ interface (127.0.0.1, authentifié)
INSTANCE_PORT = 47816     # une seule interface à la fois par session


def user_profiles() -> list[Path]:
    """Dossiers personnels de tous les comptes (le service tourne en SYSTEM)."""
    if not IS_WINDOWS:
        return [Path.home()]
    base = Path(os.environ.get("SystemDrive", "C:") + "\\") / "Users"
    skip = {"public", "default", "default user", "all users", "defaultapppool"}
    try:
        return [p for p in base.iterdir() if p.is_dir() and p.name.lower() not in skip]
    except OSError:
        return []


def all_users_watched_folders() -> list[str]:
    paths = []
    for home in user_profiles():
        paths += [home / "Downloads", home / "Desktop", home / "OneDrive" / "Desktop",
                  home / "Téléchargements", home / "Bureau"]
    return _existing(paths)


def all_users_quick_roots() -> list[str]:
    paths = []
    for home in user_profiles():
        paths += [home / "Downloads", home / "Desktop", home / "Documents", home / "OneDrive" / "Desktop",
                  home / "AppData" / "Local" / "Temp",
                  home / "AppData" / "Roaming" / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"]
    if IS_WINDOWS:
        paths.append(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "Temp")
        if os.environ.get("PROGRAMDATA"):
            paths.append(Path(os.environ["PROGRAMDATA"]) / "Microsoft/Windows/Start Menu/Programs/StartUp")
    else:
        paths.append(Path(tempfile.gettempdir()))
    return _existing(paths)


def read_json(path: Path, default):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def atomic_write_json(path: Path, data) -> None:
    path = Path(path)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)


DEFAULT_SETTINGS = {
    "realtime_enabled": True,
    "auto_quarantine": True,
    "use_defender": True,
    "watched_folders": [],
    "last_scan": None,
    "last_scan_summary": None,
    "autostart": False,
    "auto_update": True,
    "pe_heuristics": True,
    "vt_key": None,
    "schedule": {"enabled": True, "frequency": "weekly", "weekday": 6, "time": "12:00", "mode": "quick"},
    "scheduled_last_run": None,
    "usb_scan": True,
    "exclusions": [],
    "allowed_hashes": [],
    "web_profile": "off",
    "outdated_count": None,
}


class Settings:
    def __init__(self, path: Path | None = None):
        self.path = Path(path) if path else data_dir() / "settings.json"
        self._lock = threading.Lock()
        stored = read_json(self.path, {})
        self.data = {**DEFAULT_SETTINGS, **(stored if isinstance(stored, dict) else {})}

    def get(self, key):
        return self.data.get(key, DEFAULT_SETTINGS.get(key))

    def set(self, key, value) -> None:
        with self._lock:
            self.data[key] = value
            atomic_write_json(self.path, self.data)


def _existing(paths) -> list[str]:
    seen, out = set(), []
    for p in paths:
        p = Path(p)
        key = str(p).lower()
        if key not in seen and p.is_dir():
            seen.add(key)
            out.append(str(p))
    return out


def default_watched_folders() -> list[str]:
    home = Path.home()
    return _existing([home / "Downloads", home / "Desktop", home / "OneDrive" / "Desktop",
                      home / "Téléchargements", home / "Bureau"])


def startup_folders() -> list[Path]:
    out = []
    if os.environ.get("APPDATA"):
        out.append(Path(os.environ["APPDATA"]) / "Microsoft/Windows/Start Menu/Programs/Startup")
    if os.environ.get("PROGRAMDATA"):
        out.append(Path(os.environ["PROGRAMDATA"]) / "Microsoft/Windows/Start Menu/Programs/StartUp")
    return out


def quick_scan_roots() -> list[str]:
    home = Path.home()
    return _existing([home / "Downloads", home / "Desktop", home / "Documents",
                      home / "OneDrive" / "Desktop", Path(tempfile.gettempdir()),
                      *startup_folders()])


def full_scan_roots() -> list[str]:
    if IS_WINDOWS:
        import string
        return [f"{letter}:\\" for letter in string.ascii_uppercase[2:]
                if os.path.exists(f"{letter}:\\")]
    return ["/"]
