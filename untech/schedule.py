"""Analyses programmées et détection des clés USB."""
from __future__ import annotations

import string
from datetime import datetime, timedelta

from .config import IS_WINDOWS

DEFAULT_SCHEDULE = {"enabled": True, "frequency": "weekly", "weekday": 6, "time": "12:00", "mode": "quick"}
WEEKDAYS = ["lundi", "mardi", "mercredi", "jeudi", "vendredi", "samedi", "dimanche"]


def last_slot(now: datetime, cfg: dict) -> datetime:
    """Dernière échéance programmée antérieure ou égale à `now`."""
    h, m = (int(x) for x in cfg.get("time", "12:00").split(":"))
    slot = now.replace(hour=h, minute=m, second=0, microsecond=0)
    if cfg.get("frequency") == "daily":
        return slot if slot <= now else slot - timedelta(days=1)
    days_back = (now.weekday() - int(cfg.get("weekday", 6))) % 7
    slot -= timedelta(days=days_back)
    return slot if slot <= now else slot - timedelta(days=7)


def is_due(now: datetime, cfg: dict, last_run: str | None) -> bool:
    """Vrai si une analyse programmée doit être lancée (y compris en rattrapage si le PC était éteint)."""
    if not cfg.get("enabled"):
        return False
    slot = last_slot(now, cfg)
    if not last_run:
        return True
    try:
        return datetime.fromisoformat(last_run) < slot
    except ValueError:
        return True


def describe(cfg: dict) -> str:
    if not cfg.get("enabled"):
        return "Aucune analyse programmée"
    kind = "rapide" if cfg.get("mode") == "quick" else "complète"
    when = ("tous les jours" if cfg.get("frequency") == "daily"
            else f"chaque {WEEKDAYS[int(cfg.get('weekday', 6))]}")
    return f"Analyse {kind} {when} à {cfg.get('time', '12:00')}"


def removable_drives() -> set[str]:
    """Lettres des lecteurs amovibles branchés (clés USB, cartes mémoire)."""
    if not IS_WINDOWS:
        return set()
    import ctypes
    k32 = ctypes.windll.kernel32
    mask = k32.GetLogicalDrives()
    out = set()
    for i, letter in enumerate(string.ascii_uppercase):
        if mask & (1 << i) and letter not in "AB":
            if k32.GetDriveTypeW(f"{letter}:\\") == 2:          # DRIVE_REMOVABLE
                out.add(f"{letter}:\\")
    return out


def new_drives(previous: set[str] | None, current: set[str]) -> set[str]:
    """Lecteurs apparus depuis le dernier relevé (aucun au premier relevé)."""
    return set() if previous is None else current - previous
