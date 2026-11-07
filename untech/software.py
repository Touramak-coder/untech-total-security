"""Logiciels obsolètes (winget) et état de Windows Update."""
from __future__ import annotations

import re
import shutil
import subprocess
from dataclasses import dataclass

from .config import IS_WINDOWS, NO_WINDOW

AGREEMENTS = ["--accept-source-agreements", "--accept-package-agreements", "--disable-interactivity"]


@dataclass
class Upgrade:
    name: str
    id: str
    version: str
    available: str
    source: str = ""


class WingetError(Exception):
    pass


def winget_path() -> str | None:
    return shutil.which("winget") if IS_WINDOWS else None


def _clean(line: str) -> str:
    # winget affiche une animation de progression avec des retours chariot
    return line.rsplit("\r", 1)[-1].rstrip()


def parse_upgrade_table(text: str) -> list[Upgrade]:
    """Analyse le tableau de « winget upgrade » (quelle que soit la langue de Windows)."""
    lines = [_clean(l) for l in text.splitlines()]
    out: list[Upgrade] = []
    i = 0
    while i < len(lines):
        if re.fullmatch(r"-{10,}", lines[i].strip()) and i > 0:
            header = lines[i - 1]
            starts = [m.start() for m in re.finditer(r"\S+", header)]
            if len(starts) < 4:
                i += 1
                continue
            i += 1
            while i < len(lines) and lines[i].strip():
                row = lines[i]
                if len(row) < starts[3]:                 # ligne de résumé (« 3 mises à niveau… »)
                    break
                cells = [row[a:b].strip() for a, b in zip(starts, starts[1:] + [None])]
                if len(cells) >= 4 and cells[1] and " " not in cells[1]:
                    out.append(Upgrade(cells[0], cells[1], cells[2], cells[3],
                                       cells[4] if len(cells) > 4 else ""))
                i += 1
            continue
        i += 1
    return out


def list_upgrades(timeout: int = 180) -> list[Upgrade]:
    exe = winget_path()
    if not exe:
        raise WingetError("winget est introuvable : installez « App Installer » depuis le Microsoft Store.")
    try:
        r = subprocess.run([exe, "upgrade", "--include-unknown", "--accept-source-agreements",
                            "--disable-interactivity"], capture_output=True, timeout=timeout,
                           creationflags=NO_WINDOW)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise WingetError(f"winget ne répond pas : {exc}") from exc
    text = r.stdout.decode("utf-8", errors="replace")
    return parse_upgrade_table(text)


def upgrade(package_id: str | None, timeout: int = 1800) -> bool:
    """Met à jour un logiciel (ou tous si package_id est None). Renvoie True si winget a réussi."""
    exe = winget_path()
    if not exe:
        raise WingetError("winget est introuvable.")
    target = ["--all", "--include-unknown"] if package_id is None else ["--id", package_id, "--exact"]
    try:
        r = subprocess.run([exe, "upgrade", *target, "--silent", *AGREEMENTS], capture_output=True,
                           timeout=timeout, creationflags=NO_WINDOW)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise WingetError(f"Échec de la mise à jour : {exc}") from exc
    return r.returncode == 0


def windows_update_last_install() -> str | None:
    """Date de la dernière installation réussie de mises à jour Windows (ISO), si connue."""
    if not IS_WINDOWS:
        return None
    cmd = ("$d = (New-Object -ComObject Microsoft.Update.AutoUpdate).Results.LastInstallationSuccessDate; "
           "if ($d) { $d.ToString('s') }")
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", cmd],
                           capture_output=True, text=True, errors="replace", timeout=30,
                           creationflags=NO_WINDOW)
    except (OSError, subprocess.TimeoutExpired):
        return None
    value = r.stdout.strip()
    return value or None
