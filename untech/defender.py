"""Utilisation du moteur Microsoft Defender (MpCmdRun.exe) comme second avis."""
from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

from .config import IS_WINDOWS, NO_WINDOW, run_cmd

_THREAT_RX = re.compile(r"Threat\s*:\s*(\S.*)")


def _version_key(p: Path):
    parts = re.findall(r"\d+", p.parent.name)
    return tuple(int(x) for x in parts)


def find_mpcmdrun() -> str | None:
    if not IS_WINDOWS:
        return None
    platform = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "Microsoft/Windows Defender/Platform"
    candidates = sorted(platform.glob("*/MpCmdRun.exe"), key=_version_key, reverse=True)
    fallback = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Windows Defender/MpCmdRun.exe"
    for c in [*candidates, fallback]:
        if c.is_file():
            return str(c)
    return None


def parse_threat(output: str) -> str:
    m = _THREAT_RX.search(output)
    return m.group(1).strip() if m else "Menace détectée par Microsoft Defender"


class Defender:
    def __init__(self, exe: str | None = None):
        self.exe = exe or find_mpcmdrun()

    @property
    def available(self) -> bool:
        return bool(self.exe)

    def scan_file(self, path, timeout: int = 120) -> str | None:
        """Renvoie le nom de la menace, ou None si le fichier est sain."""
        if not self.exe:
            return None
        try:
            r = run_cmd(
                [self.exe, "-Scan", "-ScanType", "3", "-File", str(path), "-DisableRemediation"],
                capture_output=True, text=True, errors="replace", timeout=timeout,
                creationflags=NO_WINDOW)
        except (OSError, subprocess.TimeoutExpired):
            return None
        if r.returncode == 2:
            return parse_threat(r.stdout + r.stderr)
        return None
