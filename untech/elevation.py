"""Exécution de commandes PowerShell avec les droits administrateur (invite UAC)."""
from __future__ import annotations

import base64
import subprocess

from .config import IS_WINDOWS, NO_WINDOW, run_cmd


class ElevationError(Exception):
    pass


def ps_quote(value: str) -> str:
    """Chaîne PowerShell entre apostrophes, échappée."""
    return "'" + str(value).replace("'", "''") + "'"


def is_admin() -> bool:
    if not IS_WINDOWS:
        return False
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:  # noqa: BLE001
        return False


def _encode(script: str) -> str:
    full = "$ErrorActionPreference = 'Stop'\ntry {\n" + script + "\n} catch { exit 1 }\nexit 0"
    return base64.b64encode(full.encode("utf-16-le")).decode("ascii")


def run_elevated(script: str, timeout: int = 180) -> None:
    """Exécute le script PowerShell en administrateur. Lève ElevationError en cas d'échec ou de refus."""
    if not IS_WINDOWS:
        raise ElevationError("Fonction disponible uniquement sous Windows.")
    enc = _encode(script)
    base = ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass"]
    if is_admin():
        cmd = base + ["-EncodedCommand", enc]
    else:
        outer = ("$p = Start-Process powershell -Verb RunAs -WindowStyle Hidden -Wait -PassThru "
                 "-ArgumentList '-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass',"
                 f"'-EncodedCommand','{enc}'; exit $p.ExitCode")
        cmd = base + ["-Command", outer]
    try:
        r = run_cmd(cmd, capture_output=True, timeout=timeout, creationflags=NO_WINDOW)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ElevationError(f"Échec de l'opération : {exc}") from exc
    if r.returncode != 0:
        raise ElevationError("Opération annulée ou refusée : les droits administrateur sont nécessaires.")
