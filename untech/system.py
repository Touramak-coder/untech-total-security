"""Informations et réglages système Windows : pare-feu, Defender, démarrage, accès à distance."""
from __future__ import annotations

import csv
import io
import json
import os
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

from .config import (APP_NAME, IS_WINDOWS, NO_WINDOW, atomic_write_json, data_dir, is_frozen, read_json,
                     startup_folders)

RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_KEY_WOW = r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"


def _powershell_json(command: str, timeout: int = 40):
    if not IS_WINDOWS:
        return None
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                            f"{command} | ConvertTo-Json -Compress"],
                           capture_output=True, text=True, errors="replace",
                           timeout=timeout, creationflags=NO_WINDOW)
        return json.loads(r.stdout) if r.stdout.strip() else None
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None


def firewall_profiles() -> dict[str, bool] | None:
    data = _powershell_json(
        "Get-NetFirewallProfile | Select-Object Name,@{n='Enabled';e={[string]$_.Enabled}}")
    if data is None:
        return None
    if isinstance(data, dict):
        data = [data]
    names = {"Domain": "Domaine", "Private": "Privé", "Public": "Public"}
    return {names.get(d["Name"], d["Name"]): str(d["Enabled"]).lower() == "true" for d in data}


def defender_status() -> dict | None:
    return _powershell_json(
        "Get-MpComputerStatus | Select-Object AMServiceEnabled,AntivirusEnabled,"
        "RealTimeProtectionEnabled,AntivirusSignatureAge,QuickScanAge")


# ------------------------------------------------------------- démarrage
@dataclass
class StartupItem:
    name: str
    command: str
    location: str
    kind: str          # "reg" ou "folder"
    hive: str = ""     # "HKCU" / "HKLM"
    key: str = ""
    path: str = ""


def _hive(name):
    import winreg
    return winreg.HKEY_CURRENT_USER if name == "HKCU" else winreg.HKEY_LOCAL_MACHINE


def startup_items() -> list[StartupItem]:
    items: list[StartupItem] = []
    if IS_WINDOWS:
        import winreg
        for hive, key in (("HKCU", RUN_KEY), ("HKLM", RUN_KEY), ("HKLM", RUN_KEY_WOW)):
            try:
                with winreg.OpenKey(_hive(hive), key) as k:
                    i = 0
                    while True:
                        try:
                            name, value, _t = winreg.EnumValue(k, i)
                        except OSError:
                            break
                        items.append(StartupItem(name, str(value), f"Registre {hive}", "reg", hive, key))
                        i += 1
            except OSError:
                continue
    for folder in startup_folders():
        if folder.is_dir():
            for f in folder.iterdir():
                if f.is_file() and f.name.lower() != "desktop.ini":
                    items.append(StartupItem(f.stem, str(f), "Dossier Démarrage", "folder", path=str(f)))
    return items


def _backup_path() -> Path:
    return data_dir() / "startup_disabled.json"


def disabled_startup_items() -> list[StartupItem]:
    return [StartupItem(**d) for d in read_json(_backup_path(), [])]


def disable_startup_item(item: StartupItem) -> None:
    store = data_dir() / "startup_disabled"
    if item.kind == "reg":
        import winreg
        with winreg.OpenKey(_hive(item.hive), item.key, 0, winreg.KEY_SET_VALUE) as k:
            winreg.DeleteValue(k, item.name)
    else:
        store.mkdir(exist_ok=True)
        dest = store / Path(item.path).name
        shutil.move(item.path, dest)
    saved = read_json(_backup_path(), [])
    saved.append(asdict(item))
    atomic_write_json(_backup_path(), saved)


def restore_startup_item(item: StartupItem) -> None:
    if item.kind == "reg":
        import winreg
        with winreg.CreateKeyEx(_hive(item.hive), item.key, 0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, item.name, 0, winreg.REG_SZ, item.command)
    else:
        src = data_dir() / "startup_disabled" / Path(item.path).name
        shutil.move(str(src), item.path)
    saved = [d for d in read_json(_backup_path(), []) if d != asdict(item)]
    atomic_write_json(_backup_path(), saved)


def app_command() -> str:
    if is_frozen():
        return f'"{sys.executable}" --minimized'
    pyw = Path(sys.executable).with_name("pythonw.exe")
    exe = pyw if pyw.exists() else Path(sys.executable)
    return f'"{exe}" -m untech --minimized'


def set_autostart(enabled: bool) -> None:
    if not IS_WINDOWS:
        return
    import winreg
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
        if enabled:
            winreg.SetValueEx(k, APP_NAME, 0, winreg.REG_SZ, app_command())
        else:
            try:
                winreg.DeleteValue(k, APP_NAME)
            except FileNotFoundError:
                pass


# ------------------------------------------------------ accès à distance
REMOTE_TOOLS = {
    "teamviewer.exe": "TeamViewer", "teamviewer_service.exe": "TeamViewer",
    "anydesk.exe": "AnyDesk", "rustdesk.exe": "RustDesk",
    "ammyy_admin.exe": "Ammyy Admin", "aa_v3.exe": "Ammyy Admin",
    "screenconnect.clientservice.exe": "ScreenConnect / ConnectWise",
    "screenconnect.windowsclient.exe": "ScreenConnect / ConnectWise",
    "logmein.exe": "LogMeIn", "lmiguardiansvc.exe": "LogMeIn",
    "tvnserver.exe": "TightVNC", "winvnc.exe": "VNC", "vncserver.exe": "RealVNC",
    "uvnc_service.exe": "UltraVNC", "rutserv.exe": "Remote Utilities",
    "rfusclient.exe": "Remote Utilities", "supremo.exe": "Supremo",
    "supremoservice.exe": "Supremo", "srserver.exe": "Splashtop",
    "srservice.exe": "Splashtop", "ateraagent.exe": "Atera",
    "remoting_host.exe": "Bureau à distance Chrome", "quickassist.exe": "Assistance rapide Windows",
    "client32.exe": "NetSupport Manager", "dwrcs.exe": "DameWare", "radmin.exe": "Radmin",
    "rserver3.exe": "Radmin", "meshagent.exe": "MeshCentral", "zohoassist.exe": "Zoho Assist",
}


def running_processes() -> list[str]:
    if not IS_WINDOWS:
        return []
    try:
        r = subprocess.run(["tasklist", "/fo", "csv", "/nh"], capture_output=True, text=True,
                           errors="replace", timeout=30, creationflags=NO_WINDOW)
    except (OSError, subprocess.TimeoutExpired):
        return []
    return [row[0] for row in csv.reader(io.StringIO(r.stdout)) if row]


def rdp_enabled() -> bool | None:
    if not IS_WINDOWS:
        return None
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"SYSTEM\CurrentControlSet\Control\Terminal Server") as k:
            value, _ = winreg.QueryValueEx(k, "fDenyTSConnections")
            return value == 0
    except OSError:
        return None


def remote_access_findings(processes: list[str] | None = None, rdp: bool | None = None) -> list[tuple[str, str]]:
    """Liste de (outil, détail) des moyens de prise de contrôle à distance actifs."""
    procs = running_processes() if processes is None else processes
    rdp = rdp_enabled() if rdp is None and processes is None else rdp
    found: dict[str, set[str]] = {}
    for p in procs:
        tool = REMOTE_TOOLS.get(p.lower())
        if tool:
            found.setdefault(tool, set()).add(p)
    out = [(tool, "Processus actif : " + ", ".join(sorted(ps))) for tool, ps in sorted(found.items())]
    if rdp:
        out.append(("Bureau à distance Windows (RDP)", "Les connexions à distance sont autorisées"))
    return out


def open_in_explorer(path) -> None:
    if IS_WINDOWS:
        os.startfile(str(path))  # type: ignore[attr-defined]


# --------------------------------------------------- session et processus
def idle_seconds() -> float:
    """Secondes depuis la dernière action clavier/souris."""
    if not IS_WINDOWS:
        return 0.0
    import ctypes

    class LASTINPUTINFO(ctypes.Structure):
        _fields_ = [("cbSize", ctypes.c_uint), ("dwTime", ctypes.c_uint)]

    info = LASTINPUTINFO()
    info.cbSize = ctypes.sizeof(info)
    if not ctypes.windll.user32.GetLastInputInfo(ctypes.byref(info)):
        return 0.0
    return (ctypes.windll.kernel32.GetTickCount() - info.dwTime) / 1000.0


def lock_workstation() -> None:
    if IS_WINDOWS:
        import ctypes
        ctypes.windll.user32.LockWorkStation()


def kill_process(image_name: str) -> bool:
    if not IS_WINDOWS:
        return False
    try:
        r = subprocess.run(["taskkill", "/F", "/T", "/IM", image_name], capture_output=True,
                           timeout=30, creationflags=NO_WINDOW)
        return r.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False
