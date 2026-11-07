"""Service Windows « UNTECH Total Security » : protection active dès le démarrage, même sans session ouverte.

Lancement :
  UntechTotalSecurity.exe --service           (par le Gestionnaire de services Windows)
  UntechTotalSecurity.exe --service-console   (diagnostic : même moteur, dans une console)
"""
from __future__ import annotations

import logging
import subprocess
import sys
import threading
from logging.handlers import RotatingFileHandler

from .config import APP_NAME, IPC_PORT, IS_WINDOWS, NO_WINDOW, VERSION, is_frozen, service_data_dir

SERVICE_NAME = "UntechTotalSecurity"
DESCRIPTION = ("Protection en temps réel, surveillance des programmes, analyses programmées, clés USB "
               "et mises à jour d'UNTECH Total Security.")


def secure_data_dir() -> None:
    """Dossier du service : lecture pour les utilisateurs, écriture pour SYSTEM et les administrateurs.
    La quarantaine n'est accessible qu'à SYSTEM et aux administrateurs."""
    if not IS_WINDOWS:
        return
    home = service_data_dir()
    rules = [(home, ["*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-32-545:(OI)(CI)RX"]),
             (home / "quarantine", ["*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"])]
    for path, grants in rules:
        path.mkdir(parents=True, exist_ok=True)
        subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r", *grants],
                       capture_output=True, creationflags=NO_WINDOW)


def setup_logging(home=None) -> logging.Logger:
    """Journal du service : logs\\service.log (1 Mo × 3 fichiers)."""
    log = logging.getLogger("untech.service")
    if log.handlers:
        return log
    folder = (home or service_data_dir()) / "logs"
    folder.mkdir(parents=True, exist_ok=True)
    handler = RotatingFileHandler(folder / "service.log", maxBytes=1_000_000, backupCount=3, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s", "%Y-%m-%d %H:%M:%S"))
    log.addHandler(handler)
    log.setLevel(logging.INFO)
    return log


def event_log(message: str, error: bool = False) -> None:
    """Message dans l'Observateur d'événements (journal Application, source « UNTECH Total Security »)."""
    if not IS_WINDOWS:
        return
    try:
        import ctypes
        from ctypes import wintypes
        adv = ctypes.WinDLL("advapi32")
        adv.RegisterEventSourceW.restype = wintypes.HANDLE
        adv.RegisterEventSourceW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
        adv.ReportEventW.argtypes = [wintypes.HANDLE, wintypes.WORD, wintypes.WORD, wintypes.DWORD,
                                     wintypes.LPVOID, wintypes.WORD, wintypes.DWORD,
                                     ctypes.POINTER(wintypes.LPCWSTR), wintypes.LPVOID]
        adv.DeregisterEventSource.argtypes = [wintypes.HANDLE]
        h = adv.RegisterEventSourceW(None, APP_NAME)
        if h:
            strings = (wintypes.LPCWSTR * 1)(message)
            adv.ReportEventW(h, 0x0001 if error else 0x0004, 0, 1000, None, 1, 0, strings, None)
            adv.DeregisterEventSource(h)
    except Exception:  # noqa: BLE001
        pass


def run(stop: threading.Event) -> None:
    """Corps du service : moteur de protection + serveur de communication."""
    from .core import ProtectionCore
    from .ipc import CoreServer, make_verifier, write_ipc_config
    secure_data_dir()
    home = service_data_dir()
    log = setup_logging(home)
    log.info("Démarrage de %s %s (%s)", APP_NAME, VERSION, sys.executable)
    core = ProtectionCore(home, service_mode=True, logger=log)
    cfg = write_ipc_config(home, IPC_PORT)
    verify = make_verifier(sys.executable, IPC_PORT) if (IS_WINDOWS and is_frozen()) else None
    server = CoreServer(core, IPC_PORT, bytes.fromhex(cfg["key"]), verify=verify)
    server.start()
    core.start()
    log.info("Service prêt (port %s, autoprotection %s)", IPC_PORT, "active" if verify else "inactive")
    try:
        stop.wait()
    finally:
        log.info("Arrêt du service")
        server.stop()
        core.stop()


def run_console() -> int:
    stop = threading.Event()
    print(f"{APP_NAME} – service en mode console (Ctrl+C pour arrêter)")
    t = threading.Thread(target=run, args=(stop,), daemon=True)
    t.start()
    try:
        while t.is_alive():
            t.join(0.5)
    except KeyboardInterrupt:
        stop.set()
        t.join(10)
    return 0


def main(argv: list[str]) -> int:
    if "--service-console" in argv or not IS_WINDOWS:
        return run_console()
    log = setup_logging()
    log.info("Lancement par le Gestionnaire de services : %s", " ".join(argv))

    def note(msg: str) -> None:
        log.info(msg)
        event_log(f"{APP_NAME} : {msg}", error="Erreur" in msg)
    try:
        from .winservice import NotStartedBySCM, ServiceHost
        try:
            ServiceHost(SERVICE_NAME, run, log=note).run()
        except NotStartedBySCM as exc:
            log.warning(str(exc))
            return 2
    except Exception:  # noqa: BLE001
        import traceback
        note("Erreur au lancement du service :\n" + traceback.format_exc())
        return 1
    return 0
