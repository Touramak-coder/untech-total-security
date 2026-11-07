"""Hôte de service Windows en ctypes pur (sans pywin32).

Le Gestionnaire de contrôle des services (SCM) lance « UntechTotalSecurity.exe --service ».
Le programme appelle StartServiceCtrlDispatcherW ; Windows appelle alors ServiceMain dans un nouveau
thread, et le gestionnaire de contrôle (arrêt, extinction) dans le thread du répartiteur.
"""
from __future__ import annotations

import ctypes
import threading
from typing import Callable

# États et contrôles (winsvc.h)
SERVICE_WIN32_OWN_PROCESS = 0x10
SERVICE_STOPPED, SERVICE_START_PENDING, SERVICE_STOP_PENDING, SERVICE_RUNNING = 1, 2, 3, 4
SERVICE_ACCEPT_STOP, SERVICE_ACCEPT_SHUTDOWN = 0x1, 0x4
SERVICE_CONTROL_STOP, SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN = 1, 4, 5
NO_ERROR = 0
ERROR_CALL_NOT_IMPLEMENTED = 120
ERROR_SERVICE_SPECIFIC_ERROR = 1066
ERROR_FAILED_SERVICE_CONTROLLER_CONNECT = 1063


class NotStartedBySCM(RuntimeError):
    """Le programme a été lancé avec --service hors du Gestionnaire de services."""


class Win32ServiceApi:
    """Accès aux fonctions du SCM (advapi32). Isolé pour pouvoir être remplacé dans les tests."""

    def __init__(self):
        from ctypes import POINTER, Structure, WINFUNCTYPE, wintypes

        class SERVICE_STATUS(Structure):
            _fields_ = [("dwServiceType", wintypes.DWORD), ("dwCurrentState", wintypes.DWORD),
                        ("dwControlsAccepted", wintypes.DWORD), ("dwWin32ExitCode", wintypes.DWORD),
                        ("dwServiceSpecificExitCode", wintypes.DWORD), ("dwCheckPoint", wintypes.DWORD),
                        ("dwWaitHint", wintypes.DWORD)]

        self.MAIN = WINFUNCTYPE(None, wintypes.DWORD, POINTER(wintypes.LPWSTR))
        self.HANDLER = WINFUNCTYPE(wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                                   wintypes.LPVOID)

        class SERVICE_TABLE_ENTRYW(Structure):
            _fields_ = [("lpServiceName", wintypes.LPWSTR), ("lpServiceProc", self.MAIN)]

        self.SERVICE_STATUS = SERVICE_STATUS
        self.SERVICE_TABLE_ENTRYW = SERVICE_TABLE_ENTRYW
        adv = ctypes.WinDLL("advapi32", use_last_error=True)
        adv.StartServiceCtrlDispatcherW.argtypes = [POINTER(SERVICE_TABLE_ENTRYW)]
        adv.StartServiceCtrlDispatcherW.restype = wintypes.BOOL
        adv.RegisterServiceCtrlHandlerExW.argtypes = [wintypes.LPCWSTR, self.HANDLER, wintypes.LPVOID]
        adv.RegisterServiceCtrlHandlerExW.restype = wintypes.HANDLE
        adv.SetServiceStatus.argtypes = [wintypes.HANDLE, POINTER(SERVICE_STATUS)]
        adv.SetServiceStatus.restype = wintypes.BOOL
        self.adv = adv
        self._keep: list = []                      # les rappels ctypes doivent rester référencés

    def dispatch(self, name: str, service_main: Callable[[int, object], None]) -> None:
        cb = self.MAIN(service_main)
        self._keep.append(cb)
        table = (self.SERVICE_TABLE_ENTRYW * 2)()
        table[0].lpServiceName = name
        table[0].lpServiceProc = cb
        if not self.adv.StartServiceCtrlDispatcherW(table):          # bloque jusqu'à l'arrêt du service
            err = ctypes.get_last_error()
            if err == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT:
                raise NotStartedBySCM("Ce programme doit être démarré par le Gestionnaire de services Windows.")
            raise OSError(err, f"StartServiceCtrlDispatcherW a échoué ({err})")

    def register(self, name: str, handler: Callable[[int, int, object, object], int]):
        cb = self.HANDLER(handler)
        self._keep.append(cb)
        handle = self.adv.RegisterServiceCtrlHandlerExW(name, cb, None)
        if not handle:
            raise OSError(ctypes.get_last_error(), "RegisterServiceCtrlHandlerExW a échoué")
        return handle

    def set_status(self, handle, state: int, accepted: int, exit_code: int, specific: int,
                   checkpoint: int, wait_hint: int) -> None:
        st = self.SERVICE_STATUS(SERVICE_WIN32_OWN_PROCESS, state, accepted, exit_code, specific,
                                 checkpoint, wait_hint)
        self.adv.SetServiceStatus(handle, ctypes.byref(st))


class ServiceHost:
    """Exécute `body(stop_event)` comme service Windows, en déclarant correctement chaque état au SCM."""

    def __init__(self, name: str, body: Callable[[threading.Event], None], api=None,
                 log: Callable[[str], None] | None = None):
        self.name = name
        self.body = body
        self.api = api if api is not None else Win32ServiceApi()
        self.log = log or (lambda msg: None)
        self.stop_event = threading.Event()
        self.handle = None
        self.state = SERVICE_STOPPED
        self.exit_code = 0
        self._checkpoint = 0
        self._lock = threading.Lock()

    def _set(self, state: int, wait_hint: int = 0) -> None:
        with self._lock:
            pending = state in (SERVICE_START_PENDING, SERVICE_STOP_PENDING)
            self._checkpoint = self._checkpoint + 1 if pending else 0
            accepted = 0 if state == SERVICE_START_PENDING else SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
            if state == SERVICE_STOPPED:
                accepted = 0
            exit_code, specific = NO_ERROR, 0
            if state == SERVICE_STOPPED and self.exit_code:
                exit_code, specific = ERROR_SERVICE_SPECIFIC_ERROR, self.exit_code
            self.state = state
            self.api.set_status(self.handle, state, accepted, exit_code, specific, self._checkpoint, wait_hint)

    def handler(self, control: int, event_type: int = 0, event_data=None, context=None) -> int:
        try:
            return self._handle(control)
        except Exception as exc:  # noqa: BLE001 – une exception ne doit jamais remonter dans le SCM
            self.log(f"Erreur du gestionnaire de contrôle : {exc!r}")
            return NO_ERROR

    def _handle(self, control: int) -> int:
        if control in (SERVICE_CONTROL_STOP, SERVICE_CONTROL_SHUTDOWN):
            self.log("Arrêt demandé par Windows")
            self._set(SERVICE_STOP_PENDING, wait_hint=30_000)
            self.stop_event.set()
            return NO_ERROR
        if control == SERVICE_CONTROL_INTERROGATE:
            return NO_ERROR
        return ERROR_CALL_NOT_IMPLEMENTED

    def service_main(self, argc: int = 0, argv=None) -> None:
        try:
            self.handle = self.api.register(self.name, self.handler)
        except OSError as exc:
            self.log(f"Enregistrement auprès du SCM impossible : {exc}")
            return
        self._set(SERVICE_START_PENDING, wait_hint=60_000)
        worker = threading.Thread(target=self._run_body, daemon=True, name="untech-service-body")
        worker.start()
        self._set(SERVICE_RUNNING)
        self.log("Service démarré")
        while worker.is_alive():
            worker.join(1.0)
            if self.stop_event.is_set() and self.state == SERVICE_STOP_PENDING:
                self._set(SERVICE_STOP_PENDING, wait_hint=30_000)      # signe de vie pendant l'arrêt
        self._set(SERVICE_STOPPED)
        self.log("Service arrêté" + (f" (code {self.exit_code})" if self.exit_code else ""))

    def _run_body(self) -> None:
        try:
            self.body(self.stop_event)
        except Exception:  # noqa: BLE001 – le SCM relancera le service (actions de récupération)
            import traceback
            self.exit_code = 1
            self.log("Erreur fatale du service :\n" + traceback.format_exc())
        finally:
            self.stop_event.set()

    def run(self) -> None:
        self.api.dispatch(self.name, self.service_main)
