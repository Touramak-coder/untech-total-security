"""Communication interface ⇄ service.

Connexion TCP limitée à 127.0.0.1, authentifiée par une clé secrète (défi HMAC de
multiprocessing.connection). Les actions qui réduisent la protection ne sont acceptées que si le
programme appelant est l'interface officielle installée dans Program Files (autoprotection).
"""
from __future__ import annotations

import os
import secrets
import socket
import struct
import subprocess
import threading
from multiprocessing import AuthenticationError
from multiprocessing.connection import Client, Listener
from pathlib import Path
from typing import Callable

from .config import IPC_PORT, IS_WINDOWS, NO_WINDOW, atomic_write_json, read_json, service_data_dir, run_cmd
from .core import PRIVILEGED, PUBLIC


class RemoteError(Exception):
    """Erreur levée par le service et transmise à l'interface."""


class ServiceUnavailable(Exception):
    pass


def ipc_file(home: Path | None = None) -> Path:
    return (home or service_data_dir()) / "ipc.json"


def write_ipc_config(home: Path | None = None, port: int = IPC_PORT) -> dict:
    cfg = {"port": port, "key": secrets.token_hex(32)}
    atomic_write_json(ipc_file(home), cfg)
    return cfg


def read_ipc_config(home: Path | None = None) -> dict | None:
    cfg = read_json(ipc_file(home), None)
    return cfg if isinstance(cfg, dict) and "port" in cfg and "key" in cfg else None


# ------------------------------------------------------- identité de l'appelant
def tcp_client_pid(client_port: int, server_port: int) -> int | None:
    """PID du processus propriétaire de la connexion 127.0.0.1:client_port → server_port (Windows)."""
    if not IS_WINDOWS:
        return None
    import ctypes
    iphlpapi = ctypes.windll.iphlpapi
    size = ctypes.c_ulong(0)
    iphlpapi.GetExtendedTcpTable(None, ctypes.byref(size), False, 2, 5, 0)   # AF_INET, OWNER_PID_ALL
    buf = ctypes.create_string_buffer(size.value + 4096)
    size = ctypes.c_ulong(len(buf))
    if iphlpapi.GetExtendedTcpTable(buf, ctypes.byref(size), False, 2, 5, 0) != 0:
        return None
    return find_owner(buf.raw, client_port, server_port)


def find_owner(table: bytes, client_port: int, server_port: int) -> int | None:
    """Analyse un MIB_TCPTABLE_OWNER_PID (lignes de 6 DWORD)."""
    count = struct.unpack_from("<I", table, 0)[0]
    for i in range(count):
        _state, _la, lport, _ra, rport, pid = struct.unpack_from("<6I", table, 4 + i * 24)
        if socket.ntohs(lport & 0xFFFF) == client_port and socket.ntohs(rport & 0xFFFF) == server_port:
            return pid
    return None


def process_path(pid: int) -> str | None:
    if not IS_WINDOWS:
        return None
    from .procmon import list_processes
    return list_processes().get(pid)


def canonical(path: str) -> str:
    """Chemin comparable : forme longue (pas de « PROGRA~1 »), absolue, sans casse."""
    try:
        path = os.path.realpath(path)
    except OSError:
        path = os.path.abspath(path)
    return os.path.normcase(path)


def make_verifier(allowed_exe: str, server_port: int) -> Callable[[tuple], bool]:
    allowed = canonical(allowed_exe)

    def verify(address: tuple) -> bool:
        pid = tcp_client_pid(address[1], server_port)
        path = process_path(pid) if pid else None
        return bool(path) and canonical(path) == allowed
    return verify


# ------------------------------------------------------------------- serveur
class CoreServer:
    def __init__(self, core, port: int, authkey: bytes, verify: Callable[[tuple], bool] | None = None,
                 host: str = "127.0.0.1"):
        self.core = core
        self.verify = verify
        self.listener = Listener((host, port), authkey=authkey)
        self.address = self.listener.address
        self._stop = threading.Event()
        self._conns: set = set()
        self._conns_lock = threading.Lock()
        self._thread = threading.Thread(target=self._accept_loop, daemon=True, name="untech-ipc")

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        try:
            self.listener.close()
        except OSError:
            pass
        with self._conns_lock:
            conns, self._conns = list(self._conns), set()
        for conn in conns:
            try:
                conn.close()
            except OSError:
                pass

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn = self.listener.accept()          # défi d'authentification inclus
                peer = self.listener.last_accepted
            except Exception:  # noqa: BLE001 – clé invalide, connexion interrompue, arrêt
                if self._stop.is_set():
                    return
                continue
            threading.Thread(target=self._serve, args=(conn, peer), daemon=True).start()

    def _serve(self, conn, peer) -> None:
        with self._conns_lock:
            self._conns.add(conn)
        try:
            while not self._stop.is_set():
                try:
                    msg = conn.recv()
                    conn.send(self.dispatch(msg, peer))
                except (EOFError, OSError, TypeError):
                    return
        finally:
            with self._conns_lock:
                self._conns.discard(conn)
            try:
                conn.close()
            except OSError:
                pass

    def dispatch(self, msg, peer) -> dict:
        try:
            method = msg.get("m")
            if method not in PUBLIC:
                return {"err": f"Méthode inconnue : {method}", "type": "ValueError"}
            if method in PRIVILEGED and self.verify is not None and not self.verify(peer):
                return {"err": "Action refusée : seule l'interface UNTECH Total Security peut modifier "
                               "la protection.", "type": "PermissionError"}
            result = getattr(self.core, method)(*msg.get("a", ()), **msg.get("k", {}))
            return {"ok": result}
        except Exception as exc:  # noqa: BLE001
            return {"err": str(exc), "type": type(exc).__name__}


# ------------------------------------------------------------------- client
class RemoteCore:
    """Même interface que ProtectionCore, mais chaque appel est exécuté par le service."""

    def __init__(self, port: int, authkey: bytes, host: str = "127.0.0.1", timeout: float = 5.0):
        self.address = (host, port)
        self.authkey = authkey
        self.timeout = timeout
        self._local = threading.local()
        self.service_mode = True

    def _conn(self):
        conn = getattr(self._local, "conn", None)
        if conn is None:
            # sonde rapide : Client() n'a pas de délai d'attente, et un délai posé sur le socket
            # le rendrait non bloquant après transfert à multiprocessing.
            try:
                socket.create_connection(self.address, timeout=self.timeout).close()
                conn = Client(self.address, authkey=self.authkey)
            except AuthenticationError as exc:
                # le service a redémarré avec une nouvelle clé : il faut relire ipc.json
                raise ServiceUnavailable("Clé de connexion périmée (service redémarré).") from exc
            except (OSError, EOFError) as exc:
                raise ServiceUnavailable(f"Service UNTECH injoignable : {exc}") from exc
            self._local.conn = conn
        return conn

    def call(self, method: str, *args, **kwargs):
        for attempt in (1, 2):
            conn = self._conn()
            try:
                conn.send({"m": method, "a": args, "k": kwargs})
                reply = conn.recv()
                break
            except (OSError, EOFError) as exc:
                self._local.conn = None
                if attempt == 2:
                    raise ServiceUnavailable(f"Service UNTECH injoignable : {exc}") from exc
        if "err" in reply:
            raise RemoteError(reply["err"])
        return reply["ok"]

    def __getattr__(self, name: str):
        if name not in PUBLIC:
            raise AttributeError(name)
        return lambda *a, **k: self.call(name, *a, **k)


def connect_service(home: Path | None = None) -> RemoteCore | None:
    """RemoteCore si le service répond, sinon None."""
    cfg = read_ipc_config(home)
    if not cfg:
        return None
    remote = RemoteCore(cfg["port"], bytes.fromhex(cfg["key"]), timeout=3.0)
    try:
        remote.ping()
        return remote
    except Exception:  # noqa: BLE001 – service absent, arrêté ou clé périmée
        return None


def service_state() -> str | None:
    """État du service Windows (« RUNNING », « STOPPED »…) ou None s'il n'est pas installé."""
    if not IS_WINDOWS:
        return None
    try:
        r = run_cmd(["sc", "query", "UntechTotalSecurity"], capture_output=True, text=True,
                           errors="replace", timeout=10, creationflags=NO_WINDOW)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode == 1060:
        return None
    for word in ("RUNNING", "STOPPED", "START_PENDING", "STOP_PENDING", "PAUSED"):
        if word in r.stdout:
            return word
    return "UNKNOWN"
