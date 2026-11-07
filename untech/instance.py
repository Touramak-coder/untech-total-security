"""Une seule interface par session : un second lancement se contente d'afficher la fenêtre existante."""
from __future__ import annotations

import getpass
import socket
import threading
import zlib
from typing import Callable

from .config import INSTANCE_PORT


def instance_port(user: str | None = None) -> int:
    user = user or getpass.getuser()
    return INSTANCE_PORT + zlib.crc32(user.lower().encode("utf-8")) % 2000


class SingleInstance:
    def __init__(self, port: int | None = None):
        self.port = port or instance_port()
        self.sock: socket.socket | None = None

    def acquire(self, on_show: Callable[[], None]) -> bool:
        """True si cette instance est la première ; sinon demande à la première de s'afficher."""
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.bind(("127.0.0.1", self.port))
        except OSError:
            s.close()
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=2) as c:
                    c.sendall(b"show")
            except OSError:
                pass
            return False
        s.listen(4)
        self.sock = s

        def loop():
            while True:
                try:
                    conn, _ = s.accept()
                except OSError:
                    return
                with conn:
                    conn.settimeout(2)
                    try:
                        if conn.recv(16).startswith(b"show"):
                            on_show()
                    except OSError:
                        pass
        threading.Thread(target=loop, daemon=True, name="untech-instance").start()
        return True

    def release(self) -> None:
        if self.sock:
            self.sock.close()
            self.sock = None
