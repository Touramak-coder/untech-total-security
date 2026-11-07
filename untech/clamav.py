"""ClamAV (facultatif) : antivirus libre, interrogé via son service clamd (protocole INSTREAM)."""
from __future__ import annotations

import socket
import struct
import time
from pathlib import Path

CHUNK = 64 * 1024
MAX_SIZE = 25 * 1024 * 1024        # StreamMaxLength par défaut de clamd


class ClamAV:
    def __init__(self, host: str = "127.0.0.1", port: int = 3310, timeout: float = 30.0):
        self.host, self.port, self.timeout = host, port, timeout
        self._checked_at = 0.0
        self._available = False

    def _connect(self) -> socket.socket:
        return socket.create_connection((self.host, self.port), timeout=self.timeout)

    @staticmethod
    def _recv_all(sock: socket.socket) -> bytes:
        out = b""
        while not out.endswith(b"\0"):
            chunk = sock.recv(4096)
            if not chunk:
                break
            out += chunk
        return out.rstrip(b"\0")

    def ping(self) -> bool:
        try:
            with self._connect() as s:
                s.sendall(b"zPING\0")
                return self._recv_all(s) == b"PONG"
        except OSError:
            return False

    @property
    def available(self) -> bool:
        now = time.monotonic()
        if now - self._checked_at > 60:
            self._checked_at = now
            self._available = self.ping()
        return self._available

    def version(self) -> str:
        try:
            with self._connect() as s:
                s.sendall(b"zVERSION\0")
                return self._recv_all(s).decode("utf-8", errors="replace")
        except OSError:
            return ""

    def scan_stream(self, chunks) -> str | None:
        """Renvoie le nom de la signature trouvée, ou None si le contenu est sain."""
        with self._connect() as s:
            s.sendall(b"zINSTREAM\0")
            for chunk in chunks:
                if chunk:
                    s.sendall(struct.pack("!L", len(chunk)) + chunk)
            s.sendall(struct.pack("!L", 0))
            reply = self._recv_all(s).decode("utf-8", errors="replace")
        if reply.endswith("FOUND"):
            return reply.split(":", 1)[-1].strip()[: -len("FOUND")].strip()
        return None

    def scan_bytes(self, data: bytes) -> str | None:
        if len(data) > MAX_SIZE:
            return None
        return self.scan_stream(data[i:i + CHUNK] for i in range(0, len(data), CHUNK))

    def scan_file(self, path: Path) -> str | None:
        p = Path(path)
        if p.stat().st_size > MAX_SIZE:
            return None

        def gen():
            with open(p, "rb") as f:
                while chunk := f.read(CHUNK):
                    yield chunk
        return self.scan_stream(gen())
