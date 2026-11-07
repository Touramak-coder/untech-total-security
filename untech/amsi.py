"""AMSI : interroge directement l'antivirus installé (Microsoft Defender) en mémoire, sans processus externe."""
from __future__ import annotations

import threading

from .config import IS_WINDOWS

AMSI_RESULT_DETECTED = 32768
MAX_SIZE = 32 * 1024 * 1024


class Amsi:
    def __init__(self, app_name: str = "UNTECH Total Security"):
        self._lock = threading.Lock()
        self._ctx = None
        self._dll = None
        if IS_WINDOWS:
            try:
                self._init(app_name)
            except (OSError, AttributeError):
                self._ctx = None

    def _init(self, app_name: str) -> None:
        import ctypes
        from ctypes import POINTER, c_int, c_long, c_ulong, c_void_p, c_wchar_p
        dll = ctypes.WinDLL("amsi.dll")
        dll.AmsiInitialize.argtypes = [c_wchar_p, POINTER(c_void_p)]
        dll.AmsiInitialize.restype = c_long
        dll.AmsiScanBuffer.argtypes = [c_void_p, c_void_p, c_ulong, c_wchar_p, c_void_p, POINTER(c_int)]
        dll.AmsiScanBuffer.restype = c_long
        dll.AmsiUninitialize.argtypes = [c_void_p]
        dll.AmsiUninitialize.restype = None
        ctx = c_void_p()
        if dll.AmsiInitialize(app_name, ctypes.byref(ctx)) != 0 or not ctx.value:
            return
        self._dll, self._ctx = dll, ctx

    @property
    def available(self) -> bool:
        return self._ctx is not None

    def scan(self, data: bytes, name: str = "") -> bool | None:
        """True si l'antivirus juge le contenu malveillant, None si AMSI est indisponible."""
        if not self.available or len(data) > MAX_SIZE:
            return None
        import ctypes
        result = ctypes.c_int(0)
        buf = ctypes.create_string_buffer(data, len(data))
        with self._lock:
            hr = self._dll.AmsiScanBuffer(self._ctx, ctypes.cast(buf, ctypes.c_void_p), len(data),
                                          name, None, ctypes.byref(result))
        if hr != 0:
            return None
        return result.value >= AMSI_RESULT_DETECTED

    def close(self) -> None:
        if self.available:
            self._dll.AmsiUninitialize(self._ctx)
            self._ctx = None
