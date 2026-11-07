"""Chiffrement des secrets locaux (clé API) avec DPAPI de Windows, lié au compte utilisateur."""
from __future__ import annotations

import base64

from .config import IS_WINDOWS


def _blob(data: bytes):
    import ctypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_char))]

    buf = ctypes.create_string_buffer(data, len(data))
    return DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf, DATA_BLOB


def _call(fn_name: str, data: bytes) -> bytes:
    import ctypes
    blob_in, _keep, DATA_BLOB = _blob(data)
    blob_out = DATA_BLOB()
    fn = getattr(ctypes.windll.crypt32, fn_name)
    fn.argtypes = [ctypes.POINTER(DATA_BLOB), ctypes.c_wchar_p, ctypes.c_void_p, ctypes.c_void_p,
                   ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(DATA_BLOB)]
    ctypes.windll.kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    if fn_name == "CryptProtectData":
        ok = fn(ctypes.byref(blob_in), "UNTECH Total Security", None, None, None, 0x1, ctypes.byref(blob_out))
    else:
        ok = fn(ctypes.byref(blob_in), None, None, None, None, 0x1, ctypes.byref(blob_out))
    if not ok:
        raise OSError("Échec du chiffrement Windows (DPAPI).")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(ctypes.cast(blob_out.pbData, ctypes.c_void_p))


def protect(secret: str) -> str:
    raw = secret.encode("utf-8")
    if IS_WINDOWS:
        return "dpapi:" + base64.b64encode(_call("CryptProtectData", raw)).decode("ascii")
    return "b64:" + base64.b64encode(raw).decode("ascii")


def unprotect(stored: str | None) -> str:
    if not stored:
        return ""
    kind, _, payload = stored.partition(":")
    raw = base64.b64decode(payload)
    if kind == "dpapi":
        return _call("CryptUnprotectData", raw).decode("utf-8")
    return raw.decode("utf-8")
