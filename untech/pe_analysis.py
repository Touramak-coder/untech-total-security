"""Analyse statique des exécutables Windows (PE) et vérification de la signature numérique."""
from __future__ import annotations

import math
import time

from .config import IS_WINDOWS

try:
    import pefile  # type: ignore
except ImportError:
    pefile = None

PACKER_SECTIONS = {
    "upx0": "UPX", "upx1": "UPX", ".aspack": "ASPack", ".adata": "ASPack", ".themida": "Themida",
    ".winlice": "WinLicense", ".vmp0": "VMProtect", ".vmp1": "VMProtect", ".mpress1": "MPRESS",
    ".mpress2": "MPRESS", "pec2": "PECompact", ".petite": "Petite", ".nsp0": "NsPack",
    ".nsp1": "NsPack", "fsg!": "FSG", ".enigma1": "Enigma", ".enigma2": "Enigma", ".packed": "Packer",
}
SUSPECT_THRESHOLD = 6
MAX_SIZE = 64 * 1024 * 1024


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [data.count(bytes((i,))) for i in range(256)]
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts if c)


def analyze(data: bytes) -> tuple[int, list[str]]:
    """Renvoie (score, raisons). Score ≥ SUSPECT_THRESHOLD : exécutable suspect."""
    if pefile is None or data[:2] != b"MZ":
        return 0, []
    try:
        pe = pefile.PE(data=data, fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
    except pefile.PEFormatError:
        return 0, []
    score, reasons = 0, []
    is_dotnet = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14].VirtualAddress != 0

    names = [s.Name.rstrip(b"\0").decode("latin-1").lower() for s in pe.sections]
    packers = sorted({PACKER_SECTIONS[n] for n in names if n in PACKER_SECTIONS})
    if packers:
        score += 2
        reasons.append("compressé ou protégé (" + ", ".join(packers) + ")")

    ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    ep_section = None
    for s in pe.sections:
        if s.VirtualAddress <= ep < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            ep_section = s
    for s in pe.sections:
        if s.Characteristics & 0x20000000 and s.SizeOfRawData > 4096:       # exécutable
            if entropy(s.get_data()[:1_000_000]) > 7.2:
                score += 2
                reasons.append("code chiffré ou compressé (entropie élevée)")
                break
    if ep_section is None and ep:
        score += 2
        reasons.append("point d'entrée hors des sections")
    elif ep_section is not None and ep_section.Characteristics & 0x80000000 and ep_section.Characteristics & 0x20000000:
        score += 2
        reasons.append("point d'entrée dans une section modifiable et exécutable")

    imports = set()
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        for imp in entry.imports:
            if imp.name:
                imports.add(imp.name.decode("latin-1"))
    if not is_dotnet and len(imports) < 10:
        score += 1
        reasons.append("très peu de fonctions importées")

    def has(*names):
        return all(any(i == n or i == n + "A" or i == n + "W" for i in imports) for n in names)
    if has("VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"):
        score += 3
        reasons.append("injection de code dans d'autres programmes")
    if (has("NtUnmapViewOfSection") or has("ZwUnmapViewOfSection")) and has("SetThreadContext"):
        score += 3
        reasons.append("technique de « process hollowing »")
    if has("SetWindowsHookEx") and (has("GetAsyncKeyState") or has("GetKeyState")):
        score += 2
        reasons.append("capture du clavier (enregistreur de frappe)")
    if has("IsDebuggerPresent", "CheckRemoteDebuggerPresent"):
        score += 1
        reasons.append("détection de débogueur")
    if has("URLDownloadToFile") and has("ShellExecute"):
        score += 2
        reasons.append("télécharge et exécute d'autres programmes")

    ts = pe.FILE_HEADER.TimeDateStamp
    if ts > time.time() + 86400 * 2:
        score += 1
        reasons.append("date de compilation dans le futur")
    return score, reasons


# ------------------------------------------------------------- Authenticode
def is_trusted_signed(path: str) -> bool:
    """Signature numérique valide et approuvée (WinVerifyTrust, sans accès réseau)."""
    if not IS_WINDOWS:
        return False
    import ctypes
    from ctypes import POINTER, Structure, byref, c_uint32, c_void_p, c_wchar_p, sizeof, wintypes

    class GUID(Structure):
        _fields_ = [("Data1", c_uint32), ("Data2", wintypes.WORD), ("Data3", wintypes.WORD),
                    ("Data4", ctypes.c_ubyte * 8)]

    class WINTRUST_FILE_INFO(Structure):
        _fields_ = [("cbStruct", c_uint32), ("pcwszFilePath", c_wchar_p), ("hFile", c_void_p),
                    ("pgKnownSubject", POINTER(GUID))]

    class WINTRUST_DATA(Structure):
        _fields_ = [("cbStruct", c_uint32), ("pPolicyCallbackData", c_void_p), ("pSIPClientData", c_void_p),
                    ("dwUIChoice", c_uint32), ("fdwRevocationChecks", c_uint32), ("dwUnionChoice", c_uint32),
                    ("pFile", POINTER(WINTRUST_FILE_INFO)), ("dwStateAction", c_uint32),
                    ("hWVTStateData", c_void_p), ("pwszURLReference", c_wchar_p), ("dwProvFlags", c_uint32),
                    ("dwUIContext", c_uint32), ("pSignatureSettings", c_void_p)]

    action = GUID(0x00AAC56B, 0xCD44, 0x11D0, (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE))
    finfo = WINTRUST_FILE_INFO(sizeof(WINTRUST_FILE_INFO), str(path), None, None)
    data = WINTRUST_DATA()
    data.cbStruct = sizeof(WINTRUST_DATA)
    data.dwUIChoice = 2                 # WTD_UI_NONE
    data.fdwRevocationChecks = 0        # WTD_REVOKE_NONE
    data.dwUnionChoice = 1              # WTD_CHOICE_FILE
    data.pFile = ctypes.pointer(finfo)
    data.dwStateAction = 0
    data.dwProvFlags = 0x1000           # WTD_CACHE_ONLY_URL_RETRIEVAL
    try:
        wvt = ctypes.windll.wintrust.WinVerifyTrust
        wvt.argtypes = [c_void_p, POINTER(GUID), POINTER(WINTRUST_DATA)]
        wvt.restype = ctypes.c_long
        return wvt(None, byref(action), byref(data)) == 0
    except OSError:
        return False
