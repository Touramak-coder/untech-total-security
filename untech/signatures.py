"""Base de signatures (empreintes SHA-256, motifs) et règles heuristiques."""
from __future__ import annotations

import base64
import re
import urllib.request
from pathlib import Path

from .config import data_dir, read_json

# La chaîne de test EICAR est stockée encodée : sinon Microsoft Defender
# signalerait le code source et l'exécutable de UNTECH eux-mêmes.
_EICAR_B64 = ("WDVPIVAlQEFQWzRcUFpYNTQoUF4pN0NDKTd9JEVJQ0FSLVNUQU5EQVJELUFOVElWSVJV"
              "Uy1URVNULUZJTEUhJEgrSCo=")
EICAR_NAME = "EICAR-Test-File (fichier de test antivirus)"
EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"


def eicar_bytes() -> bytes:
    return base64.b64decode(_EICAR_B64)


BUILTIN_HASHES = {EICAR_SHA256: EICAR_NAME}

# Extensions exécutables / scripts.
EXEC_EXT = {".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse",
            ".wsf", ".wsh", ".hta", ".ps1", ".msi", ".lnk", ".cpl", ".jar", ".dll", ".iso", ".img"}
SCRIPT_EXT = {".ps1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta"}
# Extensions qu'un pirate imite pour déguiser un exécutable (« facture.pdf.exe »).
DECOY_EXT = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".rtf",
             ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".mp3", ".mp4", ".avi", ".mov",
             ".zip", ".rar", ".7z", ".csv", ".odt"}
DISGUISE_EXT = {".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".vbs", ".js", ".hta", ".lnk"}

# (expression régulière, poids, description) – appliquées au contenu des scripts.
SCRIPT_RULES = [
    (rb"-enc(odedcommand)?\s+[A-Za-z0-9+/=]{40,}", 3, "commande PowerShell encodée"),
    (rb"invoke-expression|\biex\b", 2, "exécution de code dynamique"),
    (rb"downloadstring|downloadfile|invoke-webrequest|\biwr\b|net\.webclient|start-bitstransfer",
     2, "téléchargement depuis Internet"),
    (rb"frombase64string", 1, "décodage Base64"),
    (rb"vssadmin(\.exe)?\s+delete\s+shadows", 4, "suppression des clichés instantanés (rançongiciel)"),
    (rb"wbadmin(\.exe)?\s+delete\s+catalog", 4, "suppression des sauvegardes"),
    (rb"bcdedit(\.exe)?\s+/set\s+[^\r\n]*recoveryenabled\s+no", 4, "désactivation de la récupération"),
    (rb"certutil(\.exe)?\s+[^\r\n]*-urlcache", 3, "téléchargement via certutil"),
    (rb"bitsadmin(\.exe)?\s+/transfer", 2, "téléchargement via bitsadmin"),
    (rb"wscript\.shell", 1, "accès au shell Windows"),
    (rb"set-mppreference\s+[^\r\n]*-disable", 4, "désactivation de Microsoft Defender"),
    (rb"add-mppreference\s+[^\r\n]*-exclusion", 3, "ajout d'exclusions à Microsoft Defender"),
    (rb"-w(indowstyle)?\s+hidden", 1, "fenêtre masquée"),
    (rb"schtasks(\.exe)?\s+/create", 1, "création de tâche planifiée"),
]
_COMPILED_RULES = [(re.compile(p, re.IGNORECASE), w, d) for p, w, d in SCRIPT_RULES]
SCRIPT_THRESHOLD = 4

HASH_FEED_URL = "https://bazaar.abuse.ch/export/txt/sha256/recent/"
_HEX64 = re.compile(r"\b[0-9a-fA-F]{64}\b")


def name_heuristics(path: Path) -> str | None:
    """Renvoie une description si le nom de fichier est trompeur."""
    name = path.name
    if "‮" in name:
        return "nom de fichier inversé (caractère RLO)"
    suffixes = [s.lower() for s in path.suffixes]
    if len(suffixes) >= 2 and suffixes[-1] in DISGUISE_EXT and suffixes[-2] in DECOY_EXT:
        return f"double extension trompeuse ({''.join(path.suffixes[-2:])})"
    return None


def script_heuristics(content: bytes) -> tuple[int, list[str]]:
    score, reasons = 0, []
    for rx, weight, desc in _COMPILED_RULES:
        if rx.search(content):
            score += weight
            reasons.append(desc)
    return score, reasons


def parse_hash_list(text: str, default_name: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = _HEX64.search(line)
        if m:
            rest = line[m.end():].strip(" ,;\t")
            out[m.group(0).lower()] = rest or default_name
    return out


HASH_FEED_FULL_URL = "https://bazaar.abuse.ch/export/txt/sha256/full/"


def _feed_text(raw: bytes) -> str:
    """Le flux complet est un zip ; le flux récent est du texte."""
    if raw[:2] == b"PK":
        import io
        import zipfile
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            names = [n for n in z.namelist() if not n.endswith("/")]
            if not names:
                raise ValueError("Archive vide.")
            return z.read(names[0]).decode("utf-8", errors="replace")
    return raw.decode("utf-8", errors="replace")


class SignatureDB:
    def __init__(self, path: Path | None = None):
        from .sigstore import HashStore
        base = Path(path) if path else data_dir() / "signatures.db"
        if base.suffix == ".json":          # compatibilité : ancien chemin JSON
            base = base.with_suffix(".db")
        self.path = base
        self.store = HashStore(base)
        self._migrate_json(base.with_suffix(".json"))
        self.patterns = [(eicar_bytes(), EICAR_NAME)]

    def _migrate_json(self, legacy: Path) -> None:
        if legacy.is_file():
            stored = read_json(legacy, {})
            hashes = stored.get("sha256", {}) if isinstance(stored, dict) else {}
            self.store.add_many((k, v, "import") for k, v in hashes.items())
            if stored.get("updated"):
                self.store.set_meta("updated", stored["updated"])
            legacy.rename(legacy.with_suffix(".json.migre"))

    @property
    def updated(self) -> str | None:
        return self.store.get_meta("updated")

    def __len__(self) -> int:
        return len(BUILTIN_HASHES) + len(self.store)

    def lookup(self, sha256: str) -> str | None:
        sha256 = sha256.lower()
        return BUILTIN_HASHES.get(sha256) or self.store.lookup(sha256)

    def match_pattern(self, content: bytes) -> str | None:
        for pattern, name in self.patterns:
            if pattern in content:
                return name
        return None

    def add_hashes(self, hashes: dict[str, str], source: str = "import") -> int:
        return self.store.add_many((k, v, source) for k, v in hashes.items())

    def import_file(self, file: Path) -> int:
        text = Path(file).read_text(encoding="utf-8", errors="replace")
        return self.add_hashes(parse_hash_list(text, "Logiciel malveillant (liste importée)"))

    def update_from_feed(self, url: str = HASH_FEED_URL, timeout: int = 120, opener=None) -> int:
        """Télécharge les empreintes publiées par MalwareBazaar (abuse.ch)."""
        opener = opener or urllib.request.urlopen
        req = urllib.request.Request(url, headers={"User-Agent": "UNTECH-Total-Security"})
        with opener(req, timeout=timeout) as resp:
            raw = resp.read()
        hashes = parse_hash_list(_feed_text(raw), "Logiciel malveillant (MalwareBazaar)")
        if not hashes:
            raise ValueError("La liste téléchargée ne contient aucune empreinte.")
        added = self.add_hashes(hashes, "malwarebazaar")
        from datetime import datetime
        self.store.set_meta("updated", datetime.now().isoformat(timespec="minutes"))
        if url == HASH_FEED_FULL_URL:
            self.store.set_meta("full_import", datetime.now().isoformat(timespec="minutes"))
        return added

    def update_full(self, timeout: int = 600, opener=None) -> int:
        return self.update_from_feed(HASH_FEED_FULL_URL, timeout, opener)

    @property
    def has_full_db(self) -> bool:
        return bool(self.store.get_meta("full_import"))

    def age_hours(self) -> float | None:
        from datetime import datetime
        u = self.updated
        if not u:
            return None
        try:
            return (datetime.now() - datetime.fromisoformat(u)).total_seconds() / 3600
        except ValueError:
            return None
