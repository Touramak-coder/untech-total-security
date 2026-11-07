"""Moteur YARA : règles de détection de familles de logiciels malveillants."""
from __future__ import annotations

import base64
import io
import shutil
import threading
import urllib.request
import zipfile
from datetime import datetime
from pathlib import Path

from .config import data_dir

try:
    import yara  # type: ignore
except ImportError:  # module facultatif
    yara = None

# Règles publiques de Florian Roth (licence Detection Rule License 1.1).
SIGNATURE_BASE_ZIP = "https://github.com/Neo23x0/signature-base/archive/refs/heads/master.zip"
EXTERNALS = {"filename": "", "filepath": "", "extension": "", "filetype": "", "owner": ""}
SUSPECT_PREFIXES = ("susp", "hktl", "pua", "log_", "generic_", "mal_susp", "sus_", "expl_", "webshell_generic")
MAX_SIZE = 64 * 1024 * 1024

# Règles intégrées (toujours disponibles).
# Le texte des règles est encodé : en clair, ses chaînes (commandes de rançongiciel…) se
# retrouveraient dans l'exécutable d'UNTECH, qui serait alors détecté par ses propres règles.
_BUILTIN_RULES_B64 = (
    "CnJ1bGUgVU5URUNIX1JhbnNvbV9Ob3RlCnsKICAgIG1ldGE6IGRlc2NyaXB0aW9uID0gIk5vdGUgZGUgcmFuw6dvbiB0eXBpcXVl"
    "IGQndW4gcmFuw6dvbmdpY2llbCIKICAgIHN0cmluZ3M6CiAgICAgICAgJGExID0gInlvdXIgZmlsZXMgaGF2ZSBiZWVuIGVuY3J5"
    "cHRlZCIgbm9jYXNlIGFzY2lpIHdpZGUKICAgICAgICAkYTIgPSAidm9zIGZpY2hpZXJzIG9udCDDqXTDqSBjaGlmZnLDqXMiIG5v"
    "Y2FzZSBhc2NpaSB3aWRlCiAgICAgICAgJGEzID0gInZvcyBmaWNoaWVycyBvbnQgZXRlIGNoaWZmcmVzIiBub2Nhc2UgYXNjaWkg"
    "d2lkZQogICAgICAgICRiMSA9ICJiaXRjb2luIiBub2Nhc2UgYXNjaWkgd2lkZQogICAgICAgICRiMiA9ICIub25pb24iIG5vY2Fz"
    "ZSBhc2NpaSB3aWRlCiAgICAgICAgJGIzID0gImRlY3J5cHQiIG5vY2FzZSBhc2NpaSB3aWRlCiAgICBjb25kaXRpb246IGZpbGVz"
    "aXplIDwgMk1CIGFuZCBhbnkgb2YgKCRhKikgYW5kIDIgb2YgKCRiKikKfQpydWxlIFVOVEVDSF9SYW5zb213YXJlX1NoYWRvd19E"
    "ZWxldGVfUEUKewogICAgbWV0YTogZGVzY3JpcHRpb24gPSAiRXjDqWN1dGFibGUgcXVpIHN1cHByaW1lIGxlcyBzYXV2ZWdhcmRl"
    "cyBXaW5kb3dzIChyYW7Dp29uZ2ljaWVsKSIKICAgIHN0cmluZ3M6CiAgICAgICAgJHMxID0gInZzc2FkbWluIGRlbGV0ZSBzaGFk"
    "b3dzIiBub2Nhc2UgYXNjaWkgd2lkZQogICAgICAgICRzMiA9ICJ3bWljIHNoYWRvd2NvcHkgZGVsZXRlIiBub2Nhc2UgYXNjaWkg"
    "d2lkZQogICAgICAgICRzMyA9ICJiY2RlZGl0IC9zZXQge2RlZmF1bHR9IHJlY292ZXJ5ZW5hYmxlZCBubyIgbm9jYXNlIGFzY2lp"
    "IHdpZGUKICAgICAgICAkczQgPSAid2JhZG1pbiBkZWxldGUgY2F0YWxvZyIgbm9jYXNlIGFzY2lpIHdpZGUKICAgIGNvbmRpdGlv"
    "bjogdWludDE2KDApID09IDB4NUE0RCBhbmQgMiBvZiB0aGVtCn0KcnVsZSBVTlRFQ0hfU3RlYWxlcl9Ccm93c2VyX0NyZWRlbnRp"
    "YWxzCnsKICAgIG1ldGE6IGRlc2NyaXB0aW9uID0gIlZvbCBkZSBtb3RzIGRlIHBhc3NlIGV0IGNvb2tpZXMgZGVzIG5hdmlnYXRl"
    "dXJzIgogICAgc3RyaW5nczoKICAgICAgICAkcDEgPSAiXFxHb29nbGVcXENocm9tZVxcVXNlciBEYXRhXFxEZWZhdWx0XFxMb2dp"
    "biBEYXRhIiBhc2NpaSB3aWRlIG5vY2FzZQogICAgICAgICRwMiA9ICJcXE1pY3Jvc29mdFxcRWRnZVxcVXNlciBEYXRhXFxEZWZh"
    "dWx0XFxMb2dpbiBEYXRhIiBhc2NpaSB3aWRlIG5vY2FzZQogICAgICAgICRwMyA9ICJcXE1vemlsbGFcXEZpcmVmb3hcXFByb2Zp"
    "bGVzIiBhc2NpaSB3aWRlIG5vY2FzZQogICAgICAgICRwNCA9ICJsb2dpbnMuanNvbiIgYXNjaWkgd2lkZQogICAgICAgICRwNSA9"
    "ICJMb2NhbCBTdGF0ZSIgYXNjaWkgd2lkZQogICAgICAgICRjMSA9ICJ3YWxsZXQuZGF0IiBhc2NpaSB3aWRlIG5vY2FzZQogICAg"
    "ICAgICRjMiA9ICJcXEV4b2R1c1xcIiBhc2NpaSB3aWRlIG5vY2FzZQogICAgICAgICRjMyA9ICJUZWxlZ3JhbSBEZXNrdG9wXFx0"
    "ZGF0YSIgYXNjaWkgd2lkZSBub2Nhc2UKICAgICAgICAkeDEgPSAiYXBpLnRlbGVncmFtLm9yZy9ib3QiIGFzY2lpIHdpZGUgbm9j"
    "YXNlCiAgICAgICAgJHgyID0gImRpc2NvcmQuY29tL2FwaS93ZWJob29rcyIgYXNjaWkgd2lkZSBub2Nhc2UKICAgIGNvbmRpdGlv"
    "bjogdWludDE2KDApID09IDB4NUE0RCBhbmQgMyBvZiAoJHAqKSBhbmQgKGFueSBvZiAoJGMqKSBvciBhbnkgb2YgKCR4KikpCn0K"
)
BUILTIN_RULES = base64.b64decode(_BUILTIN_RULES_B64).decode("utf-8")


def is_suspect_rule(name: str) -> bool:
    return name.lower().startswith(SUSPECT_PREFIXES)


class YaraEngine:
    def __init__(self, directory: Path | None = None):
        self.dir = Path(directory) if directory else data_dir() / "yara"
        self.rules_dir = self.dir / "rules"
        self.compiled = self.dir / "compiled.yarc"
        self.rules_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self.rules = None
        self.rule_count = 0
        self.failed_files = 0
        if self.available:
            self.load()

    @property
    def available(self) -> bool:
        return yara is not None

    def load(self) -> None:
        if self.compiled.is_file():
            try:
                self.rules = yara.load(str(self.compiled))
                self.rule_count = sum(1 for _ in self.rules)
                return
            except yara.Error:
                pass
        self.compile()

    def rule_files(self) -> list[Path]:
        return sorted(p for p in self.rules_dir.rglob("*") if p.suffix.lower() in (".yar", ".yara"))

    def compile(self) -> tuple[int, int]:
        """Compile toutes les règles ; les fichiers incompatibles sont ignorés."""
        if not self.available:
            return 0, 0
        failed = 0
        sources = {"sentinelle": BUILTIN_RULES}
        for i, f in enumerate(self.rule_files()):
            try:
                text = f.read_text(encoding="utf-8", errors="replace")
                yara.compile(source=text, externals=EXTERNALS)
                sources[f"r{i}"] = text
            except (yara.Error, OSError):
                failed += 1
        rules = yara.compile(sources=sources, externals=EXTERNALS)
        with self._lock:
            rules.save(str(self.compiled))
            self.rules = rules
            self.rule_count = sum(1 for _ in rules)
            self.failed_files = failed
        return len(sources) - 1, failed

    def match(self, path: Path, data: bytes | None = None) -> tuple[str, bool] | None:
        """Renvoie (description, suspect) de la première règle déclenchée."""
        if self.rules is None:
            return None
        path = Path(path)
        ext = {"filename": path.name, "filepath": str(path.parent), "extension": path.suffix.lower(),
               "filetype": "EXE" if (data or b"")[:2] == b"MZ" else "", "owner": ""}
        try:
            if data is not None:
                matches = self.rules.match(data=data, externals=ext, timeout=30)
            else:
                if path.stat().st_size > MAX_SIZE:
                    return None
                matches = self.rules.match(str(path), externals=ext, timeout=30)
        except yara.Error:
            return None
        if not matches:
            return None
        threats = [m for m in matches if not is_suspect_rule(m.rule)]
        m = (threats or matches)[0]
        desc = m.meta.get("description") if isinstance(m.meta, dict) else None
        label = f"YARA {m.rule}" + (f" – {desc}" if desc else "")
        return label, not threats

    def install_zip(self, raw: bytes, folder: str = "signature-base") -> tuple[int, int]:
        dest = self.rules_dir / folder
        if dest.exists():
            shutil.rmtree(dest)
        dest.mkdir(parents=True)
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            for name in z.namelist():
                parts = Path(name).parts
                if "yara" in parts and Path(name).suffix.lower() in (".yar", ".yara"):
                    target = dest / Path(name).name
                    target.write_bytes(z.read(name))
        self.compiled.unlink(missing_ok=True)
        result = self.compile()
        (self.dir / "updated.txt").write_text(datetime.now().isoformat(timespec="minutes"))
        return result

    def update_from_url(self, url: str = SIGNATURE_BASE_ZIP, timeout: int = 180, opener=None) -> tuple[int, int]:
        opener = opener or urllib.request.urlopen
        req = urllib.request.Request(url, headers={"User-Agent": "UNTECH-Total-Security"})
        with opener(req, timeout=timeout) as resp:
            return self.install_zip(resp.read())

    def import_rules(self, file: Path) -> tuple[int, int]:
        custom = self.rules_dir / "personnelles"
        custom.mkdir(exist_ok=True)
        if yara is not None:
            yara.compile(filepath=str(file), externals=EXTERNALS)   # lève une erreur si invalide
        shutil.copy2(file, custom / Path(file).name)
        self.compiled.unlink(missing_ok=True)
        return self.compile()

    @property
    def updated(self) -> str | None:
        f = self.dir / "updated.txt"
        return f.read_text().strip() if f.is_file() else None
