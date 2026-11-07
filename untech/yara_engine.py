"""Moteur YARA : règles de détection de familles de logiciels malveillants."""
from __future__ import annotations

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
BUILTIN_RULES = r'''
rule UNTECH_Ransom_Note
{
    meta: description = "Note de rançon typique d'un rançongiciel"
    strings:
        $a1 = "your files have been encrypted" nocase ascii wide
        $a2 = "vos fichiers ont été chiffrés" nocase ascii wide
        $a3 = "vos fichiers ont ete chiffres" nocase ascii wide
        $b1 = "bitcoin" nocase ascii wide
        $b2 = ".onion" nocase ascii wide
        $b3 = "decrypt" nocase ascii wide
    condition: filesize < 2MB and any of ($a*) and 2 of ($b*)
}
rule UNTECH_Ransomware_Shadow_Delete_PE
{
    meta: description = "Exécutable qui supprime les sauvegardes Windows (rançongiciel)"
    strings:
        $s1 = "vssadmin delete shadows" nocase ascii wide
        $s2 = "wmic shadowcopy delete" nocase ascii wide
        $s3 = "bcdedit /set {default} recoveryenabled no" nocase ascii wide
        $s4 = "wbadmin delete catalog" nocase ascii wide
    condition: uint16(0) == 0x5A4D and 2 of them
}
rule UNTECH_Stealer_Browser_Credentials
{
    meta: description = "Vol de mots de passe et cookies des navigateurs"
    strings:
        $p1 = "\\Google\\Chrome\\User Data\\Default\\Login Data" ascii wide nocase
        $p2 = "\\Microsoft\\Edge\\User Data\\Default\\Login Data" ascii wide nocase
        $p3 = "\\Mozilla\\Firefox\\Profiles" ascii wide nocase
        $p4 = "logins.json" ascii wide
        $p5 = "Local State" ascii wide
        $c1 = "wallet.dat" ascii wide nocase
        $c2 = "\\Exodus\\" ascii wide nocase
        $c3 = "Telegram Desktop\\tdata" ascii wide nocase
        $x1 = "api.telegram.org/bot" ascii wide nocase
        $x2 = "discord.com/api/webhooks" ascii wide nocase
    condition: uint16(0) == 0x5A4D and 3 of ($p*) and (any of ($c*) or any of ($x*))
}
'''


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
