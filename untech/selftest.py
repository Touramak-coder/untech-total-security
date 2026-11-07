"""Autodiagnostic d'UNTECH Total Security.

  UntechTotalSecurity.exe --self-test     [--report fichier.txt]   vérifie l'exécutable lui-même
  UntechTotalSecurity.exe --service-check [--report fichier.txt]   vérifie le service installé

Code de sortie : 0 si tout va bien, 1 en cas d'échec.
"""
from __future__ import annotations

import os
import sys
import tempfile
import time
import traceback
from pathlib import Path

from .config import APP_NAME, IS_WINDOWS, VERSION, is_frozen

OK, WARN, FAIL = "OK", "AVERTISSEMENT", "ÉCHEC"


class Report:
    def __init__(self):
        self.lines: list[str] = []
        self.failures = 0

    def check(self, name: str, fn, optional: bool = False) -> None:
        try:
            detail = fn()
            self.add(OK, name, detail or "")
        except Exception as exc:  # noqa: BLE001
            self.add(WARN if optional else FAIL, name, f"{type(exc).__name__}: {exc}")
            if not optional and os.environ.get("UNTECH_SELFTEST_TRACE"):
                self.lines.append(traceback.format_exc())

    def add(self, status: str, name: str, detail: str = "") -> None:
        if status == FAIL:
            self.failures += 1
        self.lines.append(f"[{status:^13}] {name}" + (f" – {detail}" if detail else ""))

    def text(self) -> str:
        head = f"{APP_NAME} {VERSION} – autodiagnostic ({'exécutable compilé' if is_frozen() else 'code source'})"
        tail = "RÉSULTAT : " + ("tout fonctionne." if not self.failures else f"{self.failures} échec(s).")
        return "\n".join([head, f"Exécutable : {sys.executable}", "", *self.lines, "", tail])


# ------------------------------------------------------------------ vérifications
def _crypto():
    from cryptography.fernet import Fernet
    f = Fernet(Fernet.generate_key())
    assert f.decrypt(f.encrypt(b"untech")) == b"untech"
    from .vault import Vault
    with tempfile.TemporaryDirectory() as d:
        v = Vault(Path(d) / "v.json")
        v.create("MotDePasseDeTest123")
        v.add("site", "moi", "secret")
        v2 = Vault(Path(d) / "v.json")
        v2.unlock("MotDePasseDeTest123")
        assert v2.entries[0]["password"] == "secret"
    return "Fernet + scrypt, coffre-fort chiffré"


def _detection():
    import hashlib
    from .core import ProtectionCore
    with tempfile.TemporaryDirectory() as d:
        core = ProtectionCore(Path(d) / "moteur")
        sample = os.urandom(4096)            # contenu inoffensif, déclaré malveillant pour le test
        f = Path(d) / "echantillon.exe"
        f.write_bytes(b"MZ" + sample)
        core.sigdb.add_hashes({hashlib.sha256(b"MZ" + sample).hexdigest(): "UNTECH-Test"})
        det = core.scanner.scan_file(f)
        assert det and det.threat == "UNTECH-Test", "échantillon de test non détecté"
        core.quarantine_add(str(f), det.threat, det.source)
        assert not f.exists() and len(core.quarantine_list()) == 1
        engines = ", ".join(n for n, on, _ in core.scanner.engines() if on)
        core.stop()
        core.sigdb.store.close()
    return f"détection et quarantaine ; moteurs actifs : {engines}"


def _ipc():
    from . import ipc
    from .core import ProtectionCore
    with tempfile.TemporaryDirectory() as d:
        core = ProtectionCore(Path(d) / "moteur", service_mode=True)
        key = os.urandom(32)
        server = ipc.CoreServer(core, 0, key)
        server.start()
        try:
            remote = ipc.RemoteCore(server.address[1], key)
            assert remote.ping()["ok"]
            assert "engines" in remote.status()
            try:
                ipc.RemoteCore(server.address[1], b"mauvaise").ping()
                raise AssertionError("clé invalide acceptée")
            except ipc.ServiceUnavailable:
                pass
        finally:
            server.stop()
            core.stop()
            core.sigdb.store.close()
    return "connexion authentifiée, clé invalide refusée"


def _yara():
    from .yara_engine import YaraEngine, yara
    if yara is None:
        raise RuntimeError("module yara-python absent (moteur facultatif)")
    with tempfile.TemporaryDirectory() as d:
        return f"{YaraEngine(Path(d)).rule_count} règles intégrées compilées"


def _pe():
    from . import pe_analysis
    if pe_analysis.pefile is None:
        raise RuntimeError("module pefile absent")
    score, _ = pe_analysis.analyze(Path(sys.executable).read_bytes() if is_frozen() and IS_WINDOWS else b"MZ")
    return f"analyse des exécutables opérationnelle (score de l'exécutable : {score})"


def _branding():
    import base64
    import io
    from PIL import Image
    from . import branding
    sizes = []
    for name in ("ICON_64", "TRAY_OK", "TRAY_BAD", "EMBLEM_DARK_56", "WORDMARK_LIGHT"):
        sizes.append(Image.open(io.BytesIO(base64.b64decode(getattr(branding, name)))).size)
    return f"{len(sizes)} images du logo UNTECH ; couleur principale {branding.PALETTE['accent']}"


def _tk():
    import tkinter as tk
    from . import branding
    root = tk.Tk()
    root.withdraw()
    img = tk.PhotoImage(data=branding.ICON_64)
    w = img.width()
    root.destroy()
    return f"interface graphique disponible (icône {w} px)"


def _tray():
    import pystray  # noqa: F401
    return f"icône de notification : pilote {pystray.Icon.__module__}"


def _winservice():
    if not IS_WINDOWS:
        raise RuntimeError("Windows uniquement")
    from .winservice import Win32ServiceApi
    api = Win32ServiceApi()
    assert api.adv.StartServiceCtrlDispatcherW and api.adv.SetServiceStatus
    return "fonctions du Gestionnaire de services chargées"


def _amsi():
    if not IS_WINDOWS:
        raise RuntimeError("Windows uniquement")
    from .amsi import Amsi
    a = Amsi()
    if not a.available:
        raise RuntimeError("AMSI indisponible (Microsoft Defender inactif ?)")
    return "Microsoft Defender interrogeable en mémoire"


def self_test() -> Report:
    r = Report()
    r.check("Chiffrement et coffre-fort", _crypto)
    r.check("Moteur de détection et quarantaine", _detection)
    r.check("Communication interface ⇄ service", _ipc)
    r.check("Analyse des exécutables (pefile)", _pe)
    r.check("Identité visuelle (logo)", _branding)
    r.check("Interface graphique (tkinter)", _tk, optional=not IS_WINDOWS)
    r.check("Icône de notification (pystray)", _tray, optional=not IS_WINDOWS)
    r.check("Hôte de service Windows", _winservice, optional=not IS_WINDOWS)
    r.check("Règles YARA", _yara, optional=True)
    r.check("Microsoft Defender (AMSI)", _amsi, optional=True)
    return r


# ------------------------------------------------------------------ service installé
def service_check(wait: float = 60.0) -> Report:
    from . import ipc
    r = Report()
    state = ipc.service_state()
    if IS_WINDOWS:
        r.add(OK if state == "RUNNING" else FAIL, "Service Windows UntechTotalSecurity", state or "non installé")
    remote = None
    end = time.time() + wait
    while time.time() < end and remote is None:
        remote = ipc.connect_service()
        if remote is None:
            time.sleep(2)
    if remote is None:
        r.add(FAIL, "Connexion au service", "aucune réponse")
        return r
    st = remote.status()
    r.add(OK, "Connexion au service", f"version {st['version']}, démarré le {st['started']}")
    r.add(OK if st["realtime"] else FAIL, "Protection en temps réel",
          f"{len(st['watched'])} dossier(s) surveillé(s), programmes lancés : {'oui' if st['procmon'] else 'non'}")
    r.add(OK, "Moteurs", ", ".join(n for n, on, _ in st["engines"] if on))
    try:
        remote.set_realtime(True)                     # action protégée : autorisée pour l'exécutable officiel
        r.add(OK if is_frozen() else WARN, "Autoprotection",
              "action protégée acceptée depuis l'exécutable officiel" if is_frozen()
              else "acceptée (code source : vérification non applicable)")
    except ipc.RemoteError as exc:
        r.add(WARN if not is_frozen() else FAIL, "Autoprotection", str(exc))
    return r


def main(argv: list[str]) -> int:
    report_path = None
    if "--report" in argv:
        i = argv.index("--report")
        report_path = argv[i + 1] if i + 1 < len(argv) else None
    rep = service_check() if "--service-check" in argv else self_test()
    text = rep.text()
    if report_path:
        Path(report_path).write_text(text, encoding="utf-8")
    try:
        print(text)
    except Exception:  # noqa: BLE001 – pas de console (exécutable fenêtré)
        pass
    if not report_path and not sys.stdout:
        _show(text, rep.failures == 0)
    return 1 if rep.failures else 0


def _show(text: str, ok: bool) -> None:
    try:
        from tkinter import messagebox
        (messagebox.showinfo if ok else messagebox.showerror)(APP_NAME, text)
    except Exception:  # noqa: BLE001
        pass
