"""Test de bout en bout sur un vrai Windows, après installation (exécuté par la CI GitHub).

Vérifie, contre le service installé :
  1. l'autoprotection : un programme quelconque (ici python.exe) ne peut pas désactiver la protection ;
  2. la protection en temps réel des Téléchargements : un fichier déclaré malveillant est mis en quarantaine ;
  3. la surveillance des programmes lancés : un programme déclaré malveillant est arrêté puis isolé.
Aucun vrai logiciel malveillant n'est utilisé : on déclare malveillantes les empreintes de fichiers inoffensifs.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from untech import ipc  # noqa: E402

PROGRAMDATA = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "UNTECH Total Security"
failures = 0


def step(name: str, ok: bool, detail: str = "") -> None:
    global failures
    failures += not ok
    print(f"[{'OK' if ok else 'ÉCHEC':^5}] {name}" + (f" – {detail}" if detail else ""), flush=True)


def wait(cond, timeout: float) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        time.sleep(1)
    return False


def main(downloads: str) -> int:
    remote = ipc.connect_service(PROGRAMDATA)
    step("Connexion au service installé", remote is not None)
    if remote is None:
        return 1

    # 1. autoprotection
    try:
        remote.set_realtime(False)
        step("Autoprotection", False, "un programme non officiel a pu désactiver la protection")
        remote.set_realtime(True)
    except ipc.RemoteError as exc:
        step("Autoprotection", "refusée" in str(exc), str(exc))
    step("Protection toujours active", remote.status()["realtime"])

    work = Path(tempfile.mkdtemp(prefix="untech-e2e-"))
    # 2. fichier téléchargé
    payload = b"MZ" + os.urandom(8192)
    sample = hashlib.sha256(payload).hexdigest()
    # 3. programme lancé : copie de ping.exe rendue unique (données ajoutées en fin de fichier)
    prog = work / "e2e-programme.exe"
    shutil.copy(Path(os.environ["SystemRoot"]) / "System32" / "PING.EXE", prog)
    with open(prog, "ab") as f:
        f.write(os.urandom(4096))
    prog_hash = hashlib.sha256(prog.read_bytes()).hexdigest()
    hashes = work / "empreintes-e2e.txt"
    hashes.write_text(f"{sample}, UNTECH-E2E-Fichier\n{prog_hash}, UNTECH-E2E-Programme\n", encoding="utf-8")
    print(" ", remote.import_file(str(hashes)))

    before = remote.status()["quarantine"]
    target = Path(downloads) / "e2e-facture.exe"
    target.write_bytes(payload)
    ok = wait(lambda: not target.exists() and remote.status()["quarantine"] > before, 60)
    step("Temps réel : fichier malveillant téléchargé mis en quarantaine", ok, str(target))

    before = remote.status()["quarantine"]
    proc = subprocess.Popen([str(prog), "-n", "120", "127.0.0.1"], stdout=subprocess.DEVNULL)
    killed = wait(lambda: proc.poll() is not None, 30)
    step("Programmes lancés : programme malveillant arrêté", killed,
         f"code de sortie {proc.poll()}" if killed else "toujours en cours")
    if not killed:
        proc.kill()
    isolated = wait(lambda: remote.status()["quarantine"] > before, 30)
    step("Programmes lancés : programme mis en quarantaine", isolated)

    events = [e["text"] for e in remote.events_since(0)["events"]]
    for line in events[-8:]:
        print("   journal :", line)
    print("RÉSULTAT :", "tout fonctionne." if not failures else f"{failures} échec(s).")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else str(Path.home() / "Downloads")))
