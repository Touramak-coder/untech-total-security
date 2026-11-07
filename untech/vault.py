"""Coffre-fort de mots de passe chiffré (scrypt + Fernet/AES)."""
from __future__ import annotations

import base64
import json
import os
import uuid
from datetime import datetime
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .config import atomic_write_json, data_dir, read_json

KDF_N, KDF_R, KDF_P = 2 ** 15, 8, 1
MIN_MASTER_LEN = 8


class VaultError(Exception):
    pass


class WrongPassword(VaultError):
    pass


def _derive(master: str, salt: bytes, n=KDF_N, r=KDF_R, p=KDF_P) -> bytes:
    key = Scrypt(salt=salt, length=32, n=n, r=r, p=p).derive(master.encode("utf-8"))
    return base64.urlsafe_b64encode(key)


class Vault:
    def __init__(self, path: Path | None = None):
        self.path = Path(path) if path else data_dir() / "vault.json"
        self._fernet: Fernet | None = None
        self._salt: bytes | None = None
        self._entries: list[dict] = []

    def exists(self) -> bool:
        return self.path.is_file()

    @property
    def unlocked(self) -> bool:
        return self._fernet is not None

    def create(self, master: str) -> None:
        if self.exists():
            raise VaultError("Un coffre existe déjà.")
        if len(master) < MIN_MASTER_LEN:
            raise VaultError(f"Le mot de passe principal doit faire au moins {MIN_MASTER_LEN} caractères.")
        self._salt = os.urandom(16)
        self._fernet = Fernet(_derive(master, self._salt))
        self._entries = []
        self._save()

    def unlock(self, master: str) -> None:
        data = read_json(self.path, None)
        if not data:
            raise VaultError("Coffre introuvable ou illisible.")
        salt = base64.b64decode(data["salt"])
        fernet = Fernet(_derive(master, salt, data.get("n", KDF_N), data.get("r", KDF_R),
                                data.get("p", KDF_P)))
        try:
            plain = fernet.decrypt(data["data"].encode("ascii"))
        except InvalidToken:
            raise WrongPassword("Mot de passe principal incorrect.") from None
        self._salt, self._fernet = salt, fernet
        self._entries = json.loads(plain.decode("utf-8"))

    def lock(self) -> None:
        self._fernet = None
        self._entries = []

    def _require(self) -> None:
        if not self.unlocked:
            raise VaultError("Le coffre est verrouillé.")

    def _save(self) -> None:
        self._require()
        token = self._fernet.encrypt(json.dumps(self._entries, ensure_ascii=False).encode("utf-8"))
        atomic_write_json(self.path, {
            "version": 1, "kdf": "scrypt", "n": KDF_N, "r": KDF_R, "p": KDF_P,
            "salt": base64.b64encode(self._salt).decode("ascii"),
            "data": token.decode("ascii"),
        })

    @property
    def entries(self) -> list[dict]:
        self._require()
        return [dict(e) for e in self._entries]

    def get(self, entry_id: str) -> dict:
        self._require()
        for e in self._entries:
            if e["id"] == entry_id:
                return dict(e)
        raise KeyError(entry_id)

    def add(self, site: str, username: str, password: str, notes: str = "") -> str:
        self._require()
        entry = {"id": uuid.uuid4().hex, "site": site, "username": username,
                 "password": password, "notes": notes,
                 "updated": datetime.now().isoformat(timespec="minutes")}
        self._entries.append(entry)
        self._save()
        return entry["id"]

    def update(self, entry_id: str, **fields) -> None:
        self._require()
        for e in self._entries:
            if e["id"] == entry_id:
                e.update({k: v for k, v in fields.items()
                          if k in ("site", "username", "password", "notes")})
                e["updated"] = datetime.now().isoformat(timespec="minutes")
                self._save()
                return
        raise KeyError(entry_id)

    def delete(self, entry_id: str) -> None:
        self._require()
        self._entries = [e for e in self._entries if e["id"] != entry_id]
        self._save()

    def change_master(self, old: str, new: str) -> None:
        if len(new) < MIN_MASTER_LEN:
            raise VaultError(f"Le mot de passe principal doit faire au moins {MIN_MASTER_LEN} caractères.")
        self.unlock(old)
        self._salt = os.urandom(16)
        self._fernet = Fernet(_derive(new, self._salt))
        self._save()
