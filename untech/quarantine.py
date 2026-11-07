"""Quarantaine : les fichiers sont chiffrés (XOR) pour ne plus pouvoir s'exécuter."""
from __future__ import annotations

import hashlib
import threading
import uuid
from datetime import datetime
from pathlib import Path

from .config import atomic_write_json, data_dir, read_json

_TABLE = bytes(b ^ 0xA5 for b in range(256))
_CHUNK = 1024 * 1024


def _transform(src: Path, dst: Path) -> str:
    """Copie src vers dst en appliquant le XOR ; renvoie le SHA-256 du contenu lu."""
    h = hashlib.sha256()
    with open(src, "rb") as fi, open(dst, "wb") as fo:
        while chunk := fi.read(_CHUNK):
            h.update(chunk)
            fo.write(chunk.translate(_TABLE))
    return h.hexdigest()


class Quarantine:
    def __init__(self, directory: Path | None = None):
        self.dir = Path(directory) if directory else data_dir() / "quarantine"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.index_path = self.dir / "index.json"
        self._lock = threading.Lock()

    def items(self) -> list[dict]:
        data = read_json(self.index_path, [])
        return data if isinstance(data, list) else []

    def __len__(self) -> int:
        return len(self.items())

    def _save(self, items) -> None:
        atomic_write_json(self.index_path, items)

    def add(self, path, threat: str = "", source: str = "") -> dict:
        src = Path(path)
        item_id = uuid.uuid4().hex
        blob = self.dir / f"{item_id}.bin"
        with self._lock:
            sha = _transform(src, blob)
            try:
                src.unlink()
            except OSError:
                blob.unlink(missing_ok=True)
                raise
            entry = {
                "id": item_id, "name": src.name, "original_path": str(src.absolute()),
                "size": blob.stat().st_size, "sha256": sha, "threat": threat, "source": source,
                "date": datetime.now().isoformat(timespec="seconds"),
            }
            items = self.items()
            items.append(entry)
            self._save(items)
        return entry

    def _pop(self, item_id: str) -> tuple[list[dict], int]:
        items = self.items()
        for i, it in enumerate(items):
            if it["id"] == item_id:
                return items, i
        raise KeyError(item_id)

    def restore(self, item_id: str, destination=None) -> Path:
        with self._lock:
            items, i = self._pop(item_id)
            entry = items[i]
            dest = Path(destination) if destination else Path(entry["original_path"])
            dest.parent.mkdir(parents=True, exist_ok=True)
            if dest.exists():
                dest = dest.with_name(f"{dest.stem} (restauré){dest.suffix}")
            _transform(self.dir / f"{item_id}.bin", dest)
            (self.dir / f"{item_id}.bin").unlink(missing_ok=True)
            del items[i]
            self._save(items)
        return dest

    def delete(self, item_id: str) -> None:
        with self._lock:
            items, i = self._pop(item_id)
            (self.dir / f"{item_id}.bin").unlink(missing_ok=True)
            del items[i]
            self._save(items)

    def clear(self) -> int:
        n = 0
        for it in self.items():
            self.delete(it["id"])
            n += 1
        return n
