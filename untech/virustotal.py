"""Réputation en ligne via VirusTotal (plus de 70 antivirus). Seule l'empreinte du fichier est envoyée."""
from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass

API = "https://www.virustotal.com/api/v3/files/"
THREAT_MIN = 5          # détections pour parler de menace
SUSPECT_MIN = 2


class VtError(Exception):
    pass


@dataclass
class VtResult:
    malicious: int
    suspicious: int
    total: int
    label: str

    @property
    def summary(self) -> str:
        lab = f" – {self.label}" if self.label else ""
        return f"VirusTotal : {self.malicious}/{self.total} antivirus{lab}"


def parse_report(data: dict) -> VtResult:
    attrs = data.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    label = (attrs.get("popular_threat_classification") or {}).get("suggested_threat_label", "")
    total = sum(int(v) for k, v in stats.items() if k in ("malicious", "suspicious", "undetected", "harmless"))
    return VtResult(int(stats.get("malicious", 0)), int(stats.get("suspicious", 0)), total, label)


class VirusTotal:
    def __init__(self, api_key: str = "", per_minute: int = 4, per_day: int = 500, opener=None):
        self.api_key = api_key
        self.min_interval = 60.0 / per_minute
        self.per_day = per_day
        self._opener = opener or urllib.request.urlopen
        self._lock = threading.Lock()
        self._last = 0.0
        self._day = ""
        self._count = 0
        self._cache: dict[str, VtResult | None] = {}

    @property
    def available(self) -> bool:
        return bool(self.api_key)

    def lookup(self, sha256: str, max_wait: float = 60.0) -> VtResult | None:
        """None = fichier inconnu de VirusTotal (ou quota/attente dépassés)."""
        sha256 = sha256.lower()
        if not self.available or not sha256:
            return None
        if sha256 in self._cache:
            return self._cache[sha256]
        with self._lock:
            today = time.strftime("%Y-%m-%d")
            if today != self._day:
                self._day, self._count = today, 0
            if self._count >= self.per_day:
                return None
            wait = self._last + self.min_interval - time.monotonic()
            if wait > max_wait:
                return None
            if wait > 0:
                time.sleep(wait)
            self._last = time.monotonic()
            self._count += 1
        req = urllib.request.Request(API + sha256, headers={"x-apikey": self.api_key,
                                                            "User-Agent": "UNTECH-Total-Security"})
        try:
            with self._opener(req, timeout=20) as resp:
                result = parse_report(json.loads(resp.read().decode("utf-8")))
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                self._cache[sha256] = None
                return None
            if exc.code in (401, 403):
                raise VtError("Clé VirusTotal refusée : vérifiez-la dans les Paramètres.") from exc
            if exc.code == 429:
                raise VtError("Quota VirusTotal atteint (4 requêtes/minute, 500/jour).") from exc
            raise VtError(f"Erreur VirusTotal ({exc.code}).") from exc
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise VtError(f"VirusTotal injoignable : {exc}") from exc
        self._cache[sha256] = result
        return result

    def test_key(self) -> None:
        """Vérifie la clé avec l'empreinte du fichier de test EICAR."""
        from .signatures import EICAR_SHA256
        self._cache.pop(EICAR_SHA256, None)
        self.lookup(EICAR_SHA256, max_wait=60)
