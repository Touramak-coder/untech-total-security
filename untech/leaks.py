"""Vérification des fuites de mots de passe via Have I Been Pwned (k-anonymat).

Seuls les 5 premiers caractères de l'empreinte SHA-1 quittent l'ordinateur :
le mot de passe lui-même n'est jamais envoyé.
"""
from __future__ import annotations

import hashlib
import urllib.error
import urllib.request

API = "https://api.pwnedpasswords.com/range/"


class LeakCheckError(Exception):
    pass


def parse_range(body: str, suffix: str) -> int:
    suffix = suffix.upper()
    for line in body.splitlines():
        h, _, count = line.strip().partition(":")
        if h.upper() == suffix:
            try:
                return int(count)
            except ValueError:
                return 0
    return 0


def pwned_count(password: str, timeout: int = 10, opener=urllib.request.urlopen) -> int:
    """Nombre de fois où ce mot de passe apparaît dans des fuites connues."""
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    req = urllib.request.Request(API + prefix, headers={
        "Add-Padding": "true", "User-Agent": "UNTECH-Total-Security"})
    try:
        with opener(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
    except (urllib.error.URLError, OSError) as exc:
        raise LeakCheckError(f"Service de vérification injoignable : {exc}") from exc
    return parse_range(body, suffix)
