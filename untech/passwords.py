"""Générateur de mots de passe et estimation de la robustesse."""
from __future__ import annotations

import math
import secrets
import string

SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?/"
AMBIGUOUS = set("Il1O0o")
COMMON = {"password", "motdepasse", "azerty", "qwerty", "123456", "12345678", "123456789",
          "soleil", "bonjour", "doudou", "loulou", "marseille", "chouchou", "admin",
          "iloveyou", "football", "abc123", "000000", "111111", "azertyuiop", "qwertyuiop"}
LABELS = ["Très faible", "Faible", "Moyen", "Fort", "Très fort"]


def generate(length: int = 20, lower=True, upper=True, digits=True, symbols=True,
             avoid_ambiguous=False) -> str:
    pools = []
    if lower:
        pools.append(string.ascii_lowercase)
    if upper:
        pools.append(string.ascii_uppercase)
    if digits:
        pools.append(string.digits)
    if symbols:
        pools.append(SYMBOLS)
    if not pools:
        raise ValueError("Choisissez au moins un type de caractères.")
    if avoid_ambiguous:
        pools = ["".join(c for c in p if c not in AMBIGUOUS) for p in pools]
    length = max(length, len(pools))
    chars = [secrets.choice(p) for p in pools]           # au moins un de chaque type
    alphabet = "".join(pools)
    chars += [secrets.choice(alphabet) for _ in range(length - len(chars))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def strength(password: str) -> tuple[int, str, float]:
    """Renvoie (score 0-4, libellé, entropie estimée en bits)."""
    if not password:
        return 0, LABELS[0], 0.0
    pool = 0
    if any(c.islower() for c in password):
        pool += 26
    if any(c.isupper() for c in password):
        pool += 26
    if any(c.isdigit() for c in password):
        pool += 10
    if any(not c.isalnum() for c in password):
        pool += 32
    distinct = len(set(password))
    effective_len = min(len(password), distinct * 2)    # pénalise « aaaaaaaa »
    bits = effective_len * math.log2(max(pool, 2))
    low = password.lower()
    if low in COMMON or any(w in low for w in COMMON if len(w) >= 6):
        bits = min(bits, 20)
    score = 0 if bits < 28 else 1 if bits < 40 else 2 if bits < 60 else 3 if bits < 80 else 4
    return score, LABELS[score], bits
