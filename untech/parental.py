"""Contrôle parental : filtrage web, temps d'écran, blocage d'applications, rapport."""
from __future__ import annotations

import copy
import hashlib
import hmac
import os
import re
import socket
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from pathlib import Path
from urllib.parse import urlparse

from .config import atomic_write_json, data_dir, read_json
from .elevation import ps_quote

# ------------------------------------------------------------- catégories
CATEGORIES: dict[str, tuple[str, list[str]]] = {
    "social": ("Réseaux sociaux", [
        "facebook.com", "fb.com", "messenger.com", "instagram.com", "tiktok.com", "snapchat.com",
        "x.com", "twitter.com", "threads.net", "reddit.com", "pinterest.com", "tumblr.com",
        "bsky.app", "discord.com", "discord.gg", "telegram.org", "web.telegram.org", "bereal.com"]),
    "gambling": ("Jeux d'argent et paris", [
        "betclic.fr", "winamax.fr", "unibet.fr", "pmu.fr", "parionssport.fdj.fr", "fdj.fr",
        "pokerstars.fr", "zebet.fr", "vbet.fr", "genybet.fr", "bwin.fr", "netbet.fr",
        "partypoker.fr", "barrierebet.fr", "feelingbet.fr", "olybet.fr", "stake.com"]),
    "gaming": ("Jeux en ligne", [
        "roblox.com", "epicgames.com", "fortnite.com", "store.steampowered.com", "steamcommunity.com",
        "minecraft.net", "poki.com", "jeux.fr", "crazygames.com", "miniclip.com", "twitch.tv",
        "ea.com", "battle.net", "leagueoflegends.com"]),
    "dating": ("Sites de rencontre", [
        "tinder.com", "meetic.fr", "badoo.com", "bumble.com", "happn.com", "adopteunmec.com",
        "lovoo.com", "fruitz.io", "hinge.co", "okcupid.com"]),
    "streaming": ("Vidéo en streaming (hors YouTube)", [
        "netflix.com", "primevideo.com", "disneyplus.com", "canalplus.com", "crunchyroll.com",
        "dailymotion.com", "kick.com"]),
}

# Recherche sécurisée : (hôte qui applique le filtrage, domaines redirigés, IP de secours)
SAFESEARCH = [
    ("forcesafesearch.google.com",
     ["www.google.com", "google.com", "www.google.fr", "google.fr"], "216.239.38.120"),
    ("strict.bing.com", ["www.bing.com", "bing.com"], "204.79.197.220"),
    ("restrictmoderate.youtube.com",
     ["www.youtube.com", "m.youtube.com", "youtube.com", "youtubei.googleapis.com",
      "youtube.googleapis.com", "www.youtube-nocookie.com"], "216.239.38.119"),
    ("safe.duckduckgo.com", ["duckduckgo.com", "www.duckduckgo.com"], None),
]
# DNS familial de Cloudflare : bloque les sites pour adultes et les sites malveillants.
FAMILY_DNS = ("1.1.1.3", "1.0.0.3", "2606:4700:4700::1113", "2606:4700:4700::1003")

HOSTS_BEGIN = "# >>> UNTECH Total Security - controle parental (ne pas modifier) >>>"
HOSTS_END = "# <<< UNTECH Total Security - controle parental <<<"
_DOMAIN_RX = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_TIME_RX = re.compile(r"^([01]?\d|2[0-3]):([0-5]\d)$")
WARN_MINUTES = 5


def hosts_path() -> Path:
    return Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "drivers" / "etc" / "hosts"


def normalize_domain(text: str) -> str | None:
    text = text.strip().lower()
    if not text:
        return None
    if "://" not in text:
        text = "http://" + text
    host = (urlparse(text).hostname or "").rstrip(".")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    return host if _DOMAIN_RX.match(host) else None


def expand_domain(domain: str) -> list[str]:
    base = domain[4:] if domain.startswith("www.") else domain
    out = [base, "www." + base]
    if base.count(".") == 1:
        out.append("m." + base)
    return out


# ------------------------------------------------------------------ code
def hash_pin(pin: str, salt: bytes | None = None) -> dict:
    salt = salt or os.urandom(16)
    h = hashlib.scrypt(pin.encode("utf-8"), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
    return {"salt": salt.hex(), "hash": h.hex()}


def verify_pin(pin: str, stored: dict | None) -> bool:
    if not stored:
        return False
    expected = hash_pin(pin, bytes.fromhex(stored["salt"]))["hash"]
    return hmac.compare_digest(expected, stored["hash"])


# ------------------------------------------------------------- verdicts
@dataclass
class Verdict:
    state: str              # "ok", "warn" ou "blocked"
    message: str = ""
    remaining: int | None = None    # minutes


def parse_hm(value: str):
    m = _TIME_RX.match(value or "")
    if not m:
        raise ValueError(f"Heure invalide : {value!r} (format HH:MM)")
    return int(m.group(1)), int(m.group(2))


def fmt_minutes(n: int) -> str:
    h, m = divmod(max(0, int(n)), 60)
    return f"{h} h {m:02d}" if h else f"{m} min"


DEFAULT_CONFIG = {
    "enabled": False,
    "pin": None,
    "categories": [],
    "custom_sites": [],
    "safesearch": True,
    "dns_filter": True,
    "screen_time": {
        "enabled": False,
        "weekday": {"start": "07:00", "end": "21:00", "limit": 120},
        "weekend": {"start": "08:00", "end": "22:00", "limit": 180},
    },
    "blocked_apps": [],
    "apps_mode": "always",          # "always" ou "outside" (hors temps autorisé)
    "applied": {"hosts": False, "dns": False, "domains": 0},
}


class ParentalControl:
    def __init__(self, path: Path | None = None, usage_path: Path | None = None):
        self.path = Path(path) if path else data_dir() / "parental.json"
        self.usage_path = Path(usage_path) if usage_path else data_dir() / "parental_usage.json"
        stored = read_json(self.path, {})
        self.cfg = copy.deepcopy(DEFAULT_CONFIG)
        if isinstance(stored, dict):
            for k, v in stored.items():
                if isinstance(v, dict) and isinstance(self.cfg.get(k), dict):
                    self.cfg[k].update(v)
                else:
                    self.cfg[k] = v
        usage = read_json(self.usage_path, {})
        self.usage = usage if isinstance(usage, dict) else {}
        self.usage.setdefault("days", {})
        self.usage.setdefault("events", [])

    def save(self) -> None:
        atomic_write_json(self.path, self.cfg)

    def _save_usage(self) -> None:
        atomic_write_json(self.usage_path, self.usage)

    @property
    def enabled(self) -> bool:
        return bool(self.cfg["enabled"])

    # ---- code parent
    @property
    def has_pin(self) -> bool:
        return bool(self.cfg.get("pin"))

    def set_pin(self, pin: str) -> None:
        if not re.fullmatch(r"\d{4,8}", pin):
            raise ValueError("Le code parent doit comporter de 4 à 8 chiffres.")
        self.cfg["pin"] = hash_pin(pin)
        self.save()

    def check_pin(self, pin: str) -> bool:
        return verify_pin(pin, self.cfg.get("pin"))

    # ---- sites web
    def blocked_domains(self) -> list[str]:
        domains: list[str] = []
        for key in self.cfg["categories"]:
            if key in CATEGORIES:
                domains += CATEGORIES[key][1]
        domains += self.cfg["custom_sites"]
        out, seen = [], set()
        for d in domains:
            for e in expand_domain(d):
                if e not in seen:
                    seen.add(e)
                    out.append(e)
        return out

    def hosts_block(self, resolver=socket.gethostbyname) -> list[str]:
        if not self.enabled:
            return []
        lines = [f"0.0.0.0 {d}" for d in self.blocked_domains()]
        if self.cfg["safesearch"]:
            for host, domains, fallback in SAFESEARCH:
                try:
                    ip = resolver(host)
                except OSError:
                    ip = fallback
                if ip:
                    lines += [f"{ip} {d}" for d in domains]
        return lines

    @staticmethod
    def merge_hosts(original: str, block: list[str]) -> str:
        """Remplace le bloc UNTECH du fichier hosts (le reste n'est jamais modifié)."""
        kept, inside = [], False
        for line in original.splitlines():
            if line.strip() == HOSTS_BEGIN:
                inside = True
                continue
            if line.strip() == HOSTS_END:
                inside = False
                continue
            if not inside:
                kept.append(line)
        while kept and not kept[-1].strip():
            kept.pop()
        if block:
            kept += ["", HOSTS_BEGIN, *block, HOSTS_END]
        return "\r\n".join(kept) + "\r\n"

    def apply_script(self, new_hosts_file: Path, fallback_profile: str = "off") -> str:
        """Script PowerShell (administrateur) qui installe le fichier hosts et règle le DNS.

        fallback_profile : profil de protection web à rétablir quand le DNS familial est retiré."""
        want_dns = self.enabled and self.cfg["dns_filter"]
        lines = [
            f"Copy-Item -LiteralPath {ps_quote(str(new_hosts_file))} -Destination {ps_quote(str(hosts_path()))} -Force",
        ]
        adapters = "Get-NetAdapter -Physical | Where-Object Status -eq 'Up'"
        if want_dns:
            servers = ",".join(ps_quote(s) for s in FAMILY_DNS)
            lines.append(f"{adapters} | ForEach-Object {{ Set-DnsClientServerAddress -InterfaceIndex "
                         f"$_.ifIndex -ServerAddresses @({servers}) }}")
        elif self.cfg["applied"].get("dns"):
            from .webprotect import dns_script
            lines.append(dns_script(fallback_profile).splitlines()[0])
        lines.append("ipconfig /flushdns | Out-Null")
        return "\n".join(lines)

    def mark_applied(self, block: list[str]) -> None:
        self.cfg["applied"] = {"hosts": bool(block), "dns": self.enabled and self.cfg["dns_filter"],
                               "domains": len(block)}
        self.save()

    # ---- temps d'écran
    def _day_key(self, d: date) -> str:
        return d.isoformat()

    def used_minutes(self, d: date) -> int:
        return int(self.usage["days"].get(self._day_key(d), 0))

    def add_minute(self, now: datetime) -> None:
        k = self._day_key(now.date())
        self.usage["days"][k] = self.used_minutes(now.date()) + 1
        keep = sorted(self.usage["days"])[-60:]
        self.usage["days"] = {d: self.usage["days"][d] for d in keep}
        self._save_usage()

    def grant(self, minutes: int, now: datetime) -> None:
        """Autorise l'ordinateur pendant `minutes`, même hors horaires ou limite atteinte."""
        current = self._override(now)
        start = current if current else now
        self.usage["override_until"] = (start + timedelta(minutes=minutes)).isoformat(timespec="seconds")
        self.log_event(f"Temps supplémentaire accordé : {minutes} min", now)

    def _override(self, now: datetime) -> datetime | None:
        v = self.usage.get("override_until")
        if not v:
            return None
        try:
            until = datetime.fromisoformat(v)
        except ValueError:
            return None
        return until if until > now else None

    def rules_for(self, d: date) -> dict:
        return self.cfg["screen_time"]["weekend" if d.weekday() >= 5 else "weekday"]

    def evaluate(self, now: datetime) -> Verdict:
        st = self.cfg["screen_time"]
        if not self.enabled or not st["enabled"]:
            return Verdict("ok")
        until = self._override(now)
        if until:
            left = int((until - now).total_seconds() // 60)
            return Verdict("warn" if left < WARN_MINUTES else "ok",
                           f"Temps supplémentaire jusqu'à {until:%H:%M}", left)
        rules = self.rules_for(now.date())
        sh, sm = parse_hm(rules["start"])
        eh, em = parse_hm(rules["end"])
        start = now.replace(hour=sh, minute=sm, second=0, microsecond=0)
        end = now.replace(hour=eh, minute=em, second=0, microsecond=0)
        if not (start <= now < end):
            return Verdict("blocked", f"En dehors des heures autorisées ({rules['start']} – {rules['end']})", 0)
        limit = int(rules["limit"])
        used = self.used_minutes(now.date())
        if limit > 0 and used >= limit:
            return Verdict("blocked", f"Temps d'écran du jour épuisé ({fmt_minutes(limit)})", 0)
        to_end = int((end - now).total_seconds() // 60)
        remaining = min(to_end, limit - used) if limit > 0 else to_end
        state = "warn" if remaining < WARN_MINUTES else "ok"
        return Verdict(state, f"Il reste {fmt_minutes(remaining)}", remaining)

    # ---- applications
    def apps_to_block(self, now: datetime) -> list[str]:
        if not self.enabled or not self.cfg["blocked_apps"]:
            return []
        if self.cfg["apps_mode"] == "always" or self.evaluate(now).state == "blocked":
            return list(self.cfg["blocked_apps"])
        return []

    @staticmethod
    def matching_processes(running: list[str], blocked: list[str]) -> list[str]:
        wanted = {b.lower() for b in blocked}
        return sorted({p for p in running if p.lower() in wanted})

    # ---- rapport
    def log_event(self, text: str, now: datetime | None = None) -> None:
        now = now or datetime.now()
        self.usage["events"].append(f"{now:%d/%m %H:%M}  {text}")
        del self.usage["events"][:-300]
        self._save_usage()

    def history(self, now: datetime, days: int = 7) -> list[tuple[date, int, int]]:
        out = []
        for i in range(days - 1, -1, -1):
            d = now.date() - timedelta(days=i)
            out.append((d, self.used_minutes(d), int(self.rules_for(d)["limit"])))
        return out
