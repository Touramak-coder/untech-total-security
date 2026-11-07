"""Protection web pour tout l'ordinateur : DNS qui bloque les sites malveillants et d'hameçonnage."""
from __future__ import annotations

import json
import subprocess

from .config import IS_WINDOWS, NO_WINDOW, run_cmd
from .elevation import ps_quote

PROFILES = {
    "off": ("Désactivée (DNS de votre fournisseur d'accès)", []),
    "quad9": ("Quad9 – bloque les sites malveillants et d'hameçonnage (Suisse, sans journalisation)",
              ["9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"]),
    "cloudflare": ("Cloudflare – bloque les sites malveillants",
                   ["1.1.1.2", "1.0.0.2", "2606:4700:4700::1112", "2606:4700:4700::1002"]),
    "family": ("Cloudflare Famille – sites malveillants et contenus pour adultes",
               ["1.1.1.3", "1.0.0.3", "2606:4700:4700::1113", "2606:4700:4700::1003"]),
}
ADAPTERS = "Get-NetAdapter -Physical | Where-Object Status -eq 'Up'"


def servers(profile: str) -> list[str]:
    return PROFILES.get(profile, PROFILES["off"])[1]


def dns_script(profile: str) -> str:
    """Commande PowerShell (administrateur) qui règle le DNS de toutes les cartes réseau actives."""
    srv = servers(profile)
    if srv:
        addrs = ",".join(ps_quote(s) for s in srv)
        body = f"Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ServerAddresses @({addrs})"
    else:
        body = "Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ResetServerAddresses"
    return f"{ADAPTERS} | ForEach-Object {{ {body} }}\nipconfig /flushdns | Out-Null"


def detect_profile(addresses: list[str]) -> str | None:
    """Reconnaît le profil à partir des serveurs DNS configurés."""
    found = {a.lower() for a in addresses}
    for key, (_, srv) in PROFILES.items():
        if srv and found & {s.lower() for s in srv}:
            return key
    return None


def current_dns() -> list[str]:
    if not IS_WINDOWS:
        return []
    cmd = (f"{ADAPTERS} | ForEach-Object {{ (Get-DnsClientServerAddress -InterfaceIndex $_.ifIndex)."
           "ServerAddresses }} | ConvertTo-Json -Compress")
    try:
        r = run_cmd(["powershell", "-NoProfile", "-NonInteractive", "-Command", cmd],
                           capture_output=True, text=True, errors="replace", timeout=30,
                           creationflags=NO_WINDOW)
        data = json.loads(r.stdout) if r.stdout.strip() else []
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return []
    return [str(x) for x in (data if isinstance(data, list) else [data])]
