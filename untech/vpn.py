"""VPN : pilotage de WireGuard pour Windows à partir de fichiers de configuration .conf."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

from .config import IS_WINDOWS, NO_WINDOW, data_dir, run_cmd
from .elevation import ps_quote, run_elevated

NAME_RX = re.compile(r"^[A-Za-z0-9_=+.-]{1,32}$")
WIREGUARD_DOWNLOAD = "https://www.wireguard.com/install/"
_B64_KEY = re.compile(r"^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=$")


class VpnError(Exception):
    pass


@dataclass
class Tunnel:
    name: str
    path: Path
    endpoint: str = ""
    addresses: list[str] = field(default_factory=list)
    allowed_ips: list[str] = field(default_factory=list)
    dns: list[str] = field(default_factory=list)

    @property
    def full_tunnel(self) -> bool:
        return any(a in ("0.0.0.0/0", "::/0") for a in self.allowed_ips)

    @property
    def server(self) -> str:
        return self.endpoint.rsplit(":", 1)[0] if self.endpoint else "—"


def find_wireguard() -> str | None:
    if not IS_WINDOWS:
        return None
    for base in (os.environ.get("ProgramFiles", r"C:\Program Files"),
                 os.environ.get("ProgramW6432", r"C:\Program Files")):
        p = Path(base) / "WireGuard" / "wireguard.exe"
        if p.is_file():
            return str(p)
    return shutil.which("wireguard")


def sanitize_name(stem: str) -> str:
    name = re.sub(r"[^A-Za-z0-9_=+.-]", "-", stem).strip("-.") or "vpn"
    return name[:32]


def _split(value: str) -> list[str]:
    return [v.strip() for v in value.split(",") if v.strip()]


def parse_config(text: str, name: str, path: Path) -> Tunnel:
    """Analyse et valide une configuration WireGuard."""
    section, iface, peers = None, {}, []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip().lower()
            if section == "peer":
                peers.append({})
            continue
        if "=" not in line:
            raise VpnError(f"Ligne invalide : {raw.strip()}")
        key, value = (s.strip() for s in line.split("=", 1))
        key = key.lower()
        if section == "interface":
            iface[key] = value
        elif section == "peer":
            peers[-1][key] = value
    if not iface.get("privatekey") or not _B64_KEY.match(iface["privatekey"]):
        raise VpnError("Clé privée [Interface] absente ou invalide : ce n'est pas un fichier WireGuard valide.")
    if not iface.get("address"):
        raise VpnError("Adresse [Interface] manquante.")
    if not peers:
        raise VpnError("Aucun serveur [Peer] dans le fichier.")
    peer = peers[0]
    if not peer.get("publickey") or not _B64_KEY.match(peer["publickey"]):
        raise VpnError("Clé publique du serveur [Peer] absente ou invalide.")
    if not peer.get("endpoint"):
        raise VpnError("Adresse du serveur (Endpoint) manquante.")
    return Tunnel(name=name, path=path, endpoint=peer["endpoint"],
                  addresses=_split(iface["address"]), allowed_ips=_split(peer.get("allowedips", "")),
                  dns=_split(iface.get("dns", "")))


class VpnManager:
    SERVICE_PREFIX = "WireGuardTunnel$"

    def __init__(self, directory: Path | None = None, wireguard: str | None = None, elevate=run_elevated):
        self.dir = Path(directory) if directory else data_dir() / "vpn"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.wireguard = wireguard if wireguard is not None else find_wireguard()
        self._elevate = elevate

    @property
    def available(self) -> bool:
        return bool(self.wireguard)

    # -------------------------------------------------------- configurations
    def tunnels(self) -> list[Tunnel]:
        out = []
        for p in sorted(self.dir.glob("*.conf")):
            try:
                out.append(parse_config(p.read_text(encoding="utf-8", errors="replace"), p.stem, p))
            except VpnError:
                continue
        return out

    def get(self, name: str) -> Tunnel:
        for t in self.tunnels():
            if t.name == name:
                return t
        raise VpnError(f"Configuration « {name} » introuvable.")

    def import_config(self, source) -> Tunnel:
        src = Path(source)
        text = src.read_text(encoding="utf-8", errors="replace")
        base = sanitize_name(src.stem.removesuffix(".conf"))
        name, i = base, 2
        while (self.dir / f"{name}.conf").exists():
            suffix = f"-{i}"
            name = base[: 32 - len(suffix)] + suffix
            i += 1
        dest = self.dir / f"{name}.conf"
        tunnel = parse_config(text, name, dest)        # valide avant de copier
        dest.write_text(text, encoding="utf-8")
        return tunnel

    def remove(self, name: str) -> None:
        if self.active_tunnel() == name:
            self.disconnect(name)
        (self.dir / f"{name}.conf").unlink(missing_ok=True)

    # ------------------------------------------------------------ connexion
    def active_tunnel(self) -> str | None:
        if not IS_WINDOWS:
            return None
        cmd = (f"Get-Service -Name {ps_quote(self.SERVICE_PREFIX + '*')} -ErrorAction SilentlyContinue | "
               "Select-Object Name,@{n='S';e={[string]$_.Status}} | ConvertTo-Json -Compress")
        try:
            r = run_cmd(["powershell", "-NoProfile", "-NonInteractive", "-Command", cmd],
                               capture_output=True, text=True, errors="replace", timeout=30,
                               creationflags=NO_WINDOW)
            data = json.loads(r.stdout) if r.stdout.strip() else []
        except (OSError, ValueError, subprocess.TimeoutExpired):
            return None
        for svc in [data] if isinstance(data, dict) else data:
            if svc.get("S") == "Running":
                return svc["Name"][len(self.SERVICE_PREFIX):]
        return None

    def connect_script(self, tunnel: Tunnel, active: str | None) -> str:
        wg = ps_quote(self.wireguard)
        lines = []
        if active:
            lines.append(f"Start-Process -FilePath {wg} -ArgumentList '/uninstalltunnelservice',"
                         f"{ps_quote(active)} -Wait -WindowStyle Hidden")
        lines += [
            "$dir = Join-Path $env:ProgramData 'UNTECH Total Security\\vpn'",
            "New-Item -ItemType Directory -Force -Path $dir | Out-Null",
            # dossier lisible uniquement par les administrateurs et SYSTEM (clés privées)
            "icacls $dir /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null",
            f"$dst = Join-Path $dir {ps_quote(tunnel.name + '.conf')}",
            f"Copy-Item -LiteralPath {ps_quote(str(tunnel.path))} -Destination $dst -Force",
            f"$p = Start-Process -FilePath {wg} -ArgumentList '/installtunnelservice',('\"' + $dst + '\"') "
            "-Wait -PassThru -WindowStyle Hidden",
            "if ($p.ExitCode -ne 0) { exit 1 }",
        ]
        return "\n".join(lines)

    def disconnect_script(self, name: str) -> str:
        stored = ps_quote("UNTECH Total Security\\vpn\\" + name + ".conf")
        return "\n".join([
            f"Start-Process -FilePath {ps_quote(self.wireguard)} -ArgumentList '/uninstalltunnelservice',"
            f"{ps_quote(name)} -Wait -WindowStyle Hidden",
            f"Remove-Item -LiteralPath (Join-Path $env:ProgramData {stored}) "
            "-Force -ErrorAction SilentlyContinue",
        ])

    def connect(self, name: str) -> None:
        if not self.available:
            raise VpnError("WireGuard n'est pas installé.")
        tunnel = self.get(name)
        active = self.active_tunnel()
        if active == name:
            return
        self._elevate(self.connect_script(tunnel, active))

    def disconnect(self, name: str | None = None) -> None:
        name = name or self.active_tunnel()
        if name and self.available:
            self._elevate(self.disconnect_script(name))


def public_ip_info(timeout: int = 10) -> dict:
    """Adresse IP publique et localisation approximative vues par Internet."""
    req = urllib.request.Request("https://ipinfo.io/json", headers={"User-Agent": "UNTECH-Total-Security",
                                                                     "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return {k: data.get(k, "") for k in ("ip", "city", "region", "country", "org")}
    except (OSError, ValueError):
        req = urllib.request.Request("https://api.ipify.org?format=json",
                                     headers={"User-Agent": "UNTECH-Total-Security"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return {"ip": json.loads(resp.read().decode("utf-8")).get("ip", ""),
                    "city": "", "region": "", "country": "", "org": ""}
