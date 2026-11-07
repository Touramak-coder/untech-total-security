"""Protection avancée : active les protections de Microsoft Defender qui bloquent AVANT l'exécution
(règles de réduction de la surface d'attaque, accès contrôlé aux dossiers, PUA, protection réseau, cloud)."""
from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass, field

from .config import IS_WINDOWS, NO_WINDOW, run_cmd
from .elevation import ps_quote

# Règles ASR : (GUID, libellé, recommandée pour un particulier)
ASR_RULES = [
    ("56a863a9-875e-4185-98a7-b882c64b5ce5", "Bloquer les pilotes vulnérables exploités", True),
    ("9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2", "Bloquer le vol d'identifiants Windows (LSASS)", True),
    ("e6db77e5-3df2-4cf1-b95a-636979351e5b", "Bloquer la persistance via WMI", True),
    ("c1db55ab-c21a-4637-bb3f-a12568109d35", "Protection avancée contre les rançongiciels", True),
    ("be9ba2d9-53ea-4cdc-84e5-9b1eeee46550", "Bloquer les exécutables reçus par e-mail ou webmail", True),
    ("d3e037e1-3eb8-44c8-a917-57927947596d", "Empêcher JavaScript/VBScript de lancer un contenu téléchargé", True),
    ("5beb7efe-fd9a-4556-801d-275e5ffc04cc", "Bloquer les scripts obscurcis", True),
    ("d4f940ab-401b-4efc-aadc-ad5f3c50688a", "Empêcher Office de lancer d'autres programmes", True),
    ("3b576869-a4ec-4529-8536-b80a7769e899", "Empêcher Office de créer des exécutables", True),
    ("75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84", "Empêcher Office d'injecter du code", True),
    ("92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b", "Bloquer les appels système des macros Office", True),
    ("26190899-1602-49e8-8b27-eb1d0a1ce869", "Empêcher Outlook de lancer d'autres programmes", True),
    ("7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c", "Empêcher Adobe Reader de lancer d'autres programmes", True),
    ("b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4", "Bloquer les programmes non signés lancés depuis une clé USB", True),
    ("01443614-cd74-433a-b99e-2ecdc07bfc25", "Bloquer les exécutables peu répandus ou trop récents (strict)", False),
    ("d1e49aac-8f56-4280-b9ba-993a6d77406c", "Bloquer les processus lancés par PsExec et WMI (strict)", False),
]
ASR_IDS = {g for g, _, _ in ASR_RULES}
RECOMMENDED_ASR = [g for g, _, rec in ASR_RULES if rec]

# Interrupteurs simples : clé → (libellé, paramètre Set-MpPreference, valeur activée, champ lu)
SWITCHES = {
    "cfa": ("Accès contrôlé aux dossiers (anti-rançongiciel)", "EnableControlledFolderAccess", "Enabled",
            "EnableControlledFolderAccess"),
    "pua": ("Bloquer les logiciels potentiellement indésirables", "PUAProtection", "Enabled", "PUAProtection"),
    "network": ("Protection réseau (sites malveillants)", "EnableNetworkProtection", "Enabled",
                "EnableNetworkProtection"),
    "cloud": ("Protection cloud renforcée", None, None, "CloudBlockLevel"),
}


@dataclass
class HardeningState:
    asr: dict[str, int] = field(default_factory=dict)     # GUID → 0 désactivé, 1 bloqué, 2 audit, 6 avertir
    cfa: bool = False
    pua: bool = False
    network: bool = False
    cloud: bool = False
    tamper: bool | None = None
    available: bool = True

    def asr_enabled(self, guid: str) -> bool:
        return self.asr.get(guid) == 1

    @property
    def score(self) -> tuple[int, int]:
        """(protections actives, protections recommandées)."""
        on = sum(self.asr_enabled(g) for g in RECOMMENDED_ASR) + sum(
            (self.cfa, self.pua, self.network, self.cloud))
        return on, len(RECOMMENDED_ASR) + 4


def _as_list(v):
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def parse_preferences(pref: dict | None, status: dict | None = None) -> HardeningState:
    if not pref:
        return HardeningState(available=False)
    ids = [str(i).lower() for i in _as_list(pref.get("AttackSurfaceReductionRules_Ids"))]
    actions = [int(a) for a in _as_list(pref.get("AttackSurfaceReductionRules_Actions"))]
    asr = {g: a for g, a in zip(ids, actions)}
    return HardeningState(
        asr=asr,
        cfa=int(pref.get("EnableControlledFolderAccess") or 0) == 1,
        pua=int(pref.get("PUAProtection") or 0) == 1,
        network=int(pref.get("EnableNetworkProtection") or 0) == 1,
        cloud=int(pref.get("MAPSReporting") or 0) >= 1 and int(pref.get("CloudBlockLevel") or 0) >= 2,
        tamper=(status or {}).get("IsTamperProtected"),
    )


def read_state() -> HardeningState:
    if not IS_WINDOWS:
        return HardeningState(available=False)
    cmd = ("$p = Get-MpPreference | Select-Object AttackSurfaceReductionRules_Ids,"
           "AttackSurfaceReductionRules_Actions,EnableControlledFolderAccess,PUAProtection,"
           "EnableNetworkProtection,MAPSReporting,CloudBlockLevel; "
           "$s = Get-MpComputerStatus | Select-Object IsTamperProtected; "
           "@{p=$p; s=$s} | ConvertTo-Json -Compress -Depth 4")
    try:
        r = run_cmd(["powershell", "-NoProfile", "-NonInteractive", "-Command", cmd],
                           capture_output=True, text=True, errors="replace", timeout=60,
                           creationflags=NO_WINDOW)
        data = json.loads(r.stdout) if r.stdout.strip() else None
    except (OSError, ValueError, subprocess.TimeoutExpired):
        data = None
    if not data:
        return HardeningState(available=False)
    return parse_preferences(data.get("p"), data.get("s"))


def apply_script(asr_on: list[str], asr_off: list[str], switches: dict[str, bool],
                 allowed_apps: list[str]) -> str:
    """Script PowerShell (administrateur) appliquant les choix de l'utilisateur."""
    lines = []
    if asr_on:
        ids = ",".join(ps_quote(g) for g in asr_on)
        acts = ",".join("'Enabled'" for _ in asr_on)
        lines.append(f"Add-MpPreference -AttackSurfaceReductionRules_Ids @({ids}) "
                     f"-AttackSurfaceReductionRules_Actions @({acts})")
    if asr_off:
        ids = ",".join(ps_quote(g) for g in asr_off)
        acts = ",".join("'Disabled'" for _ in asr_off)
        lines.append(f"Add-MpPreference -AttackSurfaceReductionRules_Ids @({ids}) "
                     f"-AttackSurfaceReductionRules_Actions @({acts})")
    for key, on in switches.items():
        if key == "cloud":
            if on:
                lines.append("Set-MpPreference -MAPSReporting Advanced -SubmitSamplesConsent SendSafeSamples "
                             "-CloudBlockLevel High -CloudExtendedTimeout 50")
            else:
                lines.append("Set-MpPreference -CloudBlockLevel Default")
            continue
        _, param, value, _ = SWITCHES[key]
        lines.append(f"Set-MpPreference -{param} {value if on else 'Disabled'}")
        if key == "cfa" and on:
            # UNTECH doit pouvoir mettre en quarantaine des fichiers dans les dossiers protégés
            for app in allowed_apps:
                lines.append(f"Add-MpPreference -ControlledFolderAccessAllowedApplications {ps_quote(app)}")
    return "\n".join(lines)
