"""Interface graphique d'UNTECH Total Security (tkinter), aux couleurs du logo UNTECH."""
from __future__ import annotations

import argparse
import logging
import os
import queue
import sys
import threading
import time
import traceback
import webbrowser
from datetime import datetime
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from . import (branding, cleaner, hardening, ipc, leaks, parental, passwords, schedule, software, system,
               webprotect)
from .config import APP_NAME, IS_WINDOWS, SHORT_NAME, VERSION, Settings, data_dir, is_frozen
from .core import ProtectionCore
from .elevation import run_elevated
from .parental import ParentalControl
from .scanner import THREAT, Detection
from .vault import Vault, VaultError, WrongPassword
from .vpn import WIREGUARD_DOWNLOAD, VpnError, VpnManager, public_ip_info

# ------------------------------------------------------------------ identité
C = dict(branding.PALETTE)
C.update({
    "field": "#f6f8fc", "select": C["accent_soft"], "heading": "#eef3fa", "trough": "#e3eaf5",
    "disabled": "#a9c4ee", "grad_ok": (C["cyan"], C["accent"]), "grad_warn": ("#f59e0b", "#d97706"),
    "grad_bad": ("#ef4444", "#b91c1c"),
})
FONT = "Segoe UI" if IS_WINDOWS else "DejaVu Sans"
SEMI = "Segoe UI Semibold" if IS_WINDOWS else "DejaVu Sans"
MONO = "Consolas" if IS_WINDOWS else "DejaVu Sans Mono"


def font(size: int, bold: bool = False):
    if bold:
        return (SEMI, size) if IS_WINDOWS else (FONT, size, "bold")
    return (FONT, size)


NAV = [
    ("Protection", [("dashboard", "Tableau de bord"), ("scan", "Analyse"), ("realtime", "Protection en temps réel"),
                    ("protection", "Protection avancée"), ("engines", "Moteurs de détection"),
                    ("quarantine", "Quarantaine")]),
    ("Confidentialité", [("passwords", "Mots de passe"), ("leaks", "Fuites de données"), ("vpn", "VPN")]),
    ("Famille et PC", [("parental", "Contrôle parental"), ("updates", "Mises à jour logicielles"),
                       ("cleaner", "Nettoyage"), ("startup", "Démarrage"), ("remote", "Accès à distance")]),
]
AUTOLOCK_MS = 10 * 60 * 1000
CLIPBOARD_CLEAR_MS = 30 * 1000
POLL_MS = 1500
log = logging.getLogger("untech.interface")


def setup_ui_logging() -> None:
    """Erreurs de l'interface → logs\\interface.log (l'exécutable fenêtré n'a pas de console)."""
    if log.handlers:
        return
    from logging.handlers import RotatingFileHandler
    folder = data_dir() / "logs"
    folder.mkdir(parents=True, exist_ok=True)
    h = RotatingFileHandler(folder / "interface.log", maxBytes=500_000, backupCount=2, encoding="utf-8")
    h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s", "%Y-%m-%d %H:%M:%S"))
    log.addHandler(h)
    log.setLevel(logging.INFO)


def fmt_date(iso: str | None) -> str:
    if not iso:
        return "—"
    try:
        return datetime.fromisoformat(iso).strftime("%d/%m/%Y %H:%M")
    except ValueError:
        return iso


def fmt_int(n: int) -> str:
    return f"{n:,}".replace(",", " ")


def shorten(path: str, n: int = 90) -> str:
    return path if len(path) <= n else path[:30] + "…" + path[-(n - 31):]


def mix(c1: str, c2: str, t: float) -> str:
    a = [int(c1[i:i + 2], 16) for i in (1, 3, 5)]
    b = [int(c2[i:i + 2], 16) for i in (1, 3, 5)]
    return "#%02x%02x%02x" % tuple(round(x + (y - x) * t) for x, y in zip(a, b))


def make_tree(parent, columns, height=10, selectmode="extended"):
    """columns : liste de (id, titre, largeur, étirable)."""
    frame = ttk.Frame(parent, style="Card.TFrame")
    tree = ttk.Treeview(frame, columns=[c[0] for c in columns], show="headings",
                        height=height, selectmode=selectmode)
    for cid, title, width, stretch in columns:
        tree.heading(cid, text=title, anchor="w")
        tree.column(cid, width=width, stretch=stretch, anchor="w")
    sb = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
    tree.configure(yscrollcommand=sb.set)
    tree.pack(side="left", fill="both", expand=True)
    sb.pack(side="right", fill="y")
    for tag, color in (("threat", C["bad"]), ("suspect", C["warn"]), ("ok", C["ok"]),
                       ("muted", C["muted"])):
        tree.tag_configure(tag, foreground=color)
    return frame, tree


class Banner(tk.Canvas):
    """Bandeau en dégradé (cyan → bleu UNTECH) avec un pictogramme d'état."""

    def __init__(self, parent, height: int = 112):
        super().__init__(parent, height=height, highlightthickness=0, bd=0, bg=C["bg"])
        self.colors, self.title, self.text, self.icon = C["grad_ok"], "", "", "ok"
        self.bind("<Configure>", lambda e: self.redraw())

    def set(self, kind: str, title: str, text: str) -> None:
        self.colors = C[f"grad_{kind}"]
        self.title, self.text, self.icon = title, text, kind
        self.redraw()

    def redraw(self) -> None:
        self.delete("all")
        w, h = max(self.winfo_width(), 200), int(self["height"])
        steps = 64
        for i in range(steps):
            x0, x1 = w * i / steps, w * (i + 1) / steps + 1
            self.create_rectangle(x0, 0, x1, h, outline="", fill=mix(*self.colors, i / (steps - 1)))
        # motif discret de circuits, rappel du logo
        lc = mix(self.colors[1], "#ffffff", 0.25)
        for k, y in enumerate((h * 0.32, h * 0.5, h * 0.68)):
            x = w - 210 + k * 14
            self.create_line(x - 80, y, x - 30, y, x - 18, y - 10, x, y - 10, fill=lc, width=2)
            self.create_oval(x, y - 15, x + 10, y - 5, outline=lc, width=2)
        self.create_text(28, h * 0.38, text=self.title, anchor="w", fill="white", font=font(18, True))
        self.create_text(28, h * 0.68, text=self.text, anchor="w", fill="white", font=font(10))
        cx, cy, r = w - 64, h / 2, 30
        self.create_oval(cx - r, cy - r, cx + r, cy + r, fill="white", outline="")
        col = self.colors[1]
        if self.icon == "ok":
            self.create_line(cx - 13, cy + 1, cx - 3, cy + 11, cx + 15, cy - 11, fill=col, width=6,
                             capstyle="round", joinstyle="round")
        elif self.icon == "warn":
            self.create_line(cx, cy - 15, cx, cy + 4, fill=col, width=6, capstyle="round")
            self.create_oval(cx - 4, cy + 10, cx + 4, cy + 18, fill=col, outline="")
        else:
            for s in (1, -1):
                self.create_line(cx - 12, cy - 12 * s, cx + 12, cy + 12 * s, fill=col, width=6, capstyle="round")


class NavItem(tk.Frame):
    def __init__(self, parent, label: str, command):
        super().__init__(parent, bg=C["side"], cursor="hand2")
        self.bar = tk.Frame(self, bg=C["side"], width=4)
        self.bar.pack(side="left", fill="y")
        self.lbl = tk.Label(self, text=label, bg=C["side"], fg=C["side_fg"], font=font(10), anchor="w",
                            padx=18, pady=5)
        self.lbl.pack(side="left", fill="x", expand=True)
        self.active = False
        for w in (self, self.lbl):
            w.bind("<Button-1>", lambda e: command())
            w.bind("<Enter>", lambda e: self._hover(True))
            w.bind("<Leave>", lambda e: self._hover(False))

    def _hover(self, on: bool) -> None:
        if not self.active:
            bg = C["side_hover"] if on else C["side"]
            self.configure(bg=bg)
            self.lbl.configure(bg=bg)

    def set_active(self, on: bool) -> None:
        self.active = on
        bg = C["side_hover"] if on else C["side"]
        self.configure(bg=bg)
        self.lbl.configure(bg=bg, fg="white" if on else C["side_fg"], font=font(10, on))
        self.bar.configure(bg=C["cyan"] if on else C["side"])


# ====================================================================== App
class App:
    def __init__(self, root: tk.Tk, hidden: bool = False, core=None):
        self.root = root
        root.title(APP_NAME)
        root.geometry("1160x780")
        root.minsize(980, 660)
        self._calls: queue.Queue = queue.Queue()
        self.images = {name: tk.PhotoImage(data=getattr(branding, name))
                       for name in ("ICON_64", "EMBLEM_DARK_56", "WORDMARK_LIGHT", "EMBLEM_120", "LOGO_240")}
        self.images["ICON_32"] = self.images["ICON_64"].subsample(2, 2)

        self.settings = Settings()                      # réglages propres à l'interface
        if core is not None:
            self.core, self.remote = core, getattr(core, "service_mode", False)
        else:
            self.core, self.remote = self._connect_core()
        self.core_online = True
        self.st: dict = {}                              # dernier état connu du moteur
        self.cs: dict = {}                              # réglages du moteur
        self._last_event = 0
        self.realtime_log: list[str] = []
        self.vault = Vault()
        self.vpn = VpnManager()
        self.parental = ParentalControl()
        self.hardening_state = None
        self._st_warned = False
        self._st_blocked_since: datetime | None = None
        self._apps_busy = False
        self.system_status: dict | None = None
        self._toasts: list[tk.Toplevel] = []
        self.tray = None
        self._quitting = False
        self.refresh_core(initial=True)

        self._setup_style()
        self._build()
        root.protocol("WM_DELETE_WINDOW", self.on_close)
        root.after(80, self._pump)
        self.show("dashboard")
        self.refresh_system_status()
        threading.Thread(target=self._poll_loop, daemon=True, name="untech-poll").start()
        root.after(60_000, self._parental_tick)
        root.after(15_000, self._apps_tick)
        if hidden:
            root.withdraw()

    # ---------------------------------------------------------- moteur
    def _connect_core(self):
        remote = ipc.connect_service()
        if remote is not None:
            return remote, True
        core = ProtectionCore(data_dir() / "moteur", service_mode=False)
        core.start()
        return core, False

    def cc(self, method: str, *args, default=None, **kwargs):
        """Appel au moteur ; renvoie `default` si le service est injoignable."""
        try:
            return getattr(self.core, method)(*args, **kwargs)
        except ipc.ServiceUnavailable:
            self._set_online(False)
            return default

    def refresh_core(self, initial: bool = False) -> None:
        st = self.cc("status")
        if st:
            self.st = st
        cs = self.cc("get_settings")
        if cs:
            self.cs = cs

    def core_set(self, **changes) -> None:
        try:
            cs = self.cc("update_settings", changes)
        except ipc.RemoteError as exc:
            return self.show_error(exc)
        if cs:
            self.cs = cs

    def _set_online(self, online: bool) -> None:
        if online != self.core_online:
            self.core_online = online
            self.call_soon(self._update_side_status)
            if not online:
                self.call_soon(self.toast, "Service arrêté",
                               "Le service de protection ne répond plus : la protection est interrompue.", "bad")

    def _poll_loop(self) -> None:
        tick = 0
        while not self._quitting:
            time.sleep(POLL_MS / 1000)
            tick += 1
            try:
                ev = self.core.events_since(self._last_event)
                st = self.core.status()
                cs = self.core.get_settings() if tick % 4 == 0 else None
            except ipc.ServiceUnavailable:
                self._set_online(False)
                if self.remote:
                    fresh = ipc.connect_service()          # le service a pu redémarrer (nouvelle clé)
                    if fresh is not None:
                        self.core = fresh
                continue
            except Exception:  # noqa: BLE001
                continue
            self._set_online(True)
            self.call_soon(self._on_poll, ev, st, cs)

    def _on_poll(self, ev: dict, st: dict, cs: dict | None) -> None:
        first = self._last_event == 0
        self._last_event = max(self._last_event, ev["last"])
        self.st = st
        if cs:
            self.cs = cs
        for e in ev["events"]:
            line = f"{datetime.fromisoformat(e['time']):%d/%m %H:%M:%S}  {e['text']}"
            self.realtime_log.append(line)
            self.pages["realtime"].append_log(line)
            if e["notify"] and not first:
                self._notify(e)
        del self.realtime_log[:-500]
        self._update_side_status()
        if self.current in ("dashboard", "realtime", "engines") and ev["events"]:
            self.pages[self.current].on_show()

    def _notify(self, e: dict) -> None:
        det = e.get("detection")
        msg = e["text"]
        if det:
            msg = f"{os.path.basename(det['path'])}\n{det['threat']}"
        action = None
        if e.get("action") == "quarantine" and det:
            def isolate(d=det):
                try:
                    self.cc("quarantine_add", d["path"], d["threat"], d["source"])
                except ipc.RemoteError as exc:
                    self.show_error(exc)
            action = ("Mettre en quarantaine", isolate)
        self.toast(e.get("title") or "Information", msg, e["level"] if e["level"] in C else "info", action=action)

    # ---------------------------------------------------------- threads
    def call_soon(self, fn, *args) -> None:
        """Exécute fn dans le thread de l'interface (sûr depuis n'importe quel thread)."""
        self._calls.put((fn, args))

    def run_bg(self, work, done=None, fail=None) -> None:
        def runner():
            try:
                result = work()
            except Exception as exc:  # noqa: BLE001
                self.call_soon(fail or self.show_error, exc)
            else:
                if done:
                    self.call_soon(done, result)
        threading.Thread(target=runner, daemon=True).start()

    def _pump(self) -> None:
        try:
            while True:
                fn, args = self._calls.get_nowait()
                try:
                    fn(*args)
                except Exception:  # noqa: BLE001
                    log.error("Erreur dans l'interface :\n%s", traceback.format_exc())
        except queue.Empty:
            pass
        if not self._quitting:
            self.root.after(80, self._pump)

    def show_error(self, exc) -> None:
        messagebox.showerror(APP_NAME, str(exc), parent=self.root)

    # ------------------------------------------------------------ style
    def _setup_style(self) -> None:
        self.root.configure(bg=C["bg"])
        st = ttk.Style(self.root)
        st.theme_use("clam")
        st.configure(".", background=C["bg"], foreground=C["text"], font=font(10),
                     bordercolor=C["border"], lightcolor=C["border"], darkcolor=C["border"])
        st.configure("Card.TFrame", background=C["card"], relief="solid", borderwidth=1)
        st.configure("Inner.TFrame", background=C["card"])
        st.configure("Card.TLabel", background=C["card"])
        st.configure("CardMuted.TLabel", background=C["card"], foreground=C["muted"])
        st.configure("Muted.TLabel", foreground=C["muted"])
        st.configure("Title.TLabel", font=font(20, True), foreground=C["navy"])
        st.configure("H2.TLabel", font=font(12, True), background=C["card"], foreground=C["navy"])
        st.configure("Big.TLabel", font=font(15, True), background=C["card"])
        st.configure("Card.TCheckbutton", background=C["card"])
        st.configure("Card.TRadiobutton", background=C["card"])
        st.map("Card.TCheckbutton", background=[("active", C["card"])],
               indicatorcolor=[("selected", C["accent"]), ("!selected", "white")])
        st.map("Card.TRadiobutton", background=[("active", C["card"])],
               indicatorcolor=[("selected", C["accent"]), ("!selected", "white")])
        st.configure("TButton", padding=(12, 6), background="#ffffff", bordercolor=C["border"])
        st.map("TButton", background=[("active", C["accent_light"]), ("disabled", "#f4f6fa")],
               bordercolor=[("active", C["accent_soft"])])
        st.configure("Accent.TButton", background=C["accent"], foreground="white",
                     bordercolor=C["accent"], font=font(10, True))
        st.map("Accent.TButton", background=[("disabled", C["disabled"]), ("active", C["accent_dark"])],
               foreground=[("disabled", "#f1f6fd")], bordercolor=[("active", C["accent_dark"])])
        st.configure("Danger.TButton", foreground=C["bad"])
        st.configure("Treeview", rowheight=28, background=C["card"], fieldbackground=C["card"])
        st.configure("Treeview.Heading", font=font(10, True), background=C["heading"], foreground=C["navy"])
        st.map("Treeview", background=[("selected", C["select"])], foreground=[("selected", C["text"])])
        st.configure("TEntry", padding=6, fieldbackground="white")
        st.map("TEntry", bordercolor=[("focus", C["accent"])], lightcolor=[("focus", C["accent"])])
        st.configure("Horizontal.TProgressbar", background=C["accent"], troughcolor=C["trough"],
                     bordercolor=C["trough"], lightcolor=C["cyan"], darkcolor=C["accent"])
        st.configure("TNotebook", background=C["bg"], borderwidth=0)
        st.configure("TNotebook.Tab", padding=(14, 6), background=C["heading"], foreground=C["muted"])
        st.map("TNotebook.Tab", background=[("selected", C["card"])], foreground=[("selected", C["accent"])])

    # ----------------------------------------------------------- layout
    def _build(self) -> None:
        side = tk.Frame(self.root, bg=C["side"], width=244)
        side.pack(side="left", fill="y")
        side.pack_propagate(False)
        head = tk.Frame(side, bg=C["side"])
        head.pack(fill="x", padx=14, pady=(18, 8))
        tk.Label(head, image=self.images["EMBLEM_DARK_56"], bg=C["side"]).pack(side="left")
        txt = tk.Frame(head, bg=C["side"])
        txt.pack(side="left", padx=(6, 0))
        tk.Label(txt, image=self.images["WORDMARK_LIGHT"], bg=C["side"]).pack(anchor="w")
        tk.Label(txt, text="TOTAL SECURITY", bg=C["side"], fg=C["cyan"], font=font(9, True)).pack(anchor="w", pady=(2, 0))
        tk.Frame(side, bg=C["side_hover"], height=1).pack(fill="x", padx=16, pady=(6, 4))

        self.nav_items: dict[str, NavItem] = {}
        for group, items in NAV:
            tk.Label(side, text=group.upper(), bg=C["side"], fg="#6f84a8", font=font(8, True), anchor="w",
                     padx=22).pack(fill="x", pady=(10, 2))
            for key, label in items:
                item = NavItem(side, label, lambda k=key: self.show(k))
                item.pack(fill="x")
                self.nav_items[key] = item

        foot = tk.Frame(side, bg=C["side"])
        foot.pack(side="bottom", fill="x", padx=14, pady=12)
        self.status_box = tk.Frame(foot, bg=C["side_hover"], padx=12, pady=8)
        self.status_box.pack(fill="x")
        self.status_dot = tk.Label(self.status_box, text="●", bg=C["side_hover"], font=font(12))
        self.status_dot.pack(side="left")
        col = tk.Frame(self.status_box, bg=C["side_hover"])
        col.pack(side="left", padx=(8, 0))
        self.status_main = tk.Label(col, bg=C["side_hover"], fg="white", font=font(10, True), anchor="w")
        self.status_main.pack(anchor="w")
        self.status_sub = tk.Label(col, bg=C["side_hover"], fg=C["side_fg"], font=font(8), anchor="w")
        self.status_sub.pack(anchor="w")
        tk.Label(foot, text="Univers Des Nouvelles Technologies", bg=C["side"], fg="#6f84a8",
                 font=font(8)).pack(anchor="w", pady=(8, 0))
        settings = NavItem(side, "Paramètres", lambda: self.show("settings"))
        settings.pack(side="bottom", fill="x")
        self.nav_items["settings"] = settings

        self.content = ttk.Frame(self.root, padding=(28, 20))
        self.content.pack(side="left", fill="both", expand=True)
        classes = {"dashboard": DashboardPage, "scan": ScanPage, "realtime": RealtimePage,
                   "quarantine": QuarantinePage, "passwords": PasswordsPage, "leaks": LeaksPage,
                   "vpn": VpnPage, "parental": ParentalPage,
                   "cleaner": CleanerPage, "startup": StartupPage, "remote": RemotePage,
                   "settings": SettingsPage, "engines": EnginesPage,
                   "protection": ProtectionPage, "updates": UpdatesPage}
        self.pages = {k: cls(self.content, self) for k, cls in classes.items()}
        self.current: str | None = None
        self._update_side_status()

    def show(self, key: str) -> None:
        if self.current:
            self.pages[self.current].pack_forget()
            self.nav_items[self.current].set_active(False)
        self.current = key
        self.nav_items[key].set_active(True)
        page = self.pages[key]
        page.pack(fill="both", expand=True)
        page.on_show()

    def open_window(self) -> None:
        self.root.deiconify()
        self.root.lift()
        self.root.focus_force()
        self.refresh_dashboard()

    def refresh_dashboard(self) -> None:
        if self.current == "dashboard":
            self.pages["dashboard"].on_show()

    @property
    def realtime_active(self) -> bool:
        return bool(self.core_online and self.st.get("realtime"))

    def protection_level(self) -> str:
        if not self.core_online or not self.st.get("realtime"):
            return "bad"
        return "ok"

    def _update_side_status(self) -> None:
        if not hasattr(self, "status_main"):
            return
        level = self.protection_level()
        if not self.core_online:
            main, sub = "Protection arrêtée", "Service injoignable"
        elif not self.st.get("realtime"):
            main, sub = "À risque", "Protection en temps réel désactivée"
        else:
            main = "Vous êtes protégé"
            sub = "Service Windows actif" if self.remote else "Mode autonome (sans service)"
        self.status_dot.configure(fg=C["ok"] if level == "ok" else C["bad"])
        self.status_main.configure(text=main)
        self.status_sub.configure(text=sub)
        if self.tray:
            self.tray.set_state(level, main)

    # ---------------------------------------------------- statut système
    def refresh_system_status(self) -> None:
        def work():
            return {"defender": system.defender_status(), "firewall": system.firewall_profiles(),
                    "vpn": self.vpn.active_tunnel(), "hardening": hardening.read_state()}

        def done(res):
            self.system_status = res
            self.hardening_state = res.get("hardening")
            self.refresh_dashboard()
        self.run_bg(work, done, lambda e: None)

    def log_rt(self, text: str) -> None:
        line = f"{datetime.now():%d/%m %H:%M:%S}  {text}"
        self.realtime_log.append(line)
        del self.realtime_log[:-500]
        self.pages["realtime"].append_log(line)

    # ----------------------------------------------------- contrôle parental
    def _parental_tick(self) -> None:
        self.root.after(60_000, self._parental_tick)
        pc = self.parental
        if not (pc.enabled and pc.cfg["screen_time"]["enabled"]):
            self._st_blocked_since = None
            return
        now = datetime.now()
        verdict = pc.evaluate(now)
        if verdict.state != "blocked" and system.idle_seconds() < 300:
            pc.add_minute(now)
            verdict = pc.evaluate(now)
        if verdict.state == "blocked":
            if self._st_blocked_since is None:
                self._st_blocked_since = now
                pc.log_event(f"Temps écoulé, verrouillage de la session : {verdict.message}", now)
                self.toast("Temps d'écran terminé", verdict.message +
                           "\nLa session va être verrouillée dans 1 minute.", "bad", ms=55_000)
            elif (now - self._st_blocked_since).total_seconds() >= 50:
                system.lock_workstation()
        else:
            self._st_blocked_since = None
            if verdict.state == "warn" and not self._st_warned:
                self._st_warned = True
                self.toast("Bientôt la fin", f"{verdict.message} d'écran.", "warn")
            elif verdict.state == "ok":
                self._st_warned = False
        if self.current == "parental":
            self.pages["parental"].refresh_today()

    def _apps_tick(self) -> None:
        self.root.after(15_000, self._apps_tick)
        names = self.parental.apps_to_block(datetime.now())
        if not names or self._apps_busy:
            return
        self._apps_busy = True

        def work():
            found = ParentalControl.matching_processes(system.running_processes(), names)
            return [(p, system.kill_process(p)) for p in found]

        def done(res):
            self._apps_busy = False
            for proc, _ok in res:
                self.parental.log_event(f"Application bloquée : {proc}")
                self.toast("Application bloquée", f"{proc} n'est pas autorisée en ce moment.", "warn", ms=6000)

        def fail(_exc):
            self._apps_busy = False
        self.run_bg(work, done, fail)

    # ------------------------------------------------------- notifications
    def toast(self, title: str, message: str, kind: str = "info", action=None, ms: int = 12000):
        win = tk.Toplevel(self.root)
        win.overrideredirect(True)
        win.attributes("-topmost", True)
        win.configure(bg=C["border"])
        outer = tk.Frame(win, bg=C["card"])
        outer.pack(fill="both", expand=True, padx=1, pady=1)
        tk.Frame(outer, bg=C[kind], width=6).pack(side="left", fill="y")
        body = tk.Frame(outer, bg=C["card"], padx=14, pady=10)
        body.pack(side="left", fill="both", expand=True)
        head = tk.Frame(body, bg=C["card"])
        head.pack(fill="x")
        tk.Label(head, image=self.images["ICON_32"], bg=C["card"]).pack(side="left")
        tk.Label(head, text=APP_NAME, bg=C["card"], fg=C["muted"], font=font(8)).pack(side="left", padx=8)
        tk.Label(body, text=title, bg=C["card"], fg=C[kind] if kind != "info" else C["navy"],
                 font=font(11, True), anchor="w").pack(fill="x", pady=(6, 0))
        tk.Label(body, text=message, bg=C["card"], fg=C["text"], font=font(9),
                 justify="left", anchor="w", wraplength=310).pack(fill="x", pady=(2, 8))
        row = tk.Frame(body, bg=C["card"])
        row.pack(fill="x")

        def close():
            if win in self._toasts:
                self._toasts.remove(win)
            win.destroy()
        if action:
            label, cb = action
            ttk.Button(row, text=label, style="Accent.TButton",
                       command=lambda: (close(), cb())).pack(side="left")
        ttk.Button(row, text="Fermer", command=close).pack(side="right")
        win.update_idletasks()
        w, h = 370, win.winfo_reqheight()
        offset = sum(t.winfo_height() + 10 for t in self._toasts if t.winfo_exists())
        x = win.winfo_screenwidth() - w - 20
        y = win.winfo_screenheight() - h - 70 - offset
        win.geometry(f"{w}x{h}+{x}+{y}")
        self._toasts.append(win)
        win.after(ms, lambda: win.winfo_exists() and close())

    # ------------------------------------------------------- presse-papiers
    def copy_secret(self, text: str) -> None:
        self.root.clipboard_clear()
        self.root.clipboard_append(text)

        def clear():
            try:
                if self.root.clipboard_get() == text:
                    self.root.clipboard_clear()
            except tk.TclError:
                pass
        self.root.after(CLIPBOARD_CLEAR_MS, clear)

    # --------------------------------------------------------- fermeture
    def ask_parent_pin(self, reason: str) -> bool:
        vals = ask_secrets(self.root, "Code parent", [f"{reason}\nCode parent"])
        if vals is None:
            return False
        if self.parental.check_pin(vals[0]):
            return True
        messagebox.showerror(APP_NAME, "Code parent incorrect.", parent=self.root)
        return False

    def on_close(self) -> None:
        """Fermer la fenêtre : UNTECH reste dans la zone de notification."""
        if self.tray is not None:
            self.root.withdraw()
            if not self.settings.get("tray_hint_shown"):
                self.settings.set("tray_hint_shown", True)
                self.toast("Toujours actif", f"{SHORT_NAME} continue de vous protéger depuis la zone de "
                           "notification, à côté de l'horloge.", "info", ms=7000)
            return
        self.quit()

    def quit(self) -> None:
        if self.parental.enabled and not self.ask_parent_pin("Le contrôle parental est actif."):
            return
        if not self.remote and self.realtime_active:
            if not messagebox.askyesno(APP_NAME, "Le service Windows n'est pas installé : la protection en "
                                       "temps réel s'arrête si vous quittez.\n\nQuitter quand même ?",
                                       icon="warning", parent=self.root):
                return
        self._quitting = True
        if self.tray is not None:
            self.tray.stop()
        if not self.remote:
            self.core.stop()
        self.vault.lock()
        self.root.destroy()


# ===================================================================== pages
class Page(ttk.Frame):
    title = ""
    subtitle = ""

    def __init__(self, parent, app: App):
        super().__init__(parent)
        self.app = app
        ttk.Label(self, text=self.title, style="Title.TLabel").pack(anchor="w")
        ttk.Label(self, text=self.subtitle, style="Muted.TLabel", wraplength=820,
                  justify="left").pack(anchor="w", pady=(2, 14))
        self.build()

    def build(self) -> None:
        pass

    def on_show(self) -> None:
        pass

    def card(self, parent=None, title: str | None = None, **pack) -> ttk.Frame:
        f = ttk.Frame(parent or self, style="Card.TFrame", padding=16)
        f.pack(fill=pack.pop("fill", "x"), expand=pack.pop("expand", False),
               pady=pack.pop("pady", (0, 14)), **pack)
        if title:
            ttk.Label(f, text=title, style="H2.TLabel").pack(anchor="w", pady=(0, 8))
        return f

    @staticmethod
    def row(parent) -> ttk.Frame:
        r = ttk.Frame(parent, style="Inner.TFrame")
        r.pack(fill="x", pady=(8, 0))
        return r

    def listbox(self, parent, height: int = 4) -> tk.Listbox:
        return tk.Listbox(parent, height=height, relief="flat", bg=C["field"], font=font(10),
                          highlightthickness=1, highlightcolor=C["accent"], highlightbackground=C["border"],
                          selectbackground=C["select"], selectforeground=C["text"])


# ----------------------------------------------------------- tableau de bord
class DashboardPage(Page):
    title = "Tableau de bord"
    subtitle = "Vue d'ensemble de la protection de votre ordinateur."

    def build(self):
        self.banner = Banner(self)
        self.banner.pack(fill="x", pady=(0, 14))
        self.checks = self.card(title="État de la protection")
        self.check_rows = ttk.Frame(self.checks, style="Inner.TFrame")
        self.check_rows.pack(fill="x")
        actions = self.card(title="Actions rapides", pady=0)
        r = self.row(actions)
        ttk.Button(r, text="Lancer une analyse rapide", style="Accent.TButton",
                   command=self.quick_scan).pack(side="left")
        ttk.Button(r, text="Protection avancée",
                   command=lambda: self.app.show("protection")).pack(side="left", padx=8)
        ttk.Button(r, text="Mises à jour logicielles",
                   command=lambda: self.app.show("updates")).pack(side="left")
        ttk.Button(r, text="Actualiser", command=self.app.refresh_system_status).pack(side="right")

    def quick_scan(self):
        self.app.show("scan")
        self.app.pages["scan"].start("quick")

    def _status(self):
        a, s = self.app, self.app.st
        rows = []
        if not a.core_online:
            rows.append(("bad", "Service de protection", "Injoignable – la protection est interrompue"))
        else:
            rows.append(("ok", "Protection en temps réel", "Active" + (" (service Windows)" if a.remote else ""))
                        if s.get("realtime") else ("bad", "Protection en temps réel", "Désactivée"))
        st = a.system_status
        if not IS_WINDOWS:
            rows.append(("warn", "Microsoft Defender", "Disponible uniquement sous Windows"))
        elif st is None:
            rows.append(("info", "Microsoft Defender", "Vérification…"))
        else:
            d = st.get("defender")
            if not d:
                rows.append(("warn", "Microsoft Defender", "État inconnu (autre antivirus installé ?)"))
            elif not d.get("RealTimeProtectionEnabled"):
                rows.append(("bad", "Microsoft Defender", "Protection en temps réel désactivée"))
            else:
                age = d.get("AntivirusSignatureAge") or 0
                rows.append(("warn" if age > 3 else "ok", "Microsoft Defender",
                             f"Actif – signatures de {age} jour(s)"))
            fw = st.get("firewall")
            if not fw:
                rows.append(("warn", "Pare-feu Windows", "État inconnu"))
            else:
                off = [k for k, v in fw.items() if not v]
                rows.append(("bad", "Pare-feu Windows", "Désactivé : " + ", ".join(off)) if off
                            else ("ok", "Pare-feu Windows", "Actif sur tous les réseaux"))
        hs = a.hardening_state
        if hs is not None and hs.available:
            on, total = hs.score
            rows.append(("ok" if on == total else "warn", "Protection avancée",
                         f"{on} sur {total} protections actives"))
        prof = a.settings.get("web_profile") or "off"
        if a.parental.cfg["applied"].get("dns"):
            rows.append(("ok", "Protection web", "DNS familial (contrôle parental)"))
        else:
            rows.append(("ok", "Protection web", webprotect.PROFILES[prof][0].split(" – ")[0]) if prof != "off"
                        else ("warn", "Protection web", "Désactivée"))
        last = s.get("last_scan")
        if not last:
            rows.append(("warn", "Dernière analyse", "Jamais"))
        else:
            days = (datetime.now() - datetime.fromisoformat(last)).days
            rows.append(("warn" if days > 7 else "ok", "Dernière analyse",
                         f"{fmt_date(last)} – {s.get('last_scan_summary') or ''}"))
        engines = s.get("engines") or []
        active = sum(1 for _, on, _ in engines if on)
        age = s.get("signatures_age")
        rows.append(("warn" if age is None or age > 72 else "ok", "Moteurs de détection",
                     f"{active} sur {len(engines)} actifs – " + (f"empreintes du {fmt_date(s['signatures_updated'])}"
                                                          if s.get("signatures_updated") else "empreintes jamais mises à jour")))
        rows.append(("info", "Quarantaine", f"{s.get('quarantine', 0)} élément(s) isolé(s)"))
        outdated = a.settings.get("outdated_count")
        if outdated is not None:
            rows.append(("warn" if outdated else "ok", "Logiciels", f"{outdated} à mettre à jour" if outdated
                         else "Tous à jour"))
        if st is not None and IS_WINDOWS:
            tunnel = st.get("vpn")
            rows.append(("ok", "VPN", f"Connecté ({tunnel})") if tunnel else ("info", "VPN", "Non connecté"))
        rows.append(("ok", "Contrôle parental", "Actif") if a.parental.enabled
                    else ("info", "Contrôle parental", "Désactivé"))
        rows.append(("ok", "Coffre-fort de mots de passe", "Configuré") if a.vault.exists()
                    else ("warn", "Coffre-fort de mots de passe", "Non configuré"))
        return rows

    def on_show(self):
        rows = self._status()
        for w in self.check_rows.winfo_children():
            w.destroy()
        half = (len(rows) + 1) // 2
        cols = [ttk.Frame(self.check_rows, style="Inner.TFrame") for _ in range(2)]
        for i, c in enumerate(cols):
            c.pack(side="left", fill="both", expand=True, padx=(0, 18) if i == 0 else 0)
        for i, (kind, label, value) in enumerate(rows):
            r = ttk.Frame(cols[0 if i < half else 1], style="Inner.TFrame")
            r.pack(fill="x", pady=3)
            tk.Label(r, text="●", fg=C[kind], bg=C["card"], font=font(11)).pack(side="left", anchor="n")
            box = ttk.Frame(r, style="Inner.TFrame")
            box.pack(side="left", padx=(8, 0), fill="x")
            ttk.Label(box, text=label, style="Card.TLabel", font=font(10, True)).pack(anchor="w")
            ttk.Label(box, text=value, style="CardMuted.TLabel", wraplength=360).pack(anchor="w")
        kinds = {k for k, _, _ in rows}
        if "bad" in kinds:
            self.banner.set("bad", "Votre ordinateur est à risque",
                            "Une ou plusieurs protections essentielles sont désactivées.")
        elif "warn" in kinds:
            self.banner.set("warn", "Attention recommandée",
                            "Votre ordinateur est protégé, mais certains points peuvent être améliorés.")
        else:
            self.banner.set("ok", "Votre ordinateur est protégé", "Toutes les protections sont actives.")


# ------------------------------------------------------------------ analyse
class ScanPage(Page):
    title = "Analyse antivirus"
    subtitle = ("Recherche de logiciels malveillants avec tous les moteurs actifs : empreintes, Microsoft "
                "Defender, règles YARA, ClamAV, analyse des exécutables et heuristiques.")

    def build(self):
        self.job: str | None = None
        self.detections: dict[str, Detection] = {}
        opts = self.card(title="Type d'analyse")
        self.mode = tk.StringVar(value="quick")
        for value, text in (("quick", "Rapide – Téléchargements, Bureau, Documents, fichiers temporaires, démarrage"),
                            ("full", "Complète – tous les disques (peut durer longtemps)"),
                            ("folder", "Dossier personnalisé…"), ("file", "Un seul fichier…")):
            ttk.Radiobutton(opts, text=text, value=value, variable=self.mode,
                            style="Card.TRadiobutton").pack(anchor="w", pady=1)
        r = self.row(opts)
        self.start_btn = ttk.Button(r, text="Lancer l'analyse", style="Accent.TButton",
                                    command=lambda: self.start(self.mode.get()))
        self.start_btn.pack(side="left")
        self.stop_btn = ttk.Button(r, text="Arrêter", command=self.stop, state="disabled")
        self.stop_btn.pack(side="left", padx=8)
        self.progress = ttk.Progressbar(opts, mode="indeterminate")
        self.progress.pack(fill="x", pady=(12, 4))
        self.status = ttk.Label(opts, text="Prêt.", style="CardMuted.TLabel")
        self.status.pack(anchor="w")

        res = self.card(title="Résultats", fill="both", expand=True)
        tf, self.tree = make_tree(res, [("file", "Fichier", 380, True), ("threat", "Menace", 280, True),
                                        ("level", "Niveau", 80, False), ("source", "Source", 130, False)],
                                  height=6)
        tf.pack(fill="both", expand=True)
        r = self.row(res)
        ttk.Button(r, text="Mettre en quarantaine",
                   command=lambda: self.isolate(self.tree.selection())).pack(side="left")
        ttk.Button(r, text="Tout mettre en quarantaine",
                   command=lambda: self.isolate(self.tree.get_children())).pack(side="left", padx=8)
        ttk.Button(r, text="Toujours autoriser", command=self.allow).pack(side="left")
        ttk.Button(r, text="Vérifier sur VirusTotal", command=self.vt_check).pack(side="right")

        sig = self.card(pady=0)
        r = ttk.Frame(sig, style="Inner.TFrame")
        r.pack(fill="x")
        self.sig_label = ttk.Label(r, style="Card.TLabel")
        self.sig_label.pack(side="left")
        ttk.Button(r, text="Gérer les moteurs", command=lambda: self.app.show("engines")).pack(side="right")

    def on_show(self):
        s = self.app.st
        engines = s.get("engines") or []
        on = [n for n, active, _ in engines if active]
        self.sig_label.configure(text=f"Moteurs actifs : {len(on)} sur {len(engines)} – "
                                      f"{fmt_int(s.get('signatures', 0))} empreintes"
                                      + (f", {s['yara_rules']} règles YARA" if s.get("yara_rules") else ""))

    @property
    def busy(self) -> bool:
        return self.job is not None

    def start(self, mode: str):
        if self.job is not None:
            return
        if mode == "folder":
            d = filedialog.askdirectory(title="Choisir un dossier à analyser", parent=self)
            mode, roots = "roots", [d] if d else []
        elif mode == "file":
            f = filedialog.askopenfilename(title="Choisir un fichier à analyser", parent=self)
            mode, roots = "roots", [f] if f else []
        else:
            roots = None
        if mode == "roots" and not roots:
            return
        try:
            job = self.app.cc("scan_start", mode, roots, label="Analyse",
                              use_defender=bool(self.app.cs.get("use_defender", True)))
        except (ipc.RemoteError, ValueError) as exc:
            return self.app.show_error(exc)
        if not job:
            return
        self.job = job
        self.tree.delete(*self.tree.get_children())
        self.detections.clear()
        self.start_btn.state(["disabled"])
        self.stop_btn.state(["!disabled"])
        self.progress.start(12)
        self.status.configure(text="Analyse en cours…")
        self.after(400, self._poll)

    def _poll(self):
        if self.job is None:
            return
        try:
            st = self.app.cc("scan_status", self.job)
        except ipc.RemoteError as exc:
            self._finish()
            return self.app.show_error(exc)
        if st is None:
            self._finish()
            return
        if st["running"]:
            self.status.configure(text=f"{fmt_int(st['files'])} fichiers analysés – {st['found']} détection(s)   "
                                       f"{shorten(st['current'], 80)}")
            self.after(400, self._poll)
            return
        self._finish()
        if st.get("error"):
            return self.app.show_error(st["error"])
        self._done(st["report"])

    def stop(self):
        if self.job:
            self.app.cc("scan_cancel", self.job)
            self.status.configure(text="Arrêt en cours…")

    def _finish(self):
        self.job = None
        self.progress.stop()
        self.progress["value"] = 0
        self.start_btn.state(["!disabled"])
        self.stop_btn.state(["disabled"])

    def _done(self, report: dict):
        for d in report["detections"]:
            det = Detection(**d)
            iid = self.tree.insert("", "end", values=(det.path, det.threat, det.severity, det.source),
                                   tags=("threat" if det.severity == THREAT else "suspect",))
            self.detections[iid] = det
        mins, secs = divmod(int(report["duration"]), 60)
        word = "interrompue" if report["cancelled"] else "terminée"
        self.status.configure(text=f"Analyse {word} en {mins} min {secs:02d} s : {report.get('summary', '')}"
                                   f" ({report['errors']} élément(s) inaccessible(s)).")
        n = len(report["detections"])
        if n:
            self.app.toast("Analyse terminée", f"{n} élément(s) dangereux ou suspect(s) trouvé(s).", "bad")
        self.app.refresh_core()
        self.app.refresh_dashboard()

    def isolate(self, iids) -> int:
        errors, done = [], 0
        for iid in list(iids):
            det = self.detections.get(iid)
            if not det:
                continue
            try:
                self.app.cc("quarantine_add", det.path, det.threat, det.source)
                self.tree.delete(iid)
                done += 1
            except (ipc.RemoteError, OSError) as exc:
                errors.append(f"{det.path} : {exc}")
        if errors:
            messagebox.showwarning(APP_NAME, "Certains fichiers n'ont pas pu être isolés :\n\n"
                                   + "\n".join(errors[:10]), parent=self)
        self.app.refresh_core()
        return done

    def allow(self):
        iids = [i for i in self.tree.selection() if i in self.detections]
        if not iids:
            return messagebox.showinfo(APP_NAME, "Sélectionnez un ou plusieurs résultats.", parent=self)
        if not messagebox.askyesno(APP_NAME, "Autoriser définitivement ces fichiers ? Ne le faites que si vous "
                                   "êtes certain qu'il s'agit d'une fausse alerte.", icon="warning", parent=self):
            return
        for iid in iids:
            det = self.detections[iid]
            try:
                self.app.cc("allow", det.sha256, os.path.basename(det.path))
            except ipc.RemoteError as exc:
                return self.app.show_error(exc)
            self.tree.delete(iid)
        self.app.refresh_core()

    def vt_check(self):
        if not self.app.st.get("vt"):
            if messagebox.askyesno(APP_NAME, "Configurez d'abord votre clé VirusTotal gratuite. "
                                   "Ouvrir les moteurs de détection ?", parent=self):
                self.app.show("engines")
            return
        iids = [i for i in self.tree.selection() if i in self.detections][:4]
        if not iids:
            return messagebox.showinfo(APP_NAME, "Sélectionnez un ou plusieurs résultats.", parent=self)
        self.status.configure(text="Interrogation de VirusTotal (4 fichiers par minute au maximum)…")
        dets = {iid: self.detections[iid] for iid in iids}

        def work():
            return [(iid, self.app.core.vt_lookup(d.sha256)) for iid, d in dets.items()]

        def done(results):
            for iid, text in results:
                if self.tree.exists(iid):
                    vals = list(self.tree.item(iid, "values"))
                    vals[1] = f"{vals[1]}  |  {text}"
                    self.tree.item(iid, values=vals)
            self.status.configure(text="Vérification VirusTotal terminée.")
        self.app.run_bg(work, done)


# ------------------------------------------------------- moteurs de détection
class EnginesPage(Page):
    title = "Moteurs de détection"
    subtitle = ("UNTECH combine plusieurs moteurs, du plus rapide au plus complet. Plus il y en a "
                "d'actifs, meilleure est la détection, y compris des menaces récentes.")

    def build(self):
        self.list_card = self.card(title="État des moteurs")
        self.rows = ttk.Frame(self.list_card, style="Inner.TFrame")
        self.rows.pack(fill="x")
        r = self.row(self.list_card)
        self.upd_btn = ttk.Button(r, text="Mettre à jour", style="Accent.TButton",
                                  command=lambda: self._update("recent"))
        self.upd_btn.pack(side="left")
        self.full_btn = ttk.Button(r, text="Base complète", command=lambda: self._update("full"))
        self.full_btn.pack(side="left", padx=8)
        self.yara_btn = ttk.Button(r, text="Règles YARA", command=self._update_yara)
        self.yara_btn.pack(side="left")
        ttk.Button(r, text="Importer…", command=self._import).pack(side="left", padx=8)
        self.busy = ttk.Label(self.list_card, style="CardMuted.TLabel")
        self.busy.pack(anchor="w", pady=(8, 0))
        self.v_auto = tk.BooleanVar()
        self.v_pe = tk.BooleanVar()
        r = self.row(self.list_card)
        ttk.Checkbutton(r, text="Mises à jour automatiques", variable=self.v_auto, style="Card.TCheckbutton",
                        command=lambda: self.app.core_set(auto_update=self.v_auto.get())).pack(side="left")
        ttk.Checkbutton(r, text="Analyse des exécutables", variable=self.v_pe, style="Card.TCheckbutton",
                        command=lambda: self.app.core_set(pe_heuristics=self.v_pe.get())).pack(side="left", padx=16)

        vt = self.card(title="VirusTotal – avis de plus de 70 antivirus")
        ttk.Label(vt, style="CardMuted.TLabel", wraplength=780, justify="left", text=(
            "Vérifie en ligne chaque nouveau programme téléchargé ou lancé (seule son empreinte est envoyée). "
            "Clé API gratuite : compte virustotal.com › profil › API key.")).pack(anchor="w")
        r = self.row(vt)
        self.vt_key = tk.StringVar()
        ttk.Entry(r, textvariable=self.vt_key, show="•", width=38).pack(side="left")
        ttk.Button(r, text="Enregistrer et tester", style="Accent.TButton", command=self._save_vt).pack(side="left", padx=8)
        ttk.Button(r, text="Obtenir une clé",
                   command=lambda: webbrowser.open("https://www.virustotal.com/gui/join-us")).pack(side="left")
        self.vt_status = ttk.Label(vt, style="CardMuted.TLabel")
        self.vt_status.pack(anchor="w", pady=(6, 0))

        clam = self.card(pady=0)
        r = ttk.Frame(clam, style="Inner.TFrame")
        r.pack(fill="x")
        ttk.Label(r, style="CardMuted.TLabel", wraplength=520, justify="left", text=(
            "ClamAV (facultatif, gratuit) ajoute des millions de signatures : installez-le, lancez "
            "freshclam puis le service clamd. UNTECH le détecte automatiquement.")).pack(side="left")
        ttk.Button(r, text="Revérifier", command=self._recheck).pack(side="right")
        ttk.Button(r, text="Télécharger ClamAV",
                   command=lambda: webbrowser.open("https://www.clamav.net/downloads")).pack(side="right", padx=8)

    def on_show(self):
        s, cs = self.app.st, self.app.cs
        self.v_auto.set(bool(cs.get("auto_update")))
        self.v_pe.set(bool(cs.get("pe_heuristics")))
        for w in self.rows.winfo_children():
            w.destroy()
        for name, active, detail in s.get("engines") or []:
            r = ttk.Frame(self.rows, style="Inner.TFrame")
            r.pack(fill="x", pady=2)
            tk.Label(r, text="●", fg=C["ok"] if active else C["muted"], bg=C["card"], font=font(12)).pack(side="left")
            ttk.Label(r, text=name, style="Card.TLabel", width=36).pack(side="left", padx=(8, 0))
            ttk.Label(r, text=detail, style="CardMuted.TLabel").pack(side="left")
        parts = [f"Empreintes mises à jour : {fmt_date(s.get('signatures_updated'))}"
                 + ("" if s.get("signatures_full") else " (base complète non téléchargée)")]
        if s.get("yara_available"):
            parts.append("règles YARA : " + (fmt_date(s["yara_updated"]) if s.get("yara_updated")
                                             else "règles intégrées uniquement"))
        else:
            self.yara_btn.state(["disabled"])
        self.busy.configure(text=" · ".join(parts))
        self.vt_status.configure(text="Clé configurée." if s.get("vt") else "Aucune clé configurée.",
                                 foreground=C["ok"] if s.get("vt") else C["muted"])

    def _buttons(self, enabled: bool):
        for b in (self.upd_btn, self.full_btn, self.yara_btn):
            b.state(["!disabled"] if enabled else ["disabled"])

    def _run(self, busy_text, work, done_msg):
        self._buttons(False)
        self.busy.configure(text=busy_text)

        def done(res):
            self._buttons(True)
            self.app.refresh_core()
            self.on_show()
            messagebox.showinfo(APP_NAME, done_msg(res), parent=self)

        def fail(exc):
            self._buttons(True)
            self.app.refresh_core()
            self.on_show()
            self.app.show_error(f"Opération impossible : {exc}")
        self.app.run_bg(work, done, fail)

    def _update(self, kind):
        self._run("Téléchargement de la base complète (plusieurs dizaines de Mo)…" if kind == "full"
                  else "Téléchargement des empreintes récentes…",
                  lambda: self.app.core.update_signatures(kind),
                  lambda n: f"{fmt_int(n)} nouvelle(s) empreinte(s) ajoutée(s).")

    def _update_yara(self):
        self._run("Téléchargement et compilation des règles YARA (1 à 2 minutes)…",
                  self.app.core.update_yara,
                  lambda r: f"{r['rules']} règles actives ({r['files']} fichiers, {r['failed']} ignorés).")

    def _import(self):
        f = filedialog.askopenfilename(title="Importer des empreintes (.txt) ou des règles YARA (.yar)",
                                       parent=self, filetypes=[("Empreintes ou règles", "*.txt *.csv *.yar *.yara"),
                                                               ("Tous", "*.*")])
        if f:
            self._run("Import…", lambda: self.app.core.import_file(f), lambda msg: msg)

    def _recheck(self):
        self.app.run_bg(self.app.core.recheck_clamav, lambda _: (self.app.refresh_core(), self.on_show()))

    def _save_vt(self):
        key = self.vt_key.get().strip()
        self.vt_status.configure(text="Test de la clé…", foreground=C["muted"])

        def done(ok):
            self.vt_key.set("")
            self.app.refresh_core()
            self.on_show()
            if ok:
                self.vt_status.configure(text="Clé valide et enregistrée (chiffrée par Windows).", foreground=C["ok"])

        def fail(exc):
            self.vt_status.configure(text=str(exc), foreground=C["bad"])
        self.app.run_bg(lambda: self.app.core.set_vt_key(key), done, fail)


# ------------------------------------------------------------ temps réel
class RealtimePage(Page):
    title = "Protection en temps réel"
    subtitle = ("Chaque fichier qui arrive dans les dossiers surveillés est analysé dès qu'il est complet, "
                "et chaque programme lancé est vérifié. Avec le service Windows, la protection est active "
                "dès le démarrage de l'ordinateur, pour tous les comptes.")

    def build(self):
        top = self.card()
        r = ttk.Frame(top, style="Inner.TFrame")
        r.pack(fill="x")
        self.state_label = ttk.Label(r, style="Big.TLabel")
        self.state_label.pack(side="left")
        self.toggle_btn = ttk.Button(r, command=self.toggle)
        self.toggle_btn.pack(side="right")
        self.mode_label = ttk.Label(top, style="CardMuted.TLabel")
        self.mode_label.pack(anchor="w", pady=(4, 0))
        self.auto_q = tk.BooleanVar()
        ttk.Checkbutton(top, text="Mettre automatiquement en quarantaine les menaces confirmées",
                        variable=self.auto_q, style="Card.TCheckbutton",
                        command=lambda: self.app.core_set(auto_quarantine=self.auto_q.get())).pack(anchor="w", pady=(8, 0))

        fc = self.card(title="Dossiers surveillés")
        self.lb = self.listbox(fc)
        self.lb.pack(fill="x")
        r = self.row(fc)
        ttk.Button(r, text="Ajouter un dossier…", command=self.add_folder).pack(side="left")
        ttk.Button(r, text="Retirer", command=self.remove_folder).pack(side="left", padx=8)
        ttk.Button(r, text="Rétablir les dossiers par défaut", command=self.reset_folders).pack(side="left")

        lc = self.card(title="Journal d'activité", fill="both", expand=True, pady=0)
        self.log = tk.Text(lc, height=8, relief="flat", bg=C["field"], font=(MONO, 9), state="disabled", wrap="none")
        self.log.pack(fill="both", expand=True)

    def on_show(self):
        active = self.app.realtime_active
        self.state_label.configure(text="Activée" if active else "Désactivée",
                                   foreground=C["ok"] if active else C["bad"])
        self.toggle_btn.configure(text="Désactiver" if active else "Activer",
                                  style="TButton" if active else "Accent.TButton")
        self.mode_label.configure(text="Assurée par le service Windows UNTECH (droits SYSTEM)." if self.app.remote
                                  else "Mode autonome : la protection s'arrête quand vous quittez UNTECH.")
        self.auto_q.set(bool(self.app.cs.get("auto_quarantine")))
        self.lb.delete(0, "end")
        for f in self.app.cs.get("watched_effective") or []:
            self.lb.insert("end", f)
        self.log.configure(state="normal")
        self.log.delete("1.0", "end")
        self.log.insert("end", "\n".join(reversed(self.app.realtime_log)))
        self.log.configure(state="disabled")

    def append_log(self, line):
        if self.app.current == "realtime":
            self.log.configure(state="normal")
            self.log.insert("1.0", line + "\n")
            self.log.configure(state="disabled")

    def toggle(self):
        enable = not self.app.realtime_active
        if not enable and not messagebox.askyesno(APP_NAME, "Désactiver la protection en temps réel ?", parent=self):
            return
        try:
            self.app.cc("set_realtime", enable)
        except ipc.RemoteError as exc:
            return self.app.show_error(exc)
        self.app.refresh_core()
        self.app._update_side_status()
        self.on_show()

    def _set_folders(self, folders):
        self.app.core_set(watched_folders=folders)
        self.on_show()

    def add_folder(self):
        d = filedialog.askdirectory(title="Dossier à surveiller", parent=self)
        if d:
            folders = list(self.app.cs.get("watched_effective") or [])
            d = os.path.normpath(d)
            if d not in folders:
                self._set_folders(folders + [d])

    def remove_folder(self):
        sel = set(self.lb.curselection())
        if sel:
            folders = [f for i, f in enumerate(self.app.cs.get("watched_effective") or []) if i not in sel]
            if not folders:
                return messagebox.showinfo(APP_NAME, "Gardez au moins un dossier surveillé, "
                                           "ou désactivez la protection.", parent=self)
            self._set_folders(folders)

    def reset_folders(self):
        self._set_folders([])


# ------------------------------------------------------------ quarantaine
class QuarantinePage(Page):
    title = "Quarantaine"
    subtitle = ("Les fichiers isolés sont chiffrés et ne peuvent plus s'exécuter. Restaurez un "
                "fichier uniquement si vous êtes certain qu'il est sans danger.")

    def build(self):
        c = self.card(fill="both", expand=True, pady=0)
        tf, self.tree = make_tree(c, [("name", "Fichier", 200, True), ("threat", "Menace", 240, True),
                                      ("date", "Date", 130, False), ("orig", "Emplacement d'origine", 300, True)])
        tf.pack(fill="both", expand=True)
        r = self.row(c)
        ttk.Button(r, text="Restaurer", command=self.restore).pack(side="left")
        ttk.Button(r, text="Supprimer définitivement", style="Danger.TButton",
                   command=self.delete).pack(side="left", padx=8)
        ttk.Button(r, text="Vider la quarantaine", style="Danger.TButton", command=self.clear).pack(side="left")
        self.count = ttk.Label(r, style="CardMuted.TLabel")
        self.count.pack(side="right")

    def on_show(self):
        self.tree.delete(*self.tree.get_children())
        items = self.app.cc("quarantine_list", default=[]) or []
        for it in reversed(items):
            self.tree.insert("", "end", iid=it["id"], values=(
                it["name"], it.get("threat") or "—", fmt_date(it["date"]), it["original_path"]))
        self.count.configure(text=f"{len(items)} élément(s)")

    def _each(self, method, ids):
        for iid in ids:
            try:
                self.app.cc(method, iid)
            except (ipc.RemoteError, OSError, KeyError) as exc:
                self.app.show_error(exc)
        self.app.refresh_core()
        self.on_show()

    def restore(self):
        sel = self.tree.selection()
        if sel and messagebox.askyesno(APP_NAME, "Restaurer un fichier dangereux peut infecter votre ordinateur."
                                       "\n\nRestaurer quand même la sélection ?", icon="warning", parent=self):
            self._each("quarantine_restore", sel)

    def delete(self):
        sel = self.tree.selection()
        if sel and messagebox.askyesno(APP_NAME, f"Supprimer définitivement {len(sel)} élément(s) ?", parent=self):
            self._each("quarantine_delete", sel)

    def clear(self):
        if self.tree.get_children() and messagebox.askyesno(
                APP_NAME, "Supprimer définitivement tous les éléments en quarantaine ?", parent=self):
            self.app.cc("quarantine_clear")
            self.app.refresh_core()
            self.on_show()


# ------------------------------------------------------------ mots de passe
class EntryDialog(tk.Toplevel):
    def __init__(self, parent, title, entry: dict | None = None):
        super().__init__(parent)
        self.title(title)
        self.configure(bg=C["card"], padx=20, pady=16)
        self.resizable(False, False)
        self.transient(parent)
        self.result = None
        entry = entry or {}
        self.vars = {k: tk.StringVar(value=entry.get(k, "")) for k in ("site", "username", "password")}
        for i, (key, label) in enumerate((("site", "Site ou application"),
                                          ("username", "Identifiant / e-mail"),
                                          ("password", "Mot de passe"))):
            ttk.Label(self, text=label, style="Card.TLabel").grid(row=i, column=0, sticky="w", pady=4)
            e = ttk.Entry(self, textvariable=self.vars[key], width=40, show="•" if key == "password" else "")
            e.grid(row=i, column=1, columnspan=2, sticky="we", pady=4, padx=(10, 0))
            if key == "password":
                self.pw_entry = e
            if i == 0:
                e.focus_set()
        r = ttk.Frame(self, style="Inner.TFrame")
        r.grid(row=3, column=1, columnspan=2, sticky="we", padx=(10, 0))
        self.show_pw = tk.BooleanVar()
        ttk.Checkbutton(r, text="Afficher", variable=self.show_pw, style="Card.TCheckbutton",
                        command=lambda: self.pw_entry.configure(show="" if self.show_pw.get() else "•")
                        ).pack(side="left")
        ttk.Button(r, text="Générer", command=self.generate).pack(side="left", padx=8)
        self.strength = ttk.Label(r, style="CardMuted.TLabel")
        self.strength.pack(side="left")
        self.vars["password"].trace_add("write", lambda *_: self._update_strength())
        ttk.Label(self, text="Notes", style="Card.TLabel").grid(row=4, column=0, sticky="nw", pady=4)
        self.notes = tk.Text(self, height=3, width=40, relief="solid", bd=1, font=(FONT, 10))
        self.notes.insert("1.0", entry.get("notes", ""))
        self.notes.grid(row=4, column=1, columnspan=2, sticky="we", pady=4, padx=(10, 0))
        b = ttk.Frame(self, style="Inner.TFrame")
        b.grid(row=5, column=0, columnspan=3, sticky="e", pady=(12, 0))
        ttk.Button(b, text="Annuler", command=self.destroy).pack(side="right")
        ttk.Button(b, text="Enregistrer", style="Accent.TButton", command=self.ok).pack(side="right", padx=8)
        self.bind("<Return>", lambda e: self.ok())
        self.bind("<Escape>", lambda e: self.destroy())
        self._update_strength()
        self.grab_set()

    def generate(self):
        self.vars["password"].set(passwords.generate(20))
        self.show_pw.set(True)
        self.pw_entry.configure(show="")

    def _update_strength(self):
        pw = self.vars["password"].get()
        if pw:
            score, label, _ = passwords.strength(pw)
            color = [C["bad"], C["bad"], C["warn"], C["ok"], C["ok"]][score]
            self.strength.configure(text=f"Robustesse : {label}", foreground=color)
        else:
            self.strength.configure(text="")

    def ok(self):
        site, pw = self.vars["site"].get().strip(), self.vars["password"].get()
        if not site or not pw:
            messagebox.showwarning(APP_NAME, "Le site et le mot de passe sont obligatoires.", parent=self)
            return
        self.result = {"site": site, "username": self.vars["username"].get().strip(),
                       "password": pw, "notes": self.notes.get("1.0", "end").strip()}
        self.destroy()


def ask_secrets(parent, title: str, labels: list[str]) -> list[str] | None:
    dlg = tk.Toplevel(parent)
    dlg.title(title)
    dlg.configure(bg=C["card"], padx=20, pady=16)
    dlg.resizable(False, False)
    dlg.transient(parent)
    vars_ = [tk.StringVar() for _ in labels]
    for i, label in enumerate(labels):
        ttk.Label(dlg, text=label, style="Card.TLabel").grid(row=i, column=0, sticky="w", pady=4)
        e = ttk.Entry(dlg, textvariable=vars_[i], show="•", width=32)
        e.grid(row=i, column=1, pady=4, padx=(10, 0))
        if i == 0:
            e.focus_set()
    result: list = []

    def ok():
        result.extend(v.get() for v in vars_)
        dlg.destroy()
    b = ttk.Frame(dlg, style="Inner.TFrame")
    b.grid(row=len(labels), column=0, columnspan=2, sticky="e", pady=(12, 0))
    ttk.Button(b, text="Annuler", command=dlg.destroy).pack(side="right")
    ttk.Button(b, text="Valider", style="Accent.TButton", command=ok).pack(side="right", padx=8)
    dlg.bind("<Return>", lambda e: ok())
    dlg.bind("<Escape>", lambda e: dlg.destroy())
    dlg.grab_set()
    parent.wait_window(dlg)
    return result or None


class PasswordsPage(Page):
    title = "Gestionnaire de mots de passe"
    subtitle = ("Vos mots de passe sont chiffrés sur cet ordinateur (scrypt + AES). Sans le mot de "
                "passe principal, personne – pas même UNTECH – ne peut les lire. Ne l'oubliez pas : "
                "il ne peut pas être récupéré.")

    def build(self):
        self._autolock_job = None
        self.holder = ttk.Frame(self)
        self.holder.pack(fill="both", expand=True)

        # --- création
        self.f_create = ttk.Frame(self.holder)
        c = self.card(self.f_create, title="Créer votre coffre-fort")
        self.new1, self.new2 = tk.StringVar(), tk.StringVar()
        for label, var in (("Mot de passe principal", self.new1), ("Confirmation", self.new2)):
            r = self.row(c)
            ttk.Label(r, text=label, style="Card.TLabel", width=24).pack(side="left")
            ttk.Entry(r, textvariable=var, show="•", width=36).pack(side="left")
        self.new_strength = ttk.Label(c, style="CardMuted.TLabel")
        self.new_strength.pack(anchor="w", pady=(6, 0))
        self.new1.trace_add("write", lambda *_: self._strength_hint())
        r = self.row(c)
        ttk.Button(r, text="Créer le coffre", style="Accent.TButton", command=self.create).pack(side="left")

        # --- déverrouillage
        self.f_unlock = ttk.Frame(self.holder)
        c = self.card(self.f_unlock, title="Coffre-fort verrouillé")
        self.master_pw = tk.StringVar()
        r = self.row(c)
        ttk.Label(r, text="Mot de passe principal", style="Card.TLabel").pack(side="left")
        self.unlock_entry = ttk.Entry(r, textvariable=self.master_pw, show="•", width=34)
        self.unlock_entry.pack(side="left", padx=10)
        self.unlock_entry.bind("<Return>", lambda e: self.unlock())
        ttk.Button(r, text="Déverrouiller", style="Accent.TButton", command=self.unlock).pack(side="left")

        # --- coffre ouvert
        self.f_main = ttk.Frame(self.holder)
        c = self.card(self.f_main, fill="both", expand=True)
        r = ttk.Frame(c, style="Inner.TFrame")
        r.pack(fill="x", pady=(0, 8))
        ttk.Label(r, text="Rechercher", style="Card.TLabel").pack(side="left")
        self.search = tk.StringVar()
        self.search.trace_add("write", lambda *_: self.refresh_list())
        ttk.Entry(r, textvariable=self.search, width=30).pack(side="left", padx=8)
        ttk.Button(r, text="Verrouiller", command=self.lock).pack(side="right")
        ttk.Button(r, text="Mot de passe principal…",
                   command=self.change_master).pack(side="right", padx=8)
        tf, self.tree = make_tree(c, [("site", "Site", 220, True), ("user", "Identifiant", 240, True),
                                      ("strength", "Robustesse", 110, False),
                                      ("updated", "Modifié le", 130, False)], height=8)
        tf.pack(fill="both", expand=True)
        self.tree.bind("<Double-1>", lambda e: self.edit())
        r = self.row(c)
        ttk.Button(r, text="Ajouter", style="Accent.TButton", command=self.add).pack(side="left")
        ttk.Button(r, text="Modifier", command=self.edit).pack(side="left", padx=8)
        ttk.Button(r, text="Supprimer", style="Danger.TButton", command=self.delete).pack(side="left")
        ttk.Button(r, text="Copier mot de passe",
                   command=lambda: self.copy("password")).pack(side="right")
        ttk.Button(r, text="Copier identifiant",
                   command=lambda: self.copy("username")).pack(side="right", padx=8)

        g = self.card(self.f_main, title="Générateur de mots de passe", pady=0)
        r = ttk.Frame(g, style="Inner.TFrame")
        r.pack(fill="x")
        self.gen_len = tk.IntVar(value=20)
        ttk.Label(r, text="Longueur", style="Card.TLabel").pack(side="left")
        ttk.Spinbox(r, from_=8, to=64, textvariable=self.gen_len, width=4).pack(side="left", padx=(6, 14))
        self.gen_opts = {k: tk.BooleanVar(value=True) for k in ("upper", "digits", "symbols")}
        for k, label in (("upper", "Majuscules"), ("digits", "Chiffres"), ("symbols", "Symboles")):
            ttk.Checkbutton(r, text=label, variable=self.gen_opts[k],
                            style="Card.TCheckbutton").pack(side="left", padx=4)
        r = self.row(g)
        self.gen_out = tk.StringVar()
        ttk.Entry(r, textvariable=self.gen_out, width=48, font=(MONO, 11)).pack(side="left")
        ttk.Button(r, text="Générer", command=self.generate).pack(side="left", padx=8)
        ttk.Button(r, text="Copier", command=lambda: self.gen_out.get() and
                   self.app.copy_secret(self.gen_out.get())).pack(side="left")
        self.generate()

    # ---- états
    def on_show(self):
        for f in (self.f_create, self.f_unlock, self.f_main):
            f.pack_forget()
        v = self.app.vault
        if not v.exists():
            self.f_create.pack(fill="both", expand=True)
        elif not v.unlocked:
            self.f_unlock.pack(fill="both", expand=True)
            self.unlock_entry.focus_set()
        else:
            self.f_main.pack(fill="both", expand=True)
            self.refresh_list()

    def _touch(self):
        if self._autolock_job:
            self.after_cancel(self._autolock_job)
        self._autolock_job = self.after(AUTOLOCK_MS, self.lock)

    def _strength_hint(self):
        pw = self.new1.get()
        _, label, _ = passwords.strength(pw)
        self.new_strength.configure(text=f"Robustesse : {label}" if pw else
                                    "Choisissez une phrase longue et facile à retenir.")

    def create(self):
        if self.new1.get() != self.new2.get():
            return messagebox.showwarning(APP_NAME, "Les deux mots de passe ne correspondent pas.", parent=self)
        if passwords.strength(self.new1.get())[0] < 2 and not messagebox.askyesno(
                APP_NAME, "Ce mot de passe principal est faible. Continuer quand même ?", parent=self):
            return
        try:
            self.app.vault.create(self.new1.get())
        except VaultError as exc:
            return self.app.show_error(exc)
        self.new1.set("")
        self.new2.set("")
        self._touch()
        self.on_show()
        self.app.refresh_dashboard()

    def unlock(self):
        self.config(cursor="watch")
        self.update_idletasks()
        try:
            self.app.vault.unlock(self.master_pw.get())
        except WrongPassword as exc:
            messagebox.showerror(APP_NAME, str(exc), parent=self)
            return
        except VaultError as exc:
            return self.app.show_error(exc)
        finally:
            self.config(cursor="")
        self.master_pw.set("")
        self._touch()
        self.on_show()

    def lock(self):
        self.app.vault.lock()
        self.tree.delete(*self.tree.get_children())
        if self.winfo_ismapped():
            self.on_show()

    def refresh_list(self):
        self.tree.delete(*self.tree.get_children())
        q = self.search.get().lower()
        for e in sorted(self.app.vault.entries, key=lambda e: e["site"].lower()):
            if q and q not in e["site"].lower() and q not in e["username"].lower():
                continue
            score, label, _ = passwords.strength(e["password"])
            self.tree.insert("", "end", iid=e["id"], values=(e["site"], e["username"], label,
                                                              fmt_date(e.get("updated"))),
                             tags=("suspect",) if score < 2 else ())

    def _selected(self):
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo(APP_NAME, "Sélectionnez d'abord une entrée.", parent=self)
            return None
        return sel[0]

    def add(self):
        self._touch()
        dlg = EntryDialog(self, "Nouvelle entrée")
        self.wait_window(dlg)
        if dlg.result:
            self.app.vault.add(**dlg.result)
            self.refresh_list()

    def edit(self):
        self._touch()
        iid = self._selected()
        if iid:
            dlg = EntryDialog(self, "Modifier l'entrée", self.app.vault.get(iid))
            self.wait_window(dlg)
            if dlg.result:
                self.app.vault.update(iid, **dlg.result)
                self.refresh_list()

    def delete(self):
        self._touch()
        iid = self._selected()
        if iid and messagebox.askyesno(APP_NAME, "Supprimer cette entrée ?", parent=self):
            self.app.vault.delete(iid)
            self.refresh_list()

    def copy(self, field):
        self._touch()
        iid = self._selected()
        if iid:
            self.app.copy_secret(self.app.vault.get(iid)[field])
            self.app.toast("Copié", "Copié dans le presse-papiers (effacé dans 30 secondes).", "info", ms=3000)

    def change_master(self):
        vals = ask_secrets(self, "Changer le mot de passe principal",
                           ["Mot de passe actuel", "Nouveau mot de passe", "Confirmation"])
        if not vals:
            return
        old, new, confirm = vals
        if new != confirm:
            return messagebox.showwarning(APP_NAME, "Les nouveaux mots de passe ne correspondent pas.", parent=self)
        try:
            self.app.vault.change_master(old, new)
        except VaultError as exc:
            return self.app.show_error(exc)
        messagebox.showinfo(APP_NAME, "Mot de passe principal modifié.", parent=self)

    def generate(self):
        try:
            length = max(8, min(64, int(self.gen_len.get())))
        except (tk.TclError, ValueError):
            length = 20
        o = self.gen_opts
        self.gen_out.set(passwords.generate(length, upper=o["upper"].get(), digits=o["digits"].get(),
                                            symbols=o["symbols"].get()))


# ------------------------------------------------------------ fuites
class LeaksPage(Page):
    title = "Fuites de données"
    subtitle = ("Vérifie si vos mots de passe figurent dans les fuites de données publiques "
                "(base Have I Been Pwned). Le mot de passe n'est jamais envoyé : seuls les 5 premiers "
                "caractères de son empreinte SHA-1 quittent votre ordinateur.")

    def build(self):
        c = self.card(title="Vérifier un mot de passe")
        r = ttk.Frame(c, style="Inner.TFrame")
        r.pack(fill="x")
        self.pw = tk.StringVar()
        e = ttk.Entry(r, textvariable=self.pw, show="•", width=40)
        e.pack(side="left")
        e.bind("<Return>", lambda ev: self.check_one())
        self.check_btn = ttk.Button(r, text="Vérifier", style="Accent.TButton", command=self.check_one)
        self.check_btn.pack(side="left", padx=8)
        self.result = ttk.Label(c, style="Card.TLabel", wraplength=760, justify="left")
        self.result.pack(anchor="w", pady=(10, 0))

        a = self.card(title="Audit du coffre-fort", fill="both", expand=True)
        r = ttk.Frame(a, style="Inner.TFrame")
        r.pack(fill="x", pady=(0, 8))
        self.audit_btn = ttk.Button(r, text="Analyser tous mes mots de passe", command=self.audit)
        self.audit_btn.pack(side="left")
        self.audit_status = ttk.Label(a, style="CardMuted.TLabel", wraplength=760, justify="left")
        self.audit_status.pack(anchor="w", pady=(0, 8))
        tf, self.tree = make_tree(a, [("site", "Site", 200, True), ("user", "Identifiant", 220, True),
                                      ("issue", "Problème détecté", 380, True)], height=6)
        tf.pack(fill="both", expand=True)

        e2 = self.card(pady=0)
        ttk.Label(e2, text="Votre adresse e-mail a-t-elle fuité ? Vérifiez-la sur le site officiel "
                           "Have I Been Pwned.", style="Card.TLabel").pack(side="left")
        ttk.Button(e2, text="Ouvrir haveibeenpwned.com",
                   command=lambda: webbrowser.open("https://haveibeenpwned.com/")).pack(side="right")

    def check_one(self):
        pw = self.pw.get()
        if not pw:
            return
        self.check_btn.state(["disabled"])
        self.result.configure(text="Vérification…", foreground=C["muted"])

        def done(count):
            self.check_btn.state(["!disabled"])
            label = passwords.strength(pw)[1]
            if count:
                self.result.configure(foreground=C["bad"], text=(
                    f"⚠ Ce mot de passe apparaît {fmt_int(count)} fois dans des fuites connues. "
                    f"Ne l'utilisez plus et changez-le partout où vous l'utilisez. (Robustesse : {label})"))
            else:
                self.result.configure(foreground=C["ok"], text=(
                    f"✓ Aucune fuite connue pour ce mot de passe. (Robustesse : {label})"))

        def fail(exc):
            self.check_btn.state(["!disabled"])
            self.result.configure(text=str(exc), foreground=C["bad"])
        self.app.run_bg(lambda: leaks.pwned_count(pw), done, fail)

    def audit(self):
        v = self.app.vault
        if not v.unlocked:
            if messagebox.askyesno(APP_NAME, "Le coffre-fort est verrouillé. L'ouvrir maintenant ?", parent=self):
                self.app.show("passwords")
            return
        entries = v.entries
        if not entries:
            return messagebox.showinfo(APP_NAME, "Le coffre-fort est vide.", parent=self)
        self.audit_btn.state(["disabled"])
        self.audit_status.configure(text="Analyse en cours…")
        self.tree.delete(*self.tree.get_children())

        def work():
            cache, reuse, rows = {}, {}, []
            for e in entries:
                reuse.setdefault(e["password"], []).append(e["site"])
            offline = False
            for e in entries:
                issues = []
                pw = e["password"]
                if not offline and pw not in cache:
                    try:
                        cache[pw] = leaks.pwned_count(pw)
                    except leaks.LeakCheckError:
                        offline = True
                if cache.get(pw):
                    issues.append(f"fuité {fmt_int(cache[pw])} fois")
                if passwords.strength(pw)[0] < 2:
                    issues.append("trop faible")
                others = [s for s in reuse[pw] if s != e["site"]]
                if others:
                    issues.append("réutilisé sur " + ", ".join(others[:3]))
                rows.append((e, issues))
            return rows, offline

        def done(res):
            rows, offline = res
            self.audit_btn.state(["!disabled"])
            bad = 0
            for e, issues in rows:
                if issues:
                    bad += 1
                    tag = "threat" if any("fuité" in i for i in issues) else "suspect"
                    self.tree.insert("", "end", values=(e["site"], e["username"], " · ".join(issues)),
                                     tags=(tag,))
            msg = (f"{bad} mot(s) de passe à changer sur {len(rows)}." if bad
                   else f"Aucun problème sur {len(rows)} mot(s) de passe.")
            if offline:
                msg += " (Vérification des fuites impossible : pas de connexion.)"
            self.audit_status.configure(text=msg)
        self.app.run_bg(work, done)


# ------------------------------------------------------------------ VPN
class VpnPage(Page):
    title = "VPN"
    subtitle = ("Chiffre votre connexion et masque votre adresse IP, notamment sur les Wi-Fi publics. "
                "UNTECH pilote WireGuard, le protocole VPN libre et moderne, avec le fichier de "
                "configuration de votre fournisseur VPN ou de votre propre serveur.")

    def build(self):
        self.active: str | None = None
        top = self.card()
        r = ttk.Frame(top, style="Inner.TFrame")
        r.pack(fill="x")
        self.state_lbl = ttk.Label(r, text="Vérification…", style="Big.TLabel")
        self.state_lbl.pack(side="left")
        self.toggle_btn = ttk.Button(r, text="Se connecter", style="Accent.TButton", command=self.toggle)
        self.toggle_btn.pack(side="right")
        r = self.row(top)
        self.ip_label = ttk.Label(r, text="Adresse IP publique : —", style="CardMuted.TLabel")
        self.ip_label.pack(side="left")
        self.ip_btn = ttk.Button(r, text="Vérifier mon adresse IP", command=self.check_ip)
        self.ip_btn.pack(side="right")

        self.wg_card = ttk.Frame(self, style="Card.TFrame", padding=16)
        ttk.Label(self.wg_card, style="Card.TLabel", foreground=C["warn"], wraplength=760, justify="left",
                  text="WireGuard n'est pas installé. Installez « WireGuard for Windows » (gratuit, "
                       "open source) puis revenez ici.").pack(anchor="w")
        r = self.row(self.wg_card)
        ttk.Button(r, text="Télécharger WireGuard", style="Accent.TButton",
                   command=lambda: webbrowser.open(WIREGUARD_DOWNLOAD)).pack(side="left")
        ttk.Button(r, text="J'ai installé WireGuard", command=self.redetect).pack(side="left", padx=8)

        self.list_card = self.card(title="Serveurs VPN (configurations)")
        tf, self.tree = make_tree(self.list_card, [("name", "Nom", 200, False), ("server", "Serveur", 220, True),
                                                   ("traffic", "Trafic protégé", 200, False),
                                                   ("state", "État", 110, False)],
                                  height=4, selectmode="browse")
        tf.pack(fill="x")
        self.tree.bind("<Double-1>", lambda e: self.connect_selected())
        r = self.row(self.list_card)
        ttk.Button(r, text="Importer un fichier .conf…", command=self.import_conf).pack(side="left")
        ttk.Button(r, text="Se connecter à ce serveur", command=self.connect_selected).pack(side="left", padx=8)
        ttk.Button(r, text="Supprimer", style="Danger.TButton", command=self.remove).pack(side="left")

        ttk.Label(self.list_card, style="CardMuted.TLabel", wraplength=780, justify="left", text=(
            "Fichier .conf : dans l'espace client de votre service VPN (Proton VPN, Mullvad, IVPN, "
            "Surfshark, NordVPN…), choisissez WireGuard › configuration manuelle. Une connexion "
            "demande les droits administrateur. Si le tunnel tombe, WireGuard coupe Internet (kill switch).")
        ).pack(anchor="w", pady=(10, 0))

    def on_show(self):
        if self.app.vpn.available:
            self.wg_card.pack_forget()
        else:
            self.wg_card.pack(fill="x", pady=(0, 14), before=self.list_card)
        self.render()
        self.refresh_status()

    def redetect(self):
        from .vpn import find_wireguard
        self.app.vpn.wireguard = find_wireguard()
        if not self.app.vpn.available:
            messagebox.showinfo(APP_NAME, "WireGuard est toujours introuvable.", parent=self)
        self.on_show()

    def render(self):
        sel = self.tree.selection()
        self.tree.delete(*self.tree.get_children())
        for t in self.app.vpn.tunnels():
            traffic = "Tout le trafic" if t.full_tunnel else "Partiel (" + ", ".join(t.allowed_ips[:2]) + ")"
            on = t.name == self.active
            self.tree.insert("", "end", iid=t.name, values=(t.name, t.endpoint, traffic,
                                                            "Connecté" if on else ""),
                             tags=("ok",) if on else ())
        if sel and self.tree.exists(sel[0]):
            self.tree.selection_set(sel[0])
        elif self.tree.get_children():
            self.tree.selection_set(self.tree.get_children()[0])
        if self.active:
            self.state_lbl.configure(text=f"Connecté – {self.active}", foreground=C["ok"])
            self.toggle_btn.configure(text="Se déconnecter", style="TButton")
        else:
            self.state_lbl.configure(text="Non connecté", foreground=C["muted"])
            self.toggle_btn.configure(text="Se connecter", style="Accent.TButton")

    def refresh_status(self):
        def done(active):
            self.active = active
            self.render()
        self.app.run_bg(self.app.vpn.active_tunnel, done, lambda e: None)

    def _busy(self, text):
        self.toggle_btn.state(["disabled"])
        self.state_lbl.configure(text=text, foreground=C["muted"])

    def _after_change(self, active):
        self.toggle_btn.state(["!disabled"])
        self.active = active
        self.render()
        if self.app.system_status is not None:
            self.app.system_status["vpn"] = active
        self.check_ip()

    def _failed(self, exc):
        self.toggle_btn.state(["!disabled"])
        self.render()
        self.app.show_error(exc)

    def connect_selected(self):
        sel = self.tree.selection()
        if not sel:
            return messagebox.showinfo(APP_NAME, "Importez d'abord un fichier de configuration.", parent=self)
        name = sel[0]
        self._busy(f"Connexion à {name}…")

        def work():
            self.app.vpn.connect(name)
            for _ in range(10):
                time.sleep(1)
                active = self.app.vpn.active_tunnel()
                if active == name:
                    return active
            raise VpnError("Le tunnel n'a pas démarré. Vérifiez le fichier de configuration dans WireGuard.")
        self.app.run_bg(work, self._after_change, self._failed)

    def toggle(self):
        if not self.app.vpn.available:
            return messagebox.showinfo(APP_NAME, "Installez d'abord WireGuard.", parent=self)
        if not self.active:
            return self.connect_selected()
        self._busy("Déconnexion…")
        name = self.active

        def work():
            self.app.vpn.disconnect(name)
            return self.app.vpn.active_tunnel()
        self.app.run_bg(work, self._after_change, self._failed)

    def check_ip(self):
        self.ip_btn.state(["disabled"])
        self.ip_label.configure(text="Adresse IP publique : vérification…")

        def done(info):
            self.ip_btn.state(["!disabled"])
            where = ", ".join(x for x in (info.get("city"), info.get("country")) if x)
            org = info.get("org", "")
            self.ip_label.configure(text=f"Adresse IP publique : {info.get('ip', '?')}"
                                         + (f" – {where}" if where else "") + (f" ({org})" if org else ""))

        def fail(exc):
            self.ip_btn.state(["!disabled"])
            self.ip_label.configure(text="Adresse IP publique : impossible de la déterminer (hors ligne ?)")
        self.app.run_bg(public_ip_info, done, fail)

    def import_conf(self):
        f = filedialog.askopenfilename(title="Fichier de configuration WireGuard", parent=self,
                                       filetypes=[("WireGuard", "*.conf"), ("Tous", "*.*")])
        if not f:
            return
        try:
            t = self.app.vpn.import_config(f)
        except (VpnError, OSError) as exc:
            return self.app.show_error(exc)
        self.render()
        self.tree.selection_set(t.name)

    def remove(self):
        sel = self.tree.selection()
        if not sel or not messagebox.askyesno(APP_NAME, f"Supprimer la configuration « {sel[0]} » ?", parent=self):
            return
        name = sel[0]

        def done(_):
            self.refresh_status()
        self.app.run_bg(lambda: self.app.vpn.remove(name), done)


# ------------------------------------------------------- contrôle parental
TIMES = [f"{h:02d}:{m:02d}" for h in range(24) for m in (0, 30)] + ["23:59"]
PARENT_AUTOLOCK_MS = 5 * 60 * 1000


class ParentalPage(Page):
    title = "Contrôle parental"
    subtitle = ("Protégez vos enfants sur cet ordinateur : filtrage des sites, temps d'écran, applications "
                "autorisées et rapport d'activité. Les réglages sont protégés par un code parent.")

    def build(self):
        self.unlocked = False
        self._relock_job = None
        self.pc = self.app.parental
        self.holder = ttk.Frame(self)
        self.holder.pack(fill="both", expand=True)

        # --- création du code
        self.f_setup = ttk.Frame(self.holder)
        c = self.card(self.f_setup, title="Choisissez un code parent")
        ttk.Label(c, style="CardMuted.TLabel", wraplength=760, justify="left", text=(
            "Ce code de 4 à 8 chiffres sera demandé pour modifier les réglages, accorder du temps "
            "ou fermer UNTECH. Ne le communiquez pas à vos enfants.")).pack(anchor="w")
        self.pin1, self.pin2 = tk.StringVar(), tk.StringVar()
        for label, var in (("Code parent", self.pin1), ("Confirmation", self.pin2)):
            r = self.row(c)
            ttk.Label(r, text=label, style="Card.TLabel", width=16).pack(side="left")
            ttk.Entry(r, textvariable=var, show="•", width=12).pack(side="left")
        r = self.row(c)
        ttk.Button(r, text="Enregistrer le code", style="Accent.TButton", command=self.create_pin).pack(side="left")

        # --- verrouillé
        self.f_locked = ttk.Frame(self.holder)
        c = self.card(self.f_locked, title="Réglages protégés")
        self.locked_summary = ttk.Label(c, style="Card.TLabel", wraplength=760, justify="left")
        self.locked_summary.pack(anchor="w", pady=(0, 6))
        r = self.row(c)
        ttk.Label(r, text="Code parent", style="Card.TLabel").pack(side="left")
        self.pin = tk.StringVar()
        e = ttk.Entry(r, textvariable=self.pin, show="•", width=12)
        e.pack(side="left", padx=10)
        e.bind("<Return>", lambda ev: self.unlock())
        self.pin_entry = e
        ttk.Button(r, text="Déverrouiller", style="Accent.TButton", command=self.unlock).pack(side="left")

        # --- réglages
        self.f_main = ttk.Frame(self.holder)
        head = self.card(self.f_main)
        r = ttk.Frame(head, style="Inner.TFrame")
        r.pack(fill="x")
        self.state_lbl = ttk.Label(r, style="Big.TLabel")
        self.state_lbl.pack(side="left")
        ttk.Button(r, text="Verrouiller", command=self.lock).pack(side="right")
        ttk.Button(r, text="Changer le code", command=self.change_pin).pack(side="right", padx=8)
        self.toggle_btn = ttk.Button(r, command=self.toggle)
        self.toggle_btn.pack(side="right")
        r = self.row(head)
        self.today = ttk.Label(r, style="CardMuted.TLabel")
        self.today.pack(side="left")
        ttk.Button(r, text="+ 1 h", command=lambda: self.grant(60)).pack(side="right")
        ttk.Button(r, text="Accorder 30 min", command=lambda: self.grant(30)).pack(side="right", padx=8)

        nb = ttk.Notebook(self.f_main)
        nb.pack(fill="both", expand=True)
        self._build_web(nb)
        self._build_time(nb)
        self._build_apps(nb)
        self._build_report(nb)
        nb.bind("<<NotebookTabChanged>>", lambda e: (self._touch(), self._render_report()))

    # ---------------------------------------------------------- onglets
    def _tab(self, nb, title):
        f = ttk.Frame(nb, style="Inner.TFrame", padding=16)
        nb.add(f, text=f"  {title}  ")
        return f

    def _build_web(self, nb):
        t = self._tab(nb, "Sites web")
        self.v_dns = tk.BooleanVar()
        self.v_safe = tk.BooleanVar()
        ttk.Checkbutton(t, text="Bloquer les sites pour adultes et les sites dangereux "
                        "(DNS familial Cloudflare 1.1.1.3)", variable=self.v_dns,
                        style="Card.TCheckbutton", command=self._web_changed).pack(anchor="w")
        ttk.Checkbutton(t, text="Forcer la recherche sécurisée (Google, Bing, DuckDuckGo) et le mode "
                        "restreint de YouTube", variable=self.v_safe, style="Card.TCheckbutton",
                        command=self._web_changed).pack(anchor="w", pady=(2, 8))
        ttk.Label(t, text="Bloquer aussi ces catégories :", style="Card.TLabel").pack(anchor="w")
        grid = ttk.Frame(t, style="Inner.TFrame")
        grid.pack(anchor="w", pady=(2, 8))
        self.v_cats = {}
        for i, (key, (label, _)) in enumerate(parental.CATEGORIES.items()):
            v = tk.BooleanVar()
            self.v_cats[key] = v
            ttk.Checkbutton(grid, text=label, variable=v, style="Card.TCheckbutton",
                            command=self._web_changed).grid(row=i // 3, column=i % 3, sticky="w", padx=(0, 24))
        ttk.Label(t, text="Sites bloqués en plus :", style="Card.TLabel").pack(anchor="w")
        r = ttk.Frame(t, style="Inner.TFrame")
        r.pack(fill="x", pady=(2, 0))
        self.sites = tk.Listbox(r, height=4, relief="flat", bg=C["field"], font=(FONT, 10),
                                highlightthickness=1, highlightbackground=C["border"],
                                selectbackground=C["select"], selectforeground=C["text"])
        self.sites.pack(side="left", fill="x", expand=True)
        side = ttk.Frame(r, style="Inner.TFrame")
        side.pack(side="left", padx=(8, 0), anchor="n")
        self.new_site = tk.StringVar()
        e = ttk.Entry(side, textvariable=self.new_site, width=24)
        e.pack(fill="x")
        e.bind("<Return>", lambda ev: self.add_site())
        ttk.Button(side, text="Ajouter", command=self.add_site).pack(fill="x", pady=4)
        ttk.Button(side, text="Retirer", command=self.remove_site).pack(fill="x")
        r = self.row(t)
        ttk.Button(r, text="Appliquer les filtres", style="Accent.TButton",
                   command=self.apply_filters).pack(side="left")
        self.web_status = ttk.Label(r, style="CardMuted.TLabel")
        self.web_status.pack(side="left", padx=10)

    def _build_time(self, nb):
        t = self._tab(nb, "Temps d'écran")
        self.v_st = tk.BooleanVar()
        ttk.Checkbutton(t, text="Limiter le temps d'écran sur cet ordinateur", variable=self.v_st,
                        style="Card.TCheckbutton", command=self.save_time).pack(anchor="w", pady=(0, 10))
        self.time_vars = {}
        for key, label in (("weekday", "Lundi – vendredi"), ("weekend", "Samedi – dimanche")):
            r = ttk.Frame(t, style="Inner.TFrame")
            r.pack(anchor="w", pady=4)
            ttk.Label(r, text=label, style="H2.TLabel", width=18).pack(side="left")
            vs = {"start": tk.StringVar(), "end": tk.StringVar(), "limit": tk.StringVar()}
            self.time_vars[key] = vs
            ttk.Label(r, text="autorisé de", style="Card.TLabel").pack(side="left")
            ttk.Combobox(r, textvariable=vs["start"], values=TIMES, width=6, state="readonly").pack(side="left", padx=6)
            ttk.Label(r, text="à", style="Card.TLabel").pack(side="left")
            ttk.Combobox(r, textvariable=vs["end"], values=TIMES, width=6, state="readonly").pack(side="left", padx=6)
            ttk.Label(r, text="   maximum", style="Card.TLabel").pack(side="left")
            ttk.Spinbox(r, from_=0, to=1440, increment=15, textvariable=vs["limit"], width=5).pack(side="left", padx=6)
            ttk.Label(r, text="min/jour (0 = illimité)", style="CardMuted.TLabel").pack(side="left")
        r = self.row(t)
        ttk.Button(r, text="Enregistrer", style="Accent.TButton", command=self.save_time).pack(side="left")
        ttk.Label(t, style="CardMuted.TLabel", wraplength=760, justify="left", text=(
            "Seul le temps passé à utiliser l'ordinateur est compté (pas les pauses de plus de 5 minutes). "
            "Un avertissement s'affiche 5 minutes avant la fin ; ensuite, la session Windows est "
            "verrouillée. Vous pouvez accorder du temps supplémentaire avec votre code.")).pack(anchor="w", pady=(12, 0))

    def _build_apps(self, nb):
        t = self._tab(nb, "Applications")
        ttk.Label(t, text="Applications bloquées (elles sont fermées automatiquement) :",
                  style="Card.TLabel").pack(anchor="w")
        r = ttk.Frame(t, style="Inner.TFrame")
        r.pack(fill="x", pady=(4, 0))
        self.apps = tk.Listbox(r, height=6, relief="flat", bg=C["field"], font=(FONT, 10),
                               highlightthickness=1, highlightbackground=C["border"],
                               selectbackground=C["select"], selectforeground=C["text"])
        self.apps.pack(side="left", fill="x", expand=True)
        side = ttk.Frame(r, style="Inner.TFrame")
        side.pack(side="left", padx=(8, 0), anchor="n")
        ttk.Button(side, text="Choisir un programme…", command=self.add_app).pack(fill="x")
        self.new_app = tk.StringVar()
        e = ttk.Entry(side, textvariable=self.new_app, width=24)
        e.pack(fill="x", pady=(8, 0))
        e.bind("<Return>", lambda ev: self.add_app_name())
        ttk.Button(side, text="Ajouter ce nom (ex. : Discord.exe)", command=self.add_app_name).pack(fill="x", pady=4)
        ttk.Button(side, text="Retirer", command=self.remove_app).pack(fill="x")
        self.v_mode = tk.StringVar()
        ttk.Radiobutton(t, text="Toujours bloquées", value="always", variable=self.v_mode,
                        style="Card.TRadiobutton", command=self.save_apps).pack(anchor="w", pady=(10, 0))
        ttk.Radiobutton(t, text="Bloquées seulement en dehors du temps d'écran autorisé", value="outside",
                        variable=self.v_mode, style="Card.TRadiobutton", command=self.save_apps).pack(anchor="w")

    def _build_report(self, nb):
        t = self._tab(nb, "Rapport")
        tf, self.report = make_tree(t, [("day", "Jour", 200, False), ("used", "Temps d'écran", 160, False),
                                        ("limit", "Limite", 160, False)], height=7)
        tf.pack(fill="x")
        ttk.Label(t, text="Événements récents", style="H2.TLabel").pack(anchor="w", pady=(12, 4))
        self.events = tk.Text(t, height=6, relief="flat", bg=C["field"], state="disabled",
                              font=(MONO, 9))
        self.events.pack(fill="both", expand=True)

    # ------------------------------------------------------------ états
    def on_show(self):
        for f in (self.f_setup, self.f_locked, self.f_main):
            f.pack_forget()
        if not self.pc.has_pin:
            self.f_setup.pack(fill="both", expand=True)
        elif not self.unlocked:
            on = self.pc.enabled
            self.locked_summary.configure(
                text=("Le contrôle parental est actif. " if on else "Le contrôle parental est désactivé. ")
                + "Saisissez le code parent pour modifier les réglages ou accorder du temps.")
            self.f_locked.pack(fill="both", expand=True)
            self.pin_entry.focus_set()
        else:
            self.f_main.pack(fill="both", expand=True)
            self.load()

    def _touch(self):
        if self._relock_job:
            self.after_cancel(self._relock_job)
        self._relock_job = self.after(PARENT_AUTOLOCK_MS, self.lock)

    def create_pin(self):
        if self.pin1.get() != self.pin2.get():
            return messagebox.showwarning(APP_NAME, "Les deux codes ne correspondent pas.", parent=self)
        try:
            self.pc.set_pin(self.pin1.get())
        except ValueError as exc:
            return self.app.show_error(exc)
        self.pin1.set("")
        self.pin2.set("")
        self.unlocked = True
        self._touch()
        self.on_show()

    def unlock(self):
        if self.pc.check_pin(self.pin.get()):
            self.pin.set("")
            self.unlocked = True
            self._touch()
            self.on_show()
        else:
            self.pin.set("")
            messagebox.showerror(APP_NAME, "Code parent incorrect.", parent=self)

    def lock(self):
        self.unlocked = False
        if self.winfo_ismapped():
            self.on_show()

    def change_pin(self):
        vals = ask_secrets(self, "Changer le code parent", ["Code actuel", "Nouveau code", "Confirmation"])
        if not vals:
            return
        old, new, confirm = vals
        if not self.pc.check_pin(old):
            return messagebox.showerror(APP_NAME, "Code actuel incorrect.", parent=self)
        if new != confirm:
            return messagebox.showwarning(APP_NAME, "Les nouveaux codes ne correspondent pas.", parent=self)
        try:
            self.pc.set_pin(new)
        except ValueError as exc:
            return self.app.show_error(exc)
        messagebox.showinfo(APP_NAME, "Code parent modifié.", parent=self)

    # ----------------------------------------------------- chargement
    def load(self):
        cfg = self.pc.cfg
        on = self.pc.enabled
        self.state_lbl.configure(text="Activé" if on else "Désactivé", foreground=C["ok"] if on else C["muted"])
        self.toggle_btn.configure(text="Désactiver" if on else "Activer",
                                  style="TButton" if on else "Accent.TButton")
        self.v_dns.set(cfg["dns_filter"])
        self.v_safe.set(cfg["safesearch"])
        for k, v in self.v_cats.items():
            v.set(k in cfg["categories"])
        self.sites.delete(0, "end")
        for s in cfg["custom_sites"]:
            self.sites.insert("end", s)
        self.v_st.set(cfg["screen_time"]["enabled"])
        for key, vs in self.time_vars.items():
            rules = cfg["screen_time"][key]
            for f in ("start", "end", "limit"):
                vs[f].set(str(rules[f]))
        self.apps.delete(0, "end")
        for a in cfg["blocked_apps"]:
            self.apps.insert("end", a)
        self.v_mode.set(cfg["apps_mode"])
        self._web_status()
        self.refresh_today()
        self._render_report()

    def refresh_today(self):
        now = datetime.now()
        used = self.pc.used_minutes(now.date())
        text = f"Aujourd'hui : {parental.fmt_minutes(used)} d'utilisation"
        v = self.pc.evaluate(now)
        if v.message:
            text += f" · {v.message}"
        self.today.configure(text=text, foreground=C["bad"] if v.state == "blocked" else C["muted"])

    def _web_status(self, pending: bool = False):
        a = self.pc.cfg["applied"]
        if pending:
            self.web_status.configure(text="Modifications non appliquées", foreground=C["warn"])
        elif a.get("hosts") or a.get("dns"):
            parts = []
            if a.get("dns"):
                parts.append("DNS familial actif")
            if a.get("hosts"):
                parts.append(f"{a.get('domains', 0)} règle(s) de filtrage")
            self.web_status.configure(text="Appliqué : " + ", ".join(parts), foreground=C["ok"])
        else:
            self.web_status.configure(text="Aucun filtre appliqué", foreground=C["muted"])

    def _render_report(self):
        self.report.delete(*self.report.get_children())
        days = ["lundi", "mardi", "mercredi", "jeudi", "vendredi", "samedi", "dimanche"]
        for d, used, limit in reversed(self.pc.history(datetime.now(), 7)):
            over = limit and used >= limit
            self.report.insert("", "end", values=(f"{days[d.weekday()]} {d:%d/%m}", parental.fmt_minutes(used),
                                                  parental.fmt_minutes(limit) if limit else "sans limite"),
                               tags=("suspect",) if over else ())
        self.events.configure(state="normal")
        self.events.delete("1.0", "end")
        self.events.insert("end", "\n".join(reversed(self.pc.usage["events"][-100:])) or "Aucun événement.")
        self.events.configure(state="disabled")

    # ---------------------------------------------------------- actions
    def toggle(self):
        self._touch()
        enable = not self.pc.enabled
        self.pc.cfg["enabled"] = enable
        self.pc.save()
        self.pc.log_event("Contrôle parental activé" if enable else "Contrôle parental désactivé")
        if enable and IS_WINDOWS and not self.app.settings.get("autostart"):
            try:
                system.set_autostart(True)
                self.app.settings.set("autostart", True)
            except OSError:
                pass
        self.load()
        self.app.refresh_dashboard()
        self.apply_filters()

    def grant(self, minutes):
        self._touch()
        self.pc.grant(minutes, datetime.now())
        self.app._st_blocked_since = None
        self.refresh_today()
        self._render_report()

    def _web_changed(self):
        self._touch()
        cfg = self.pc.cfg
        cfg["dns_filter"] = self.v_dns.get()
        cfg["safesearch"] = self.v_safe.get()
        cfg["categories"] = [k for k, v in self.v_cats.items() if v.get()]
        self.pc.save()
        self._web_status(pending=True)

    def add_site(self):
        d = parental.normalize_domain(self.new_site.get())
        if not d:
            return messagebox.showwarning(APP_NAME, "Adresse de site invalide (exemple : exemple.fr).", parent=self)
        if d not in self.pc.cfg["custom_sites"]:
            self.pc.cfg["custom_sites"].append(d)
            self.sites.insert("end", d)
        self.new_site.set("")
        self._web_changed()

    def remove_site(self):
        for i in reversed(self.sites.curselection()):
            self.pc.cfg["custom_sites"].remove(self.sites.get(i))
            self.sites.delete(i)
        self._web_changed()

    def apply_filters(self):
        pc = self.pc

        def work():
            block = pc.hosts_block()
            hp = parental.hosts_path()
            original = hp.read_text(encoding="utf-8", errors="replace") if hp.exists() else ""
            tmp = data_dir() / "hosts.new"
            tmp.write_text(ParentalControl.merge_hosts(original, block), encoding="utf-8", newline="")
            try:
                run_elevated(pc.apply_script(tmp, self.app.settings.get("web_profile") or "off"))
            finally:
                tmp.unlink(missing_ok=True)
            return block

        def done(block):
            pc.mark_applied(block)
            self._web_status()
            pc.log_event("Filtres web appliqués" if pc.enabled else "Filtres web retirés")

        def fail(exc):
            self._web_status(pending=True)
            self.app.show_error(exc)
        self.web_status.configure(text="Application… (confirmez l'invite Windows)", foreground=C["muted"])
        self.app.run_bg(work, done, fail)

    def save_time(self):
        self._touch()
        st = self.pc.cfg["screen_time"]
        try:
            for key, vs in self.time_vars.items():
                start, end = vs["start"].get(), vs["end"].get()
                if parental.parse_hm(start) >= parental.parse_hm(end):
                    raise ValueError("L'heure de début doit précéder l'heure de fin.")
                st[key] = {"start": start, "end": end, "limit": max(0, int(vs["limit"].get() or 0))}
        except ValueError as exc:
            return messagebox.showwarning(APP_NAME, str(exc), parent=self)
        st["enabled"] = self.v_st.get()
        self.pc.save()
        self.refresh_today()
        self._render_report()

    def _add_app(self, name):
        name = os.path.basename(name.strip())
        if not name:
            return
        if not name.lower().endswith(".exe"):
            name += ".exe"
        if name.lower() not in (a.lower() for a in self.pc.cfg["blocked_apps"]):
            self.pc.cfg["blocked_apps"].append(name)
            self.apps.insert("end", name)
            self.pc.save()

    def add_app(self):
        self._touch()
        f = filedialog.askopenfilename(title="Programme à bloquer", parent=self,
                                       filetypes=[("Programmes", "*.exe"), ("Tous", "*.*")])
        if f:
            self._add_app(f)

    def add_app_name(self):
        self._touch()
        self._add_app(self.new_app.get())
        self.new_app.set("")

    def remove_app(self):
        self._touch()
        for i in reversed(self.apps.curselection()):
            self.pc.cfg["blocked_apps"].remove(self.apps.get(i))
            self.apps.delete(i)
        self.pc.save()

    def save_apps(self):
        self._touch()
        self.pc.cfg["apps_mode"] = self.v_mode.get()
        self.pc.save()


# ------------------------------------------------------------ nettoyage
class CleanerPage(Page):
    title = "Nettoyage"
    subtitle = ("Libère de l'espace en supprimant les fichiers temporaires, les caches des "
                "navigateurs et la corbeille. Les fichiers créés il y a moins d'une heure sont conservés. "
                "Fermez vos navigateurs pour nettoyer complètement leur cache.")

    def build(self):
        self.cats: dict[str, cleaner.CleanCategory] = {}
        self.checked: set[str] = set()
        c = self.card(fill="both", expand=True, pady=0)
        r = ttk.Frame(c, style="Inner.TFrame")
        r.pack(fill="x", pady=(0, 8))
        self.analyze_btn = ttk.Button(r, text="Analyser", style="Accent.TButton", command=self.analyze)
        self.analyze_btn.pack(side="left")
        self.clean_btn = ttk.Button(r, text="Nettoyer la sélection", command=self.clean, state="disabled")
        self.clean_btn.pack(side="left", padx=8)
        self.total = ttk.Label(r, style="CardMuted.TLabel")
        self.total.pack(side="left", padx=8)
        tf, self.tree = make_tree(c, [("chk", "", 40, False), ("label", "Catégorie", 360, True),
                                      ("count", "Fichiers", 110, False), ("size", "Taille", 120, False)],
                                  selectmode="browse")
        tf.pack(fill="both", expand=True)
        self.tree.bind("<Button-1>", self._toggle)
        ttk.Label(c, text="Cliquez sur une ligne pour la cocher ou la décocher.",
                  style="CardMuted.TLabel").pack(anchor="w", pady=(8, 0))

    def analyze(self):
        self.analyze_btn.state(["disabled"])
        self.total.configure(text="Analyse en cours…")
        self.app.run_bg(lambda: cleaner.analyze(cleaner.categories()), self._analyzed)

    def _analyzed(self, cats):
        self.analyze_btn.state(["!disabled"])
        self.cats = {c.key: c for c in cats}
        self.checked = {c.key for c in cats if c.size > 0}
        self._render()

    def _render(self):
        self.tree.delete(*self.tree.get_children())
        for c in self.cats.values():
            self.tree.insert("", "end", iid=c.key, values=(
                "☑" if c.key in self.checked else "☐", c.label, fmt_int(c.count), cleaner.human_size(c.size)),
                tags=() if c.size else ("muted",))
        size = sum(c.size for k, c in self.cats.items() if k in self.checked)
        self.total.configure(text=f"{cleaner.human_size(size)} peuvent être libérés")
        self.clean_btn.state(["!disabled"] if size else ["disabled"])

    def _toggle(self, event):
        iid = self.tree.identify_row(event.y)
        if iid:
            self.checked.symmetric_difference_update({iid})
            self._render()

    def clean(self):
        cats = [c for k, c in self.cats.items() if k in self.checked]
        if not cats or not messagebox.askyesno(APP_NAME, "Supprimer définitivement ces fichiers ?", parent=self):
            return
        self.clean_btn.state(["disabled"])
        self.analyze_btn.state(["disabled"])
        self.total.configure(text="Nettoyage en cours…")

        def done(res):
            freed, deleted, failed = res
            self.analyze_btn.state(["!disabled"])
            msg = f"{cleaner.human_size(freed)} libérés ({fmt_int(deleted)} fichiers supprimés)."
            if failed:
                msg += f"\n{fmt_int(failed)} fichier(s) en cours d'utilisation ont été ignorés."
            messagebox.showinfo(APP_NAME, msg, parent=self)
            self.analyze()
        self.app.run_bg(lambda: cleaner.clean(cats), done)


# ------------------------------------------------------------ démarrage
class StartupPage(Page):
    title = "Programmes au démarrage"
    subtitle = ("Programmes lancés automatiquement à l'ouverture de Windows. Désactiver ceux "
                "que vous n'utilisez pas accélère le démarrage ; un programme inconnu ici peut aussi "
                "être un logiciel malveillant.")

    def build(self):
        self.items: dict[str, system.StartupItem] = {}
        self.disabled: dict[str, system.StartupItem] = {}
        c = self.card(title="Actifs", fill="both", expand=True)
        tf, self.tree = make_tree(c, [("name", "Nom", 200, False), ("cmd", "Commande", 460, True),
                                      ("loc", "Emplacement", 150, False)], height=7)
        tf.pack(fill="both", expand=True)
        r = self.row(c)
        ttk.Button(r, text="Désactiver", command=self.disable).pack(side="left")
        ttk.Button(r, text="Actualiser", command=self.on_show).pack(side="left", padx=8)
        d = self.card(title="Désactivés par UNTECH", pady=0)
        tf, self.dtree = make_tree(d, [("name", "Nom", 200, False), ("cmd", "Commande", 460, True),
                                       ("loc", "Emplacement", 150, False)], height=3)
        tf.pack(fill="x")
        r = self.row(d)
        ttk.Button(r, text="Réactiver", command=self.restore).pack(side="left")

    def on_show(self):
        if not IS_WINDOWS:
            return
        self.tree.delete(*self.tree.get_children())
        self.dtree.delete(*self.dtree.get_children())
        self.items = {str(i): it for i, it in enumerate(system.startup_items())}
        self.disabled = {str(i): it for i, it in enumerate(system.disabled_startup_items())}
        for iid, it in self.items.items():
            self.tree.insert("", "end", iid=iid, values=(it.name, it.command, it.location))
        for iid, it in self.disabled.items():
            self.dtree.insert("", "end", iid=iid, values=(it.name, it.command, it.location))

    def _do(self, fn, item):
        try:
            fn(item)
        except PermissionError:
            messagebox.showwarning(APP_NAME, "Droits administrateur nécessaires pour cet élément : "
                                   "relancez UNTECH en tant qu'administrateur.", parent=self)
        except OSError as exc:
            self.app.show_error(exc)

    def disable(self):
        for iid in self.tree.selection():
            self._do(system.disable_startup_item, self.items[iid])
        self.on_show()

    def restore(self):
        for iid in self.dtree.selection():
            self._do(system.restore_startup_item, self.disabled[iid])
        self.on_show()


# ------------------------------------------------------- accès à distance
class RemotePage(Page):
    title = "Détection des accès à distance"
    subtitle = ("Recherche les logiciels permettant de prendre le contrôle de votre ordinateur à "
                "distance (TeamViewer, AnyDesk, VNC…) et vérifie si le Bureau à distance Windows est "
                "ouvert. Ces outils sont légitimes, mais très utilisés par les escrocs au faux support technique.")

    def build(self):
        c = self.card(fill="both", expand=True, pady=0)
        r = ttk.Frame(c, style="Inner.TFrame")
        r.pack(fill="x", pady=(0, 8))
        self.btn = ttk.Button(r, text="Rechercher", style="Accent.TButton", command=self.run)
        self.btn.pack(side="left")
        if IS_WINDOWS:
            ttk.Button(r, text="Paramètres du Bureau à distance",
                       command=lambda: os.startfile("ms-settings:remotedesktop")).pack(side="left", padx=8)
        self.result = ttk.Label(c, style="Card.TLabel", wraplength=780, justify="left")
        self.result.pack(anchor="w", pady=(0, 8))
        tf, self.tree = make_tree(c, [("tool", "Outil", 260, False), ("detail", "Détail", 500, True)], height=6)
        tf.pack(fill="both", expand=True)

    def run(self):
        self.btn.state(["disabled"])
        self.result.configure(text="Recherche…", foreground=C["muted"])
        self.app.run_bg(system.remote_access_findings, self._done)

    def _done(self, findings):
        self.btn.state(["!disabled"])
        self.tree.delete(*self.tree.get_children())
        for tool, detail in findings:
            self.tree.insert("", "end", values=(tool, detail), tags=("suspect",))
        if findings:
            self.result.configure(foreground=C["warn"], text=(
                "⚠ Des accès à distance sont possibles. Si vous n'avez pas installé ces outils vous-même, "
                "ou si quelqu'un vous a demandé de le faire par téléphone, fermez-les, désinstallez-les "
                "et changez vos mots de passe bancaires."))
        else:
            self.result.configure(foreground=C["ok"],
                                  text="✓ Aucun outil de prise de contrôle à distance actif.")


# ------------------------------------------------------- protection avancée
class ProtectionPage(Page):
    title = "Protection avancée"
    subtitle = ("Active les protections intégrées à Windows qui bloquent les attaques AVANT qu'elles ne "
                "s'exécutent, et filtre les sites dangereux pour tout l'ordinateur.")

    def build(self):
        self.hstate: hardening.HardeningState | None = None
        self.asr_checked: set[str] = set()
        c = self.card(title="Blocage avant exécution (Microsoft Defender)")
        r = ttk.Frame(c, style="Inner.TFrame")
        r.pack(fill="x")
        self.score = ttk.Label(r, text="Lecture des réglages…", style="CardMuted.TLabel")
        self.score.pack(side="left")
        ttk.Button(r, text="Actualiser", command=self.refresh).pack(side="right")
        self.sw = {}
        grid = ttk.Frame(c, style="Inner.TFrame")
        grid.pack(fill="x", pady=(6, 4))
        for i, (key, (label, *_)) in enumerate(hardening.SWITCHES.items()):
            v = tk.BooleanVar()
            self.sw[key] = v
            ttk.Checkbutton(grid, text=label, variable=v, style="Card.TCheckbutton").grid(
                row=i // 2, column=i % 2, sticky="w", padx=(0, 30), pady=1)
        tf, self.tree = make_tree(c, [("chk", "", 36, False), ("rule", "Règle de réduction de la surface d'attaque", 520, True),
                                      ("state", "État actuel", 120, False)], height=6, selectmode="browse")
        tf.pack(fill="x")
        self.tree.bind("<Button-1>", self._toggle)
        r = self.row(c)
        self.apply_btn = ttk.Button(r, text="Appliquer", style="Accent.TButton", command=self.apply)
        self.apply_btn.pack(side="left")
        ttk.Button(r, text="Cocher les protections recommandées", command=self.recommend).pack(side="left", padx=8)
        self.note = ttk.Label(c, style="CardMuted.TLabel", wraplength=780, justify="left", text=(
            "Nécessite Microsoft Defender comme antivirus actif (Windows 10/11 Pro conseillé). Si un programme "
            "légitime est bloqué, Windows l'indique dans une notification : décochez la règle concernée."))
        self.note.pack(anchor="w", pady=(8, 0))

        w = self.card(title="Protection web (DNS)", pady=0)
        self.web = tk.StringVar(value=self.app.settings.get("web_profile") or "off")
        self.web_radios = []
        for key, (label, _) in webprotect.PROFILES.items():
            rb = ttk.Radiobutton(w, text=label, value=key, variable=self.web, style="Card.TRadiobutton")
            rb.pack(anchor="w")
            self.web_radios.append(rb)
        r = self.row(w)
        self.web_btn = ttk.Button(r, text="Appliquer", style="Accent.TButton", command=self.apply_web)
        self.web_btn.pack(side="left")
        self.web_status = ttk.Label(r, style="CardMuted.TLabel")
        self.web_status.pack(side="left", padx=10)

    def on_show(self):
        parental_dns = self.app.parental.cfg["applied"].get("dns")
        for rb in self.web_radios:
            rb.state(["disabled"] if parental_dns else ["!disabled"])
        if parental_dns:
            self.web_btn.state(["disabled"])
            self.web_status.configure(text="Géré par le contrôle parental (DNS familial actif).")
        else:
            self.web_btn.state(["!disabled"])
            prof = self.app.settings.get("web_profile") or "off"
            self.web_status.configure(text="Actuellement : " + webprotect.PROFILES[prof][0].split(" – ")[0])
        if self.hstate is None:
            self.refresh()

    def refresh(self):
        self.score.configure(text="Lecture des réglages de Microsoft Defender…", foreground=C["muted"])
        self.app.run_bg(hardening.read_state, self._loaded)

    def _loaded(self, state):
        self.hstate = state
        self.app.hardening_state = state
        if not state.available:
            self.score.configure(text="Réglages de Microsoft Defender illisibles (autre antivirus actif, "
                                      "ou Windows uniquement).", foreground=C["warn"])
        else:
            on, total = state.score
            tamper = " · Protection contre les falsifications : " + ("active" if state.tamper else "inactive") \
                if state.tamper is not None else ""
            self.score.configure(text=f"{on} protection(s) recommandée(s) active(s) sur {total}{tamper}",
                                 foreground=C["ok"] if on == total else C["warn"])
        for key, v in self.sw.items():
            v.set(bool(getattr(state, key)))
        self.asr_checked = {g for g, _, _ in hardening.ASR_RULES if state.asr_enabled(g)}
        self._render()
        self.app.refresh_dashboard()

    def _render(self):
        self.tree.delete(*self.tree.get_children())
        labels = {0: "Désactivée", 1: "Active", 2: "Audit", 6: "Avertissement"}
        for g, label, rec in hardening.ASR_RULES:
            current = labels.get(self.hstate.asr.get(g, 0), "?") if self.hstate else "?"
            self.tree.insert("", "end", iid=g, values=("☑" if g in self.asr_checked else "☐",
                                                        label + ("" if rec else " ⚠"), current),
                             tags=("ok",) if current == "Active" else ())

    def _toggle(self, event):
        iid = self.tree.identify_row(event.y)
        if iid:
            self.asr_checked.symmetric_difference_update({iid})
            self._render()

    def recommend(self):
        self.asr_checked = set(hardening.RECOMMENDED_ASR)
        for v in self.sw.values():
            v.set(True)
        self._render()

    def apply(self):
        if self.hstate is None or not self.hstate.available:
            return messagebox.showinfo(APP_NAME, "Réglages de Microsoft Defender indisponibles.", parent=self)
        st = self.hstate
        asr_on = [g for g in self.asr_checked if not st.asr_enabled(g)]
        asr_off = [g for g in hardening.ASR_IDS - self.asr_checked if st.asr.get(g, 0) != 0]
        switches = {k: v.get() for k, v in self.sw.items() if v.get() != getattr(st, k)}
        if not (asr_on or asr_off or switches):
            return messagebox.showinfo(APP_NAME, "Aucun changement à appliquer.", parent=self)
        allowed = [sys.executable]
        pyw = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
        if os.path.exists(pyw) and pyw != sys.executable:
            allowed.append(pyw)
        script = hardening.apply_script(asr_on, asr_off, switches, allowed)
        self.apply_btn.state(["disabled"])
        self.score.configure(text="Application… (confirmez l'invite Windows)", foreground=C["muted"])

        def done(state):
            self.apply_btn.state(["!disabled"])
            self._loaded(state)

        def fail(exc):
            self.apply_btn.state(["!disabled"])
            self.refresh()
            self.app.show_error(exc)
        self.app.run_bg(lambda: (run_elevated(script), hardening.read_state())[1], done, fail)

    def apply_web(self):
        profile = self.web.get()
        self.web_btn.state(["disabled"])
        self.web_status.configure(text="Application… (confirmez l'invite Windows)")

        def done(_):
            self.app.settings.set("web_profile", profile)
            self.on_show()
            self.app.refresh_dashboard()

        def fail(exc):
            self.on_show()
            self.app.show_error(exc)
        self.app.run_bg(lambda: run_elevated(webprotect.dns_script(profile)), done, fail)


# ------------------------------------------------------- mises à jour logicielles
class UpdatesPage(Page):
    title = "Mises à jour logicielles"
    subtitle = ("Les logiciels pas à jour sont la première porte d'entrée des pirates. UNTECH les repère "
                "et les met à jour avec winget, le gestionnaire de paquets de Windows.")

    def build(self):
        self.ups: dict[str, software.Upgrade] = {}
        self.checked: set[str] = set()
        w = self.card()
        r = ttk.Frame(w, style="Inner.TFrame")
        r.pack(fill="x")
        self.wu = ttk.Label(r, text="Windows Update : …", style="Card.TLabel")
        self.wu.pack(side="left")
        if IS_WINDOWS:
            ttk.Button(r, text="Ouvrir Windows Update",
                       command=lambda: os.startfile("ms-settings:windowsupdate")).pack(side="right")
        c = self.card(title="Logiciels à mettre à jour", fill="both", expand=True, pady=0)
        r = ttk.Frame(c, style="Inner.TFrame")
        r.pack(fill="x", pady=(0, 8))
        self.search_btn = ttk.Button(r, text="Rechercher", style="Accent.TButton", command=self.search)
        self.search_btn.pack(side="left")
        self.upd_btn = ttk.Button(r, text="Mettre à jour la sélection", command=lambda: self.update(False),
                                  state="disabled")
        self.upd_btn.pack(side="left", padx=8)
        self.all_btn = ttk.Button(r, text="Tout mettre à jour", command=lambda: self.update(True), state="disabled")
        self.all_btn.pack(side="left")
        self.status = ttk.Label(c, style="CardMuted.TLabel")
        self.status.pack(anchor="w", pady=(0, 6))
        tf, self.tree = make_tree(c, [("chk", "", 36, False), ("name", "Logiciel", 300, True),
                                      ("ver", "Version installée", 140, False),
                                      ("new", "Nouvelle version", 140, False)], height=8, selectmode="browse")
        tf.pack(fill="both", expand=True)
        self.tree.bind("<Button-1>", self._toggle)
        self._loaded_once = False

    def on_show(self):
        if not self._loaded_once:
            self._loaded_once = True
            self.app.run_bg(software.windows_update_last_install, self._wu)
            if software.winget_path():
                self.search()
            else:
                self.status.configure(text="winget est introuvable : installez « App Installer » depuis le "
                                           "Microsoft Store (préinstallé sur Windows 11).")

    def _wu(self, iso):
        if not iso:
            self.wu.configure(text="Windows Update : date de la dernière installation inconnue")
            return
        days = (datetime.now() - datetime.fromisoformat(iso)).days
        self.wu.configure(text=f"Windows Update : dernières mises à jour installées le {fmt_date(iso)}",
                          foreground=C["warn"] if days > 30 else C["ok"])

    def search(self):
        self.search_btn.state(["disabled"])
        self.status.configure(text="Recherche des mises à jour (jusqu'à une minute)…", foreground=C["muted"])

        def done(ups):
            self.search_btn.state(["!disabled"])
            self.ups = {u.id: u for u in ups}
            self.checked = set(self.ups)
            self.app.settings.set("outdated_count", len(ups))
            self.status.configure(text=f"{len(ups)} logiciel(s) à mettre à jour." if ups
                                  else "✓ Tous vos logiciels sont à jour.",
                                  foreground=C["warn"] if ups else C["ok"])
            self._render()
            self.app.refresh_dashboard()

        def fail(exc):
            self.search_btn.state(["!disabled"])
            self.status.configure(text=str(exc), foreground=C["bad"])
        self.app.run_bg(software.list_upgrades, done, fail)

    def _render(self):
        self.tree.delete(*self.tree.get_children())
        for u in self.ups.values():
            self.tree.insert("", "end", iid=u.id, values=("☑" if u.id in self.checked else "☐", u.name,
                                                           u.version, u.available))
        self.upd_btn.state(["!disabled"] if self.checked else ["disabled"])
        self.all_btn.state(["!disabled"] if self.ups else ["disabled"])

    def _toggle(self, event):
        iid = self.tree.identify_row(event.y)
        if iid:
            self.checked.symmetric_difference_update({iid})
            self._render()

    def update(self, everything: bool):
        ids = None if everything else sorted(self.checked)
        for b in (self.search_btn, self.upd_btn, self.all_btn):
            b.state(["disabled"])
        self.status.configure(text="Mise à jour en cours… (certains installateurs demandent une autorisation)",
                              foreground=C["muted"])

        def work():
            if ids is None:
                return [("tout", software.upgrade(None))]
            return [(i, software.upgrade(i)) for i in ids]

        def done(results):
            failed = [i for i, ok in results if not ok]
            msg = "Mises à jour terminées." if not failed else \
                f"Terminé, avec {len(failed)} échec(s) : " + ", ".join(failed[:5])
            messagebox.showinfo(APP_NAME, msg, parent=self)
            self.search()

        def fail(exc):
            self.search_btn.state(["!disabled"])
            self.app.show_error(exc)
        self.app.run_bg(work, done, fail)


# ------------------------------------------------------------ paramètres
TIMES_SCHED = [f"{h:02d}:00" for h in range(24)] + [f"{h:02d}:30" for h in range(24)]
TIMES_SCHED.sort()


class SettingsPage(Page):
    title = "Paramètres"
    subtitle = f"{APP_NAME} {VERSION} – complète Microsoft Defender et le pare-feu Windows : laissez-les activés."

    def build(self):
        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True)
        self._general(self._tab(nb, "Général"))
        self._scheduled(self._tab(nb, "Analyses programmées"))
        self._exclusions(self._tab(nb, "Exclusions"))

    @staticmethod
    def _tab(nb, title):
        f = ttk.Frame(nb, style="Inner.TFrame", padding=16)
        nb.add(f, text=f"  {title}  ")
        return f

    # ---- général
    def _general(self, t):
        box = ttk.Frame(t, style="Inner.TFrame")
        box.pack(fill="x", pady=(0, 14))
        tk.Label(box, image=self.app.images["ICON_64"], bg=C["card"]).pack(side="left")
        info = ttk.Frame(box, style="Inner.TFrame")
        info.pack(side="left", padx=12)
        ttk.Label(info, text=f"{APP_NAME} {VERSION}", style="H2.TLabel").pack(anchor="w")
        self.svc_label = ttk.Label(info, style="CardMuted.TLabel")
        self.svc_label.pack(anchor="w")
        self.svc_btn = ttk.Button(box, text="Redémarrer le service", command=self.restart_service)
        self.use_def = tk.BooleanVar()
        cb = ttk.Checkbutton(t, text="Demander le nom des menaces à Microsoft Defender (MpCmdRun)",
                             variable=self.use_def, style="Card.TCheckbutton",
                             command=lambda: self.app.core_set(use_defender=self.use_def.get()))
        cb.pack(anchor="w")
        self.autostart = tk.BooleanVar(value=bool(self.app.settings.get("autostart")))
        cb2 = ttk.Checkbutton(t, text="Lancer UNTECH au démarrage de Windows (réduit)",
                              variable=self.autostart, style="Card.TCheckbutton", command=self.save_autostart)
        if is_frozen():
            ttk.Label(t, text="UNTECH s'ouvre automatiquement dans la zone de notification à chaque ouverture "
                              "de session.", style="CardMuted.TLabel").pack(anchor="w", pady=(10, 0))
        else:
            cb2.pack(anchor="w", pady=(10, 0))
            if not IS_WINDOWS:
                cb2.state(["disabled"])
        ttk.Label(t, text=f"Dossier des données : {data_dir()}", style="CardMuted.TLabel").pack(anchor="w", pady=(16, 4))
        ttk.Button(t, text="Ouvrir le dossier", command=lambda: system.open_in_explorer(data_dir())).pack(anchor="w")

    def _service_status(self):
        def work():
            return ipc.service_state()

        def done(state):
            if self.app.remote and self.app.core_online:
                text = "Service Windows : actif – la protection fonctionne même fenêtre fermée."
            elif state is None:
                text = "Service Windows : non installé – mode autonome (installez UNTECH avec son installateur)."
            else:
                text = f"Service Windows : {'arrêté' if state == 'STOPPED' else state.lower()}."
            self.svc_label.configure(text=text)
            if state is not None and not (self.app.remote and self.app.core_online):
                self.svc_btn.pack(side="right")
            else:
                self.svc_btn.pack_forget()
        self.app.run_bg(work, done, lambda e: None)

    def restart_service(self):
        def work():
            run_elevated("Restart-Service -Name UntechTotalSecurity -Force")
            time.sleep(3)
            return ipc.connect_service()

        def done(remote):
            if remote is not None:
                self.app.core, self.app.remote = remote, True
                self.app.refresh_core()
                self.app._set_online(True)
            self._service_status()
        self.svc_label.configure(text="Redémarrage du service… (confirmez l'invite Windows)")
        self.app.run_bg(work, done)

    def save_autostart(self):
        try:
            system.set_autostart(self.autostart.get())
        except OSError as exc:
            self.autostart.set(not self.autostart.get())
            return self.app.show_error(exc)
        self.app.settings.set("autostart", self.autostart.get())

    # ---- analyses programmées
    def _scheduled(self, t):
        self.s_on = tk.BooleanVar()
        ttk.Checkbutton(t, text="Lancer automatiquement une analyse", variable=self.s_on,
                        style="Card.TCheckbutton").pack(anchor="w")
        r = ttk.Frame(t, style="Inner.TFrame")
        r.pack(anchor="w", pady=8)
        self.s_mode, self.s_freq, self.s_day, self.s_time = (tk.StringVar() for _ in range(4))
        ttk.Label(r, text="Analyse", style="Card.TLabel").pack(side="left")
        ttk.Combobox(r, textvariable=self.s_mode, values=["rapide", "complète"], width=9,
                     state="readonly").pack(side="left", padx=6)
        ttk.Combobox(r, textvariable=self.s_freq, values=["chaque jour", "chaque semaine"], width=14,
                     state="readonly").pack(side="left", padx=6)
        ttk.Label(r, text="le", style="Card.TLabel").pack(side="left")
        ttk.Combobox(r, textvariable=self.s_day, values=schedule.WEEKDAYS, width=10,
                     state="readonly").pack(side="left", padx=6)
        ttk.Label(r, text="à", style="Card.TLabel").pack(side="left")
        ttk.Combobox(r, textvariable=self.s_time, values=TIMES_SCHED, width=6,
                     state="readonly").pack(side="left", padx=6)
        self.usb = tk.BooleanVar()
        ttk.Checkbutton(t, text="Analyser automatiquement les clés USB et cartes mémoire dès leur branchement",
                        variable=self.usb, style="Card.TCheckbutton").pack(anchor="w", pady=(4, 0))
        r = ttk.Frame(t, style="Inner.TFrame")
        r.pack(anchor="w", pady=(12, 0))
        ttk.Button(r, text="Enregistrer", style="Accent.TButton", command=self.save_schedule).pack(side="left")
        self.s_label = ttk.Label(r, style="CardMuted.TLabel")
        self.s_label.pack(side="left", padx=10)
        ttk.Label(t, style="CardMuted.TLabel", wraplength=760, justify="left", text=(
            "Si l'ordinateur était éteint à l'heure prévue, l'analyse est lancée au prochain démarrage de "
            "UNTECH. Les menaces confirmées sont mises en quarantaine automatiquement.")).pack(anchor="w", pady=(12, 0))
        self._load_schedule()

    def _load_schedule(self):
        cfg = {**schedule.DEFAULT_SCHEDULE, **(self.app.cs.get("schedule") or {})}
        self.s_on.set(bool(cfg["enabled"]))
        self.s_mode.set("rapide" if cfg["mode"] == "quick" else "complète")
        self.s_freq.set("chaque semaine" if cfg["frequency"] == "weekly" else "chaque jour")
        self.s_day.set(schedule.WEEKDAYS[int(cfg["weekday"])])
        self.s_time.set(cfg["time"])
        self.usb.set(bool(self.app.cs.get("usb_scan")))
        self._sched_label()

    def _sched_label(self):
        cfg = self.app.cs.get("schedule") or schedule.DEFAULT_SCHEDULE
        last = self.app.cs.get("scheduled_last_run")
        self.s_label.configure(text=schedule.describe(cfg) + (f" · dernière : {fmt_date(last)}" if last else ""))

    def save_schedule(self):
        cfg = {"enabled": self.s_on.get(), "mode": "quick" if self.s_mode.get() == "rapide" else "full",
               "frequency": "weekly" if self.s_freq.get() == "chaque semaine" else "daily",
               "weekday": schedule.WEEKDAYS.index(self.s_day.get()), "time": self.s_time.get()}
        changes = {"schedule": cfg, "usb_scan": self.usb.get()}
        if not self.app.cs.get("scheduled_last_run"):
            # pas d'analyse immédiate : la première aura lieu à la prochaine échéance
            changes["scheduled_last_run"] = datetime.now().isoformat(timespec="seconds")
        self.app.core_set(**changes)
        self._sched_label()

    # ---- exclusions
    def _exclusions(self, t):
        ttk.Label(t, text="Dossiers et fichiers jamais analysés :", style="Card.TLabel").pack(anchor="w")
        r = ttk.Frame(t, style="Inner.TFrame")
        r.pack(fill="x", pady=(4, 12))
        self.ex_list = self.listbox(r, 5)
        self.ex_list.pack(side="left", fill="x", expand=True)
        side = ttk.Frame(r, style="Inner.TFrame")
        side.pack(side="left", padx=(8, 0), anchor="n")
        ttk.Button(side, text="Ajouter un dossier…", command=lambda: self.add_ex(True)).pack(fill="x")
        ttk.Button(side, text="Ajouter un fichier…", command=lambda: self.add_ex(False)).pack(fill="x", pady=4)
        ttk.Button(side, text="Retirer", command=self.remove_ex).pack(fill="x")
        ttk.Label(t, text="Fichiers autorisés (faux positifs signalés depuis les résultats d'analyse) :",
                  style="Card.TLabel").pack(anchor="w")
        r = ttk.Frame(t, style="Inner.TFrame")
        r.pack(fill="x", pady=(4, 0))
        self.al_list = self.listbox(r, 5)
        self.al_list.pack(side="left", fill="x", expand=True)
        ttk.Button(r, text="Retirer", command=self.remove_allowed).pack(side="left", padx=(8, 0), anchor="n")
        ttk.Label(t, style="CardMuted.TLabel", wraplength=760, justify="left", text=(
            "Un fichier autorisé est reconnu par son empreinte : s'il est modifié, il est de nouveau analysé.")
        ).pack(anchor="w", pady=(10, 0))

    def on_show(self):
        self.app.refresh_core()
        cs = self.app.cs
        self.use_def.set(bool(cs.get("use_defender")))
        self.ex_list.delete(0, "end")
        for p in cs.get("exclusions") or []:
            self.ex_list.insert("end", p)
        self.al_list.delete(0, "end")
        for a in cs.get("allowed_hashes") or []:
            self.al_list.insert("end", f"{a['name']}  ({a['sha256'][:12]}…)")
        self._load_schedule()
        self._service_status()

    def add_ex(self, folder: bool):
        path = (filedialog.askdirectory(title="Dossier à exclure", parent=self) if folder
                else filedialog.askopenfilename(title="Fichier à exclure", parent=self))
        if path:
            ex = list(self.app.cs.get("exclusions") or [])
            path = os.path.normpath(path)
            if path not in ex:
                self.app.core_set(exclusions=ex + [path])
            self.on_show()

    def remove_ex(self):
        sel = set(self.ex_list.curselection())
        ex = [p for i, p in enumerate(self.app.cs.get("exclusions") or []) if i not in sel]
        self.app.core_set(exclusions=ex)
        self.on_show()

    def remove_allowed(self):
        sel = set(self.al_list.curselection())
        al = [a for i, a in enumerate(self.app.cs.get("allowed_hashes") or []) if i not in sel]
        self.app.core_set(allowed_hashes=al)
        self.on_show()


# ====================================================================== main
def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog=APP_NAME)
    parser.add_argument("--tray", action="store_true", help="démarrer dans la zone de notification")
    parser.add_argument("--minimized", action="store_true", help="synonyme de --tray")
    args = parser.parse_args(argv)
    if IS_WINDOWS:
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("UNTECH.TotalSecurity")
        except Exception:  # noqa: BLE001
            pass
    from .instance import SingleInstance
    holder: dict = {}
    instance = SingleInstance()
    if not instance.acquire(lambda: holder["app"].call_soon(holder["app"].open_window) if "app" in holder else None):
        return 0                                   # déjà ouverte : elle vient d'être affichée
    setup_ui_logging()
    root = tk.Tk()
    root.report_callback_exception = lambda exc, val, tb: log.error(
        "Erreur dans l'interface :\n%s", "".join(traceback.format_exception(exc, val, tb)))
    root._icon = tk.PhotoImage(data=branding.ICON_64)         # garde une référence
    root.iconphoto(True, root._icon)
    app = App(root, hidden=args.tray or args.minimized)
    holder["app"] = app
    try:
        from .tray import Tray
        app.tray = Tray(app)
        app._update_side_status()
    except Exception:  # noqa: BLE001 – pas de zone de notification disponible
        app.tray = None
        if args.tray or args.minimized:
            root.iconify()
    root.mainloop()
    instance.release()
    return 0
