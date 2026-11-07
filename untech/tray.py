"""Icône UNTECH dans la zone de notification (à côté de l'horloge)."""
from __future__ import annotations

import base64
import io

from . import branding
from .config import APP_NAME


def _image(b64: str):
    from PIL import Image
    return Image.open(io.BytesIO(base64.b64decode(b64))).convert("RGBA")


class Tray:
    """Menu : ouvrir, analyse rapide, état, quitter. Les actions sont exécutées dans le thread de l'interface."""

    def __init__(self, app):
        import pystray  # facultatif : sans lui, l'interface fonctionne sans icône de notification
        self.app = app
        self.images = {"ok": _image(branding.TRAY_OK), "warn": _image(branding.TRAY_WARN),
                       "bad": _image(branding.TRAY_BAD)}
        self.state_text = "Vous êtes protégé"
        item, menu = pystray.MenuItem, pystray.Menu
        self.icon = pystray.Icon(
            "untech-total-security", self.images["ok"], APP_NAME,
            menu=menu(
                item(f"Ouvrir {APP_NAME}", self._call(app.open_window), default=True),
                item(lambda _: self.state_text, None, enabled=False),
                menu.SEPARATOR,
                item("Analyse rapide", self._call(self._quick_scan)),
                item("Protection avancée", self._call(lambda: self._open("protection"))),
                item("Quarantaine", self._call(lambda: self._open("quarantine"))),
                menu.SEPARATOR,
                item("Quitter l'interface", self._call(app.quit)),
            ))
        self.icon.run_detached()

    def _call(self, fn):
        return lambda icon=None, item=None: self.app.call_soon(fn)

    def _open(self, page: str) -> None:
        self.app.open_window()
        self.app.show(page)

    def _quick_scan(self) -> None:
        self._open("scan")
        self.app.pages["scan"].start("quick")

    def set_state(self, level: str, text: str) -> None:
        self.state_text = text
        try:
            self.icon.icon = self.images.get(level, self.images["ok"])
            self.icon.title = f"{APP_NAME} – {text}"
            self.icon.update_menu()
        except Exception:  # noqa: BLE001
            pass

    def notify(self, title: str, message: str) -> None:
        try:
            self.icon.notify(message, title)
        except Exception:  # noqa: BLE001
            pass

    def stop(self) -> None:
        try:
            self.icon.stop()
        except Exception:  # noqa: BLE001
            pass
