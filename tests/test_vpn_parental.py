import os
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

os.environ.setdefault("UNTECH_HOME", tempfile.mkdtemp(prefix="untech-home-"))

from untech import parental, vpn
from untech.elevation import ps_quote
from untech.parental import HOSTS_BEGIN, HOSTS_END, ParentalControl

KEY_A = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
KEY_B = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="
CONF = f"""[Interface]
PrivateKey = {KEY_A}
Address = 10.2.0.2/32
DNS = 10.2.0.1

[Peer]
# Serveur FR#12
PublicKey = {KEY_B}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 185.159.157.1:51820
"""


class VpnTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.calls = []
        self.mgr = vpn.VpnManager(self.tmp / "vpn", wireguard=r"C:\Program Files\WireGuard\wireguard.exe",
                                  elevate=self.calls.append)

    def test_parse_and_import(self):
        src = self.tmp / "Proton FR#12 (gratuit).conf"
        src.write_text(CONF)
        t = self.mgr.import_config(src)
        self.assertRegex(t.name, vpn.NAME_RX)
        self.assertEqual(t.server, "185.159.157.1")
        self.assertTrue(t.full_tunnel)
        self.assertEqual(t.dns, ["10.2.0.1"])
        t2 = self.mgr.import_config(src)
        self.assertNotEqual(t.name, t2.name)
        self.assertEqual(len(self.mgr.tunnels()), 2)
        self.mgr.remove(t2.name)
        self.assertEqual([x.name for x in self.mgr.tunnels()], [t.name])

    def test_invalid_configs(self):
        for bad in ("bonjour", CONF.replace(KEY_A, "abc"), CONF.split("[Peer]")[0],
                    CONF.replace("Endpoint = 185.159.157.1:51820", "")):
            f = self.tmp / "bad.conf"
            f.write_text(bad)
            with self.assertRaises(vpn.VpnError):
                self.mgr.import_config(f)
        self.assertEqual(self.mgr.tunnels(), [])

    def test_scripts(self):
        src = self.tmp / "it's.conf"
        src.write_text(CONF)
        t = self.mgr.import_config(src)
        s = self.mgr.connect_script(t, active="ancien")
        self.assertIn("/uninstalltunnelservice','ancien'", s)
        self.assertIn("/installtunnelservice", s)
        self.assertIn("S-1-5-32-544", s)
        self.assertLess(s.index("uninstall"), s.index("/installtunnelservice"))
        d = self.mgr.disconnect_script(t.name)
        self.assertIn(f"'{t.name}'", d)

    def test_sanitize_and_quote(self):
        self.assertEqual(vpn.sanitize_name("Mon VPN (FR)"), "Mon-VPN--FR")
        self.assertEqual(len(vpn.sanitize_name("x" * 50)), 32)
        self.assertEqual(ps_quote("l'école"), "'l''école'")


class ParentalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.pc = ParentalControl(self.tmp / "p.json", self.tmp / "u.json")

    def test_pin(self):
        with self.assertRaises(ValueError):
            self.pc.set_pin("12a4")
        self.pc.set_pin("2468")
        self.assertTrue(self.pc.check_pin("2468"))
        self.assertFalse(self.pc.check_pin("1357"))
        self.assertTrue(ParentalControl(self.tmp / "p.json", self.tmp / "u.json").check_pin("2468"))

    def test_domains(self):
        self.assertEqual(parental.normalize_domain("https://www.Exemple.fr/page?x=1"), "www.exemple.fr")
        self.assertEqual(parental.normalize_domain("café.fr"), "xn--caf-dma.fr")
        self.assertIsNone(parental.normalize_domain("pas un site"))
        self.assertEqual(parental.expand_domain("www.exemple.fr"),
                         ["exemple.fr", "www.exemple.fr", "m.exemple.fr"])

    def test_hosts_block_and_merge(self):
        self.assertEqual(self.pc.hosts_block(), [])            # désactivé
        self.pc.cfg.update(enabled=True, categories=["gambling"], custom_sites=["exemple.fr"])
        resolver = lambda h: {"forcesafesearch.google.com": "1.2.3.4"}.get(h) or (_ for _ in ()).throw(OSError())
        block = self.pc.hosts_block(resolver)
        self.assertIn("0.0.0.0 www.winamax.fr", block)
        self.assertIn("0.0.0.0 m.exemple.fr", block)
        self.assertIn("1.2.3.4 www.google.fr", block)
        self.assertIn("216.239.38.119 www.youtube.com", block)       # IP de secours
        self.assertFalse(any("duckduckgo" in line for line in block))  # pas d'IP connue
        original = "# hosts Windows\n127.0.0.1 monserveur.local\n"
        merged = ParentalControl.merge_hosts(original, block)
        self.assertIn("127.0.0.1 monserveur.local", merged)
        self.assertEqual(merged.count(HOSTS_BEGIN), 1)
        again = ParentalControl.merge_hosts(merged, block[:2])
        self.assertEqual(again.count(HOSTS_BEGIN), 1)
        self.assertNotIn("winamax", again.replace("0.0.0.0 winamax.fr", "")
                         .replace("0.0.0.0 www.winamax.fr", ""))
        cleaned = ParentalControl.merge_hosts(again, [])
        self.assertNotIn(HOSTS_END, cleaned)
        self.assertIn("monserveur.local", cleaned)

    def test_apply_script_dns(self):
        self.pc.cfg.update(enabled=True, dns_filter=True)
        s = self.pc.apply_script(Path("C:/tmp/hosts.new"))
        self.assertIn("'1.1.1.3','1.0.0.3'", s)
        self.pc.mark_applied(["x"])
        self.pc.cfg["enabled"] = False
        s = self.pc.apply_script(Path("C:/tmp/hosts.new"))
        self.assertIn("ResetServerAddresses", s)                  # on rétablit le DNS précédent
        self.pc.mark_applied([])
        self.assertNotIn("DnsClient", self.pc.apply_script(Path("C:/tmp/hosts.new")))

    def test_screen_time(self):
        pc = self.pc
        mon = datetime(2026, 11, 9, 10, 0)        # lundi
        self.assertEqual(pc.evaluate(mon).state, "ok")             # désactivé
        pc.cfg["enabled"] = True
        pc.cfg["screen_time"]["enabled"] = True
        pc.cfg["screen_time"]["weekday"] = {"start": "08:00", "end": "20:00", "limit": 60}
        v = pc.evaluate(mon)
        self.assertEqual((v.state, v.remaining), ("ok", 60))
        self.assertEqual(pc.evaluate(mon.replace(hour=7, minute=59)).state, "blocked")
        self.assertEqual(pc.evaluate(mon.replace(hour=20)).state, "blocked")
        self.assertEqual(pc.evaluate(mon.replace(hour=19, minute=57)).state, "warn")
        for _ in range(57):
            pc.add_minute(mon)
        self.assertEqual(pc.evaluate(mon).state, "warn")
        for _ in range(3):
            pc.add_minute(mon)
        v = pc.evaluate(mon)
        self.assertEqual(v.state, "blocked")
        self.assertIn("épuisé", v.message)
        pc.grant(30, mon)
        self.assertEqual(pc.evaluate(mon).remaining, 30)
        pc.grant(15, mon)                                          # se cumule
        self.assertEqual(pc.evaluate(mon).remaining, 45)
        self.assertEqual(pc.evaluate(mon.replace(hour=11)).state, "blocked")
        sat = datetime(2026, 11, 14, 10, 0)
        self.assertEqual(pc.evaluate(sat).remaining, 180)          # règles du week-end
        hist = pc.history(mon, 7)
        self.assertEqual(hist[-1][1:], (60, 60))
        reloaded = ParentalControl(self.tmp / "p.json", self.tmp / "u.json")
        self.assertEqual(reloaded.used_minutes(mon.date()), 60)

    def test_apps(self):
        pc = self.pc
        mon = datetime(2026, 11, 9, 10, 0)
        pc.cfg.update(enabled=True, blocked_apps=["Fortnite.exe", "RobloxPlayerBeta.exe"])
        self.assertEqual(len(pc.apps_to_block(mon)), 2)
        pc.cfg["apps_mode"] = "outside"
        pc.cfg["screen_time"]["enabled"] = True
        self.assertEqual(pc.apps_to_block(mon), [])
        self.assertEqual(len(pc.apps_to_block(mon.replace(hour=23))), 2)
        self.assertEqual(ParentalControl.matching_processes(
            ["explorer.exe", "fortnite.exe", "FORTNITE.EXE", "chrome.exe"], pc.cfg["blocked_apps"]),
            ["FORTNITE.EXE", "fortnite.exe"])


if __name__ == "__main__":
    unittest.main()
