import os
import tempfile
import threading
import time
import unittest

os.environ.setdefault("UNTECH_HOME", tempfile.mkdtemp(prefix="untech-home-"))

from untech import selftest, winservice as ws


class FakeApi:
    """Imite le Gestionnaire de services : enregistre chaque état déclaré."""

    def __init__(self):
        self.statuses = []
        self.handler = None

    def register(self, name, handler):
        self.handler = handler
        return 42

    def set_status(self, handle, state, accepted, exit_code, specific, checkpoint, wait_hint):
        assert handle == 42
        self.statuses.append((state, accepted, exit_code, specific, checkpoint))

    def dispatch(self, name, service_main):
        service_main(0, None)


def states(api):
    return [s[0] for s in api.statuses]


class ServiceHostTests(unittest.TestCase):
    def test_normal_lifecycle(self):
        api, started = FakeApi(), threading.Event()

        def body(stop):
            started.set()
            stop.wait()
        host = ws.ServiceHost("UntechTotalSecurity", body, api=api)
        t = threading.Thread(target=host.run)
        t.start()
        self.assertTrue(started.wait(5))
        time.sleep(0.2)
        self.assertEqual(states(api)[:2], [ws.SERVICE_START_PENDING, ws.SERVICE_RUNNING])
        self.assertEqual(api.statuses[0][1], 0)                         # aucun contrôle pendant le démarrage
        self.assertEqual(api.statuses[1][1], ws.SERVICE_ACCEPT_STOP | ws.SERVICE_ACCEPT_SHUTDOWN)
        self.assertEqual(api.handler(ws.SERVICE_CONTROL_INTERROGATE, 0, None, None), ws.NO_ERROR)
        self.assertEqual(api.handler(99, 0, None, None), ws.ERROR_CALL_NOT_IMPLEMENTED)
        self.assertEqual(api.handler(ws.SERVICE_CONTROL_STOP, 0, None, None), ws.NO_ERROR)
        t.join(10)
        self.assertFalse(t.is_alive())
        self.assertEqual(states(api)[-1], ws.SERVICE_STOPPED)
        self.assertIn(ws.SERVICE_STOP_PENDING, states(api))
        self.assertEqual(api.statuses[-1][2], ws.NO_ERROR)
        pend = [s for s in api.statuses if s[0] in (ws.SERVICE_START_PENDING, ws.SERVICE_STOP_PENDING)]
        self.assertTrue(all(s[4] > 0 for s in pend))                  # point de contrôle > 0 en attente

    def test_shutdown_control(self):
        api = FakeApi()
        host = ws.ServiceHost("x", lambda stop: stop.wait(), api=api)
        t = threading.Thread(target=host.run)
        t.start()
        time.sleep(0.3)
        api.handler(ws.SERVICE_CONTROL_SHUTDOWN, 0, None, None)
        t.join(10)
        self.assertEqual(states(api)[-1], ws.SERVICE_STOPPED)

    def test_crash_reports_error_for_recovery(self):
        api, logs = FakeApi(), []

        def body(stop):
            raise OSError("port déjà utilisé")
        ws.ServiceHost("x", body, api=api, log=logs.append).run()
        last = api.statuses[-1]
        self.assertEqual((last[0], last[2], last[3]), (ws.SERVICE_STOPPED, ws.ERROR_SERVICE_SPECIFIC_ERROR, 1))
        self.assertTrue(any("port déjà utilisé" in l for l in logs))


class SelfTestTests(unittest.TestCase):
    def test_self_test_passes(self):
        rep = selftest.self_test()
        self.assertEqual(rep.failures, 0, rep.text())
        self.assertIn("Moteur de détection et quarantaine", rep.text())

    def test_report_file(self):
        out = os.path.join(tempfile.mkdtemp(), "rapport.txt")
        code = selftest.main(["--self-test", "--report", out])
        self.assertEqual(code, 0)
        with open(out, encoding="utf-8") as f:
            self.assertIn("RÉSULTAT : tout fonctionne.", f.read())


if __name__ == "__main__":
    unittest.main()
