"""Point d'entrée de l'exécutable UNTECH Total Security (interface, icône de notification, service, diagnostic)."""
import sys

if __name__ == "__main__":
    if "--service" in sys.argv or "--service-console" in sys.argv:
        from untech.service import main as service_main
        raise SystemExit(service_main(sys.argv))
    if "--self-test" in sys.argv or "--service-check" in sys.argv:
        from untech.selftest import main as selftest_main
        raise SystemExit(selftest_main(sys.argv))
    from untech.gui import main
    raise SystemExit(main(sys.argv[1:]))
