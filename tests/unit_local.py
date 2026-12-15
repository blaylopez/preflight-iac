"""Ejecutar las pruebas Python sin conexiones de red ni casos omitidos."""

import sys
import unittest
from pathlib import Path


def offline(event, args):
    if event in {"socket.connect", "socket.getaddrinfo", "socket.sendto"}:
        raise RuntimeError("Red desactivada durante las pruebas unitarias")


if __name__ == "__main__":
    sys.addaudithook(offline)
    tests = Path(__file__).resolve().parent
    sys.path.insert(0, str(tests.parent / "backend"))
    suite = unittest.defaultTestLoader.discover(str(tests))
    result = unittest.TextTestRunner().run(suite)
    if not result.testsRun or not result.wasSuccessful() or result.skipped or result.expectedFailures:
        sys.exit(1)
    print("PREFLIGHT_PYTHON_OK", result.testsRun)
