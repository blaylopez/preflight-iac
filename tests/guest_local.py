"""Prueba local de límites, aislamiento y análisis real. Cierra el listener aun ante fallos."""

import http.client
import sys
import tempfile
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "frontend/dev"))
from guest import Demo, MAX_BYTES, Quota
from local_tools import ROOT, local_environment, run_tool
from security_policy import require


def checks(server):
    origin = "http://" + server.host
    headers = {
        "Origin": origin,
        "Sec-Fetch-Site": "same-origin",
        "Content-Type": "application/json",
        "X-Preflight": "audit",
    }

    def expect(status, path="/guest/audit", body=b"{}", extra=None, method="POST"):
        client = http.client.HTTPConnection(server.host, timeout=12)
        try:
            client.request(method, path, body, {**headers, **(extra or {})})
            response = client.getresponse()
            require(response.status == status, f"Se esperaba {status}, se obtuvo {response.status}")
            require(response.read() == b"{}", "Respuesta de error con datos")
        finally:
            client.close()

    for path in ["/api/audit", "/web/audit", "/web/audits", "/guest/audits", "/guest/audit?debug"]:
        expect(404, path)
    for path in ["/api/audits", "/web/audits", "/guest/audit", "/.env", "/assets/../index.html"]:
        expect(404, path, method="GET")
    for extra in [
        {"Origin": "https://example.invalid"},
        {"Host": "example.invalid"},
        {"Cookie": "test"},
        {"Sec-Fetch-Site": "cross-site"},
        {"Authorization": "invalid"},
    ]:
        expect(403, extra=extra)
    with server.slot:
        expect(429)
    # Rechazar por Content-Length antes de leer. Evita una carrera al cerrar el socket en Windows.
    expect(413, body=b"", extra={"Content-Length": str(MAX_BYTES + 1)})
    expect(400, body=b'{"iac_type":"terraform","code":"ok","code":"ok"}')
    expect(400, body=b'{"iac_type":"terraform","code":"Bearer synthetic"}')
    expect(400, body=b'{"iac_type":"terraform","code":"' + b"x" * 25001 + b'"}')
    expect(422, body=b'{"iac_type":"terraform","code":"invalid"}')
    expect(429, extra={"X-Forwarded-For": "192.0.2.99"})


def main(dist):
    env = {**local_environment(), "COREPACK_ENABLE_NETWORK": "0", "PREFLIGHT_ISOLATED": "1"}
    run_tool(
        "corepack",
        ["pnpm", "build", "--mode", "guest", "--outDir", str(dist)],
        cwd=ROOT / "frontend",
        env=env,
    )
    quota = Quota()
    for minute in range(16):
        require(all(quota.take(60 * minute) for _ in range(6)), "Ventana móvil")
        require(not quota.take(60 * minute + 59.9), "Ráfaga")
    require(all(quota.take(960) for _ in range(4)) and not quota.take(1020), "Cupo total")
    for browser in (False, True):
        with Demo(dist) as server:
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                if browser:
                    run_tool("node", ["tests/browser/guest.mjs", "http://" + server.host], env=env)
                else:
                    checks(server)
            finally:
                server.shutdown()
                thread.join()
    print("PREFLIGHT_GUEST_OK")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="guest-") as temp:
        main(Path(temp) / "dist")
