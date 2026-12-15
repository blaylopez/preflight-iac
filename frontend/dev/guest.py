"""Ensayo de la demo sin cuenta. Solo loopback y análisis por reglas en un proceso nuevo."""

import json
import re
import subprocess
import sys
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DIST = ROOT / "frontend" / "dist-guest"
MAX_BYTES = 128 * 1024
TYPES = {
    ".html": "text/html",
    ".js": "text/javascript",
    ".css": "text/css",
    ".woff": "font/woff",
    ".woff2": "font/woff2",
    ".svg": "image/svg+xml",
}


sys.path.insert(0, str(ROOT / "guest_aws/worker"))
from engine import isolated


def run_worker(body):
    status, report = isolated(body, ROOT / "backend", 8)
    if status in (400, 422):
        return status, b"{}"
    if (
        status != 200
        or report.get("report_download_url") != ""
        or not report.get("local_report")
        or report["audit_details"]["analysis"] != "static"
    ):
        raise ValueError
    return status, json.dumps(report, ensure_ascii=False, allow_nan=False).encode()


class Quota:
    """Un único origen local. El reloj monotónico no depende de la hora del sistema."""

    def __init__(self):
        self.recent = deque()
        self.remaining = 100
        self.lock = threading.Lock()

    def take(self, now):
        with self.lock:
            while self.recent and self.recent[0] <= now - 60:
                self.recent.popleft()
            if not self.remaining or len(self.recent) >= 6:
                return False
            self.remaining -= 1
            self.recent.append(now)
            return True


class Handler(BaseHTTPRequestHandler):
    timeout = 4

    def log_message(self, *args):
        pass  # Ni rutas ni cabeceras de visitantes.

    def reply(self, status, data=b"{}", mime="application/json"):
        self.send_response_only(status)
        for name, value in self.server.headers.items():
            self.send_header(name, value)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def send_error(self, code, *args, **kwargs):
        self.reply(code)

    def allowed(self):
        return self.headers.get_all("Host") == [self.server.host] and "Authorization" not in self.headers

    def do_GET(self):
        if not self.allowed():
            return self.reply(403)
        if self.path == "/":
            file = self.server.dist / "index.html"
        elif re.fullmatch(r"/(?:plane\.svg|assets/[\w.-]+\.(?:woff2?|css|js))", self.path):
            file = self.server.dist / self.path[1:]
        else:
            return self.reply(404)
        if not file.is_file() or not file.resolve().is_relative_to(self.server.dist):
            return self.reply(404)
        self.reply(200, file.read_bytes(), TYPES[file.suffix])

    def do_POST(self):
        if self.path != "/guest/audit":
            return self.reply(404)
        required = {
            "Origin": "http://" + self.server.host,
            "Sec-Fetch-Site": "same-origin",
            "X-Preflight": "audit",
            "Content-Type": "application/json",
        }
        if (
            not self.allowed()
            or any(self.headers.get_all(k) != [v] for k, v in required.items())
            or any(k in self.headers for k in ("Cookie", "Transfer-Encoding", "Content-Encoding"))
        ):
            return self.reply(403)
        if not self.server.quota.take(time.monotonic()):
            return self.reply(429)
        length = self.headers.get("Content-Length", "")
        if self.headers.get_all("Content-Length") != [length] or not re.fullmatch(r"[1-9][0-9]{0,8}", length):
            return self.reply(400)
        if int(length) > MAX_BYTES:
            return self.reply(413)
        if not self.server.slot.acquire(blocking=False):
            return self.reply(429)
        try:
            body = self.rfile.read(int(length))
            if len(body) != int(length):
                return self.reply(400)
            status, output = run_worker(body)
        except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
            status, output = 503, b"{}"
        finally:
            self.server.slot.release()
        self.reply(status, output)


class Demo(ThreadingHTTPServer):
    allow_reuse_address = False
    daemon_threads = False

    def process_request(self, request, client_address):
        if not self.connections.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.connections.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.connections.release()

    def __init__(self, dist=DIST):
        import yaml

        self.dist = dist.resolve(strict=True)
        if '<meta name="preflight-mode" content="guest">' not in (self.dist / "index.html").read_text("utf8"):
            raise ValueError("Se requiere la compilación independiente de la demo.")
        config = yaml.safe_load((ROOT / "customHttp.yml").read_bytes())
        self.headers = {x["key"]: x["value"] for x in config["customHeaders"][0]["headers"]}
        policy = self.headers["Content-Security-Policy"]
        directive = "connect-src https://*.amazonaws.com;"
        if policy.count(directive) != 1:
            raise ValueError("Revisar CSP de la demo.")
        self.headers["Content-Security-Policy"] = policy.replace(directive, "connect-src 'self';")
        self.quota = Quota()
        self.slot = threading.Lock()
        self.connections = threading.BoundedSemaphore(12)
        super().__init__(("127.0.0.1", 0), Handler)
        self.host = f"127.0.0.1:{self.server_port}"

    def handle_error(self, request, client_address):
        pass  # No registrar solicitudes interrumpidas.


if __name__ == "__main__":
    if sys.argv[1:] == ["--worker"]:
        from engine import analyze, offline

        sys.addaudithook(offline)
        sys.path.insert(0, str(ROOT / "backend"))
        print(json.dumps(analyze(sys.stdin.buffer.read(MAX_BYTES + 1)), ensure_ascii=False, allow_nan=False))
    else:
        with Demo() as server:
            print("Demo local durante 30 minutos · http://" + server.host, flush=True)
            timer = threading.Timer(1800, server.shutdown)
            timer.daemon = True
            timer.start()
            server.serve_forever()
