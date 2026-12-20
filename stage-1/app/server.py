"""Exposure service: HTTP front end. Entry point: python -m app.server (reads PORT, DATA_DIR)."""
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.service import Service

MAX_BODY = 256 * 1024 * 1024


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    service = None
    lock = threading.Lock()

    def log_message(self, *args):
        pass

    def _serve(self):
        raw = b""
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = -1
        if n < 0 or n > MAX_BODY:
            self.close_connection = True
            return self._send(422 if n < 0 else 413,
                              {"error": {"code": "validation_failed", "message": "bad body length"}})
        if n:
            raw = self.rfile.read(n)
        try:
            with self.lock:
                status, payload = self.service.handle(
                    self.command, self.path, self.headers.get("Authorization"),
                    self.headers.get("Idempotency-Key"), raw)
                body = self._encode(payload)       # serialise while the state cannot change
        except Exception as e:  # noqa: BLE001 - never leak a traceback to the caller
            sys.stderr.write("internal error: %r\n" % (e,))
            status, payload = 500, {"error": {"code": "internal_error", "message": "internal error"}}
            body = self._encode(payload)
        self._send(status, payload, body)

    @staticmethod
    def _encode(payload):
        return b"" if payload is None else json.dumps(payload, separators=(",", ":")).encode("utf-8")

    def _send(self, status, payload, body=None):
        if body is None:
            body = self._encode(payload)
        self.send_response(status)
        if payload is not None:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = _serve


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 256
    allow_reuse_address = True


def data_dir():
    d = os.environ.get("DATA_DIR") or "/data"
    try:
        os.makedirs(d, exist_ok=True)
        probe = os.path.join(d, ".probe")
        with open(probe, "w") as fh:
            fh.write("x")
        os.remove(probe)
        return d
    except OSError:
        return os.path.abspath("data")


def main():
    port = int(os.environ.get("PORT") or "8080")
    Handler.service = Service(data_dir())
    httpd = Server(("0.0.0.0", port), Handler)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
