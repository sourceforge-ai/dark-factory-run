"""Minimal stdlib Chrome DevTools Protocol driver (headless Chromium/Edge), for browser-level tests."""
import base64
import http.client
import json
import os
import shutil
import socket
import struct
import subprocess
import tempfile
import time

CANDIDATES = [
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    "/usr/bin/chromium", "/usr/bin/chromium-browser", "/usr/bin/google-chrome", "/usr/bin/microsoft-edge",
]


def find_browser():
    for name in ("chromium", "chromium-browser", "google-chrome", "microsoft-edge", "msedge", "chrome"):
        p = shutil.which(name)
        if p:
            return p
    for p in CANDIDATES:
        if os.path.exists(p):
            return p
    return None


class WebSocket:
    def __init__(self, host, port, path, timeout=20):
        self.s = socket.create_connection((host, port), timeout=timeout)
        key = base64.b64encode(os.urandom(16)).decode()
        self.s.sendall(("GET %s HTTP/1.1\r\nHost: %s:%d\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                        "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n" % (path, host, port, key)).encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.s.recv(4096)
            if not chunk:
                raise RuntimeError("websocket handshake failed")
            buf += chunk
        head, self.rest = buf.split(b"\r\n\r\n", 1)
        if b" 101 " not in head.split(b"\r\n")[0]:
            raise RuntimeError("websocket handshake refused: %r" % head[:80])

    def _read(self, n):
        while len(self.rest) < n:
            chunk = self.s.recv(65536)
            if not chunk:
                raise ConnectionError("closed")
            self.rest += chunk
        out, self.rest = self.rest[:n], self.rest[n:]
        return out

    def send(self, text):
        data = text.encode()
        n = len(data)
        head = b"\x81"
        if n < 126:
            head += bytes([0x80 | n])
        elif n < 65536:
            head += bytes([0x80 | 126]) + struct.pack(">H", n)
        else:
            head += bytes([0x80 | 127]) + struct.pack(">Q", n)
        mask = os.urandom(4)
        self.s.sendall(head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def recv(self, timeout=None):
        """Next text message, or None on timeout."""
        self.s.settimeout(timeout)
        payload = b""
        try:
            while True:
                b0, b1 = self._read(2)
                op, n = b0 & 0x0F, b1 & 0x7F
                if n == 126:
                    n = struct.unpack(">H", self._read(2))[0]
                elif n == 127:
                    n = struct.unpack(">Q", self._read(8))[0]
                data = self._read(n)
                if op == 9:
                    continue
                if op == 8:
                    raise ConnectionError("closed")
                payload += data
                if b0 & 0x80:
                    return payload.decode()
        except socket.timeout:
            return None


class Browser:
    def __init__(self):
        self.exe = find_browser()
        self.proc = None
        self.dir = None
        self.ws = None
        self.next_id = 0
        self.events = []

    def start(self):
        self.dir = tempfile.mkdtemp(prefix="cdp-")
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        self.port = s.getsockname()[1]
        s.close()
        self.proc = subprocess.Popen(
            [self.exe, "--headless=new", "--remote-debugging-port=%d" % self.port, "--user-data-dir=" + self.dir,
             "--no-first-run", "--no-default-browser-check", "--disable-gpu", "--disable-extensions", "about:blank"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        end = time.time() + 30
        target = None
        while time.time() < end and target is None:
            try:
                c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=2)
                c.request("GET", "/json/list")
                pages = [t for t in json.loads(c.getresponse().read()) if t.get("type") == "page"]
                c.close()
                if pages:
                    target = pages[0]
            except (OSError, ValueError):
                time.sleep(0.2)
        if target is None:
            self.stop()
            raise RuntimeError("browser did not start")
        path = "/devtools/page/" + target["id"]
        self.ws = WebSocket("127.0.0.1", self.port, path)
        self.call("Page.enable")
        self.call("Runtime.enable")
        self.call("Network.enable")
        return self

    def call(self, method, **params):
        self.next_id += 1
        mid = self.next_id
        self.ws.send(json.dumps({"id": mid, "method": method, "params": params}))
        end = time.time() + 30
        while time.time() < end:
            raw = self.ws.recv(1)
            if raw is None:
                continue
            msg = json.loads(raw)
            if msg.get("id") == mid:
                if "error" in msg:
                    raise RuntimeError("%s: %s" % (method, msg["error"]))
                return msg.get("result", {})
            if "method" in msg:
                self.events.append(msg)
        raise TimeoutError(method)

    def pump(self, seconds=0.05):
        raw = self.ws.recv(seconds)
        if raw:
            msg = json.loads(raw)
            if "method" in msg:
                self.events.append(msg)

    def goto(self, url):
        self.call("Page.navigate", url=url)
        self.wait("document.readyState === 'complete'", 20)

    def ev(self, expr):
        r = self.call("Runtime.evaluate", expression=expr, returnByValue=True, awaitPromise=True)
        if "exceptionDetails" in r:
            raise RuntimeError("js error: %s" % json.dumps(r["exceptionDetails"])[:300])
        return r["result"].get("value")

    def wait(self, expr, timeout=10):
        end = time.time() + timeout
        last = None
        while time.time() < end:
            try:
                last = self.ev("!!(%s)" % expr)
            except RuntimeError:
                last = None
            if last:
                return True
            self.pump(0.1)
        return False

    def request_urls(self):
        return [e["params"]["request"]["url"] for e in self.events if e["method"] == "Network.requestWillBeSent"]

    def stop(self):
        try:
            if self.ws:
                self.ws.s.close()
        except OSError:
            pass
        if self.proc and self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(10)
        if self.dir:
            shutil.rmtree(self.dir, ignore_errors=True)
