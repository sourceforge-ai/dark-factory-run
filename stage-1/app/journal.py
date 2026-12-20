"""Append-only journal: one JSON object per line, fsync before the caller answers."""
import json
import os

NAME = "journal.log"


def _fsync_dir(path):
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


class Journal:
    def __init__(self, directory):
        self.dir = directory
        os.makedirs(directory, exist_ok=True)
        self.path = os.path.join(directory, NAME)
        self.fd = None

    def load(self, accept):
        """Return the records of the valid prefix. A line is valid when it ends in a newline, is
        a JSON object and accept(record) is true. The first invalid line and all after it (a torn
        tail from a crash) are cut off the file so later appends start on a clean line."""
        records = []
        good = 0
        try:
            with open(self.path, "rb") as fh:
                data = fh.read()
        except FileNotFoundError:
            data = b""
        pos = 0
        while pos < len(data):
            nl = data.find(b"\n", pos)
            if nl < 0:
                break
            try:
                rec = json.loads(data[pos:nl].decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                break
            if not isinstance(rec, dict) or not accept(rec):
                break
            records.append(rec)
            pos = nl + 1
            good = pos
        if good != len(data):
            with open(self.path, "ab" if data else "wb") as fh:
                fh.truncate(good)
                fh.flush()
                os.fsync(fh.fileno())
        self._open()
        return records

    def _open(self):
        if self.fd is not None:
            os.close(self.fd)
        self.fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o644)

    @staticmethod
    def _line(rec):
        return (json.dumps(rec, separators=(",", ":")) + "\n").encode("ascii")

    def append(self, rec):
        data = self._line(rec)
        view = memoryview(data)
        while view:
            n = os.write(self.fd, view)
            view = view[n:]
        os.fsync(self.fd)

    def replace_with(self, rec):
        """Atomically make the journal consist of exactly this one record."""
        tmp = self.path + ".tmp"
        with open(tmp, "wb") as fh:
            fh.write(self._line(rec))
            fh.flush()
            os.fsync(fh.fileno())
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None
        os.replace(tmp, self.path)
        _fsync_dir(self.dir)
        self._open()
