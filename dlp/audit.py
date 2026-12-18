"""Append-only, HMAC-chained audit log. Edits or removals in the middle are detectable."""
import fcntl, hashlib, hmac, json, time
from pathlib import Path

class AuditLog:
    def __init__(self, path, key):
        self.path, self.key = Path(path), key

    def _mac(self, entry):
        body = json.dumps({k: v for k, v in entry.items() if k != "mac"}, sort_keys=True)
        return hmac.new(self.key, body.encode(), hashlib.sha256).hexdigest()

    def entries(self):
        if not self.path.exists():
            return []
        return [json.loads(line) for line in self.path.read_text().splitlines()]

    def write(self, **fields):
        with open(self.path.with_suffix(".lock"), "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            old = self.entries()
            entry = {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                     "prev": old[-1]["mac"] if old else "", **fields}
            entry["mac"] = self._mac(entry)
            with open(self.path, "a") as f:
                f.write(json.dumps(entry) + "\n")

    def verify(self):
        prev = ""
        for i, e in enumerate(self.entries(), 1):
            if e["prev"] != prev or not hmac.compare_digest(e["mac"], self._mac(e)):
                return False, f"chain broken at entry {i}"
            prev = e["mac"]
        return True, "chain intact"
