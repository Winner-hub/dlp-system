"""The single enforcement point every channel goes through."""
import io, json, os, re, zipfile
from dataclasses import dataclass, field
from pathlib import Path
from . import crypto, detectors
from .audit import AuditLog
from .extract import extract
from .policy import Policy

@dataclass
class Decision:
    action: str                  # allow | log | warn | block
    sent: bool                   # may it leave?
    destination: str
    reasons: list
    previews: list = field(default_factory=list)
    package: bytes = None        # encrypted .dlpx, when encryption applies

def redact(text):
    """Keep sensitive values out of the audit log itself."""
    return "[redacted]" if detectors.scan(text) else text[:200]

class Gateway:
    def __init__(self, home, policy=None):
        self.home = Path(home)
        self.policy = Policy(policy)
        if not (self.home / "gateway.key").exists():
            self._initialise()
        from cryptography.hazmat.primitives import serialization as ser
        self.signing_key = ser.load_pem_private_key((self.home / "gateway.key").read_bytes(), None)
        self.audit = AuditLog(self.home / "audit.jsonl", (self.home / "audit.key").read_bytes())

    def _initialise(self):
        from cryptography.hazmat.primitives import serialization as ser
        self.home.mkdir(parents=True, exist_ok=True)
        pem = crypto.new_private().private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption())
        for name, data in (("gateway.key", pem), ("audit.key", os.urandom(32))):
            fd = os.open(self.home / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.write(fd, data); os.close(fd)

    @property
    def public_key(self):
        return crypto.public_bytes(self.signing_key.public_key())

    # recipient directory
    def directory(self):
        path = self.home / "directory.json"
        return json.loads(path.read_text()) if path.exists() else {}

    def register(self, email, public_der):
        crypto.load_public(public_der)   # reject junk
        entries = self.directory()
        entries[email.lower()] = crypto.b64(public_der)
        (self.home / "directory.json").write_text(json.dumps(entries, indent=2))
        self.audit.write(event="register", recipient=email.lower(), fingerprint=crypto.fingerprint(public_der))

    def process(self, sender, recipients, parts, channel="web", justification=""):
        """parts: list of (filename, bytes). Nothing leaves unless Decision.sent is True."""
        recipients = [r.strip().lower() for r in recipients if r.strip()]
        try:
            d = self._evaluate(sender, recipients, parts, justification.strip())
        except Exception as exc:   # fail closed
            d = Decision("block", False, "unknown", [f"inspection failed ({type(exc).__name__})"])
        self.audit.write(event="transmission", channel=channel, sender=redact(sender),
                         recipients=[redact(r) if not re.fullmatch(r"[^@\s]+@[^@\s]+", r) else r
                                     for r in recipients],
                         files=[redact(n) for n, _ in parts], destination=d.destination,
                         action=d.action, sent=d.sent, encrypted=d.package is not None,
                         reasons=[redact(r) if r.startswith("not inspected") else r for r in d.reasons],
                         justification=redact(justification) if justification else "")
        return d

    def _evaluate(self, sender, recipients, parts, justification):
        if not recipients:
            return Decision("block", False, "unknown", ["no recipient"])
        findings, unreadable = {}, []
        for name, data in parts:
            result = extract(name, data)
            unreadable += result.unreadable
            for segment in result.segments:
                for f in detectors.scan(segment):
                    findings[(f.label, f.digest)] = f
        action, dest, reasons, severity = self.policy.decide(findings.values(), unreadable, recipients)
        previews = sorted({f"{f.label}: {f.preview}" for f in findings.values()})[:20]
        d = Decision(action, False, dest, reasons, previews)
        if action == "block" or (action == "warn" and len(justification) < 10):
            return d
        if severity >= self.policy.cfg["encrypt_min_severity"]:
            directory = self.directory()
            missing = [r for r in recipients if r not in directory]
            if missing:
                d.action = "block"
                d.reasons.append("encryption required but no public key for: " + ", ".join(missing))
                return d
            name, data = parts[0]
            if len(parts) > 1:
                buf = io.BytesIO()
                with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
                    for i, (n, blob) in enumerate(parts):
                        z.writestr(f"{i:02d}-{Path(n).name}", blob)
                name, data = "message.zip", buf.getvalue()
            keys = {r: crypto.unb64(directory[r]) for r in recipients}
            d.package = crypto.encrypt(data, Path(name).name, keys, sender, self.signing_key)
        d.sent = True
        return d
