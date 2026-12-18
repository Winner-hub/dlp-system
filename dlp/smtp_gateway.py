"""Outbound mail relay: point the mail server's smarthost here.

Only content that was inspected is forwarded: the message is rebuilt, never passed through.
"""
import os, smtplib, time, uuid
from email import message_from_bytes, policy as email_policy
from email.message import EmailMessage
from pathlib import Path

def split(msg):
    """Return (parts to inspect, rebuildable attachments)."""
    parts, keep = [], []
    subject = str(msg.get("Subject", ""))
    parts.append(("subject.txt", subject.encode()))
    for i, part in enumerate(p for p in msg.walk() if not p.is_multipart()):
        data = part.get_payload(decode=True)
        if data is None:
            raise ValueError("unsupported message part")
        name = part.get_filename()
        ctype = part.get_content_type()
        if name is None and ctype in ("text/plain", "text/html"):
            data = part.get_content().encode()
            name = f"body{i}." + ("html" if ctype == "text/html" else "txt")
            keep.append((name, data, ctype, False))
        else:
            name = name or f"attachment{i}.bin"
            keep.append((name, data, ctype, True))
        parts.append((name, data))
    if any(p.get_content_type() == "message/rfc822" for p in msg.walk()):
        parts.append(("forwarded-email.bin", b"\0"))   # nested mail: treat as not inspected
    return parts, keep

class Handler:
    def __init__(self, gateway, deliver):
        self.gateway, self.deliver = gateway, deliver

    async def handle_DATA(self, server, session, envelope):
        try:
            msg = message_from_bytes(envelope.original_content, policy=email_policy.default)
            parts, keep = split(msg)
        except Exception:
            self.gateway.audit.write(event="transmission", channel="smtp", action="block", sent=False,
                                     reasons=["unparseable message"])
            return "550 5.7.1 DLP blocked: message could not be inspected"
        d = self.gateway.process(envelope.mail_from, envelope.rcpt_tos, parts, "smtp",
                                 str(msg.get("X-DLP-Justification", "")))
        why = "; ".join(d.reasons).encode("ascii", "replace").decode()[:300]
        if not d.sent:
            if d.action == "warn":
                return f"550 5.7.1 DLP warning: {why}. To proceed, resend with header X-DLP-Justification"
            return f"550 5.7.1 DLP blocked: {why}"
        out = EmailMessage()
        out["From"], out["To"] = envelope.mail_from, ", ".join(envelope.rcpt_tos)
        if d.package:
            out["Subject"] = "Encrypted message from " + envelope.mail_from
            out.set_content("The attached file is encrypted for you. Open decrypt.html, choose the "
                            "file and your key file, and enter your passphrase.")
            out.add_attachment(d.package, maintype="application", subtype="octet-stream",
                               filename="secure-message.dlpx")
        else:
            out["Subject"] = str(msg.get("Subject", ""))
            bodies = [k for k in keep if not k[3]]
            out.set_content("")
            for i, (_, data, ctype, _a) in enumerate(bodies):
                if i == 0:
                    out.set_content(data.decode(), subtype=ctype.split("/")[1])
                else:
                    out.add_alternative(data.decode(), subtype=ctype.split("/")[1])
            for name, data, ctype, attached in keep:
                if attached:
                    out.add_attachment(data, maintype="application", subtype="octet-stream", filename=name)
        try:
            self.deliver(out, envelope.mail_from, envelope.rcpt_tos)
        except Exception:
            return "451 4.3.0 delivery failed, try again"
        return "250 OK" + (" (encrypted)" if d.package else "")

def make_deliver(home, upstream=None):
    """Forward to an upstream relay (host:port, STARTTLS required), or write to an outbox folder."""
    def deliver(msg, sender, recipients):
        if upstream:
            host, port = upstream.rsplit(":", 1)
            with smtplib.SMTP(host, int(port), timeout=30) as s:
                import ssl
                s.starttls(context=ssl.create_default_context())
                s.send_message(msg, sender, recipients)
        else:
            box = Path(home) / "outbox"; box.mkdir(exist_ok=True)
            (box / f"{int(time.time())}-{uuid.uuid4().hex[:8]}.eml").write_bytes(msg.as_bytes())
    return deliver

def serve(gateway, host="127.0.0.1", port=8025, upstream=None):
    from aiosmtpd.controller import Controller
    c = Controller(Handler(gateway, make_deliver(gateway.home, upstream)), hostname=host, port=port,
                   data_size_limit=25 * 1024 * 1024)
    c.start()
    return c
