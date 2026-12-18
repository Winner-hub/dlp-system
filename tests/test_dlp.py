import io, json, smtplib, socket, zipfile
from email import message_from_bytes, policy as ep
from email.message import EmailMessage
import openpyxl, pytest
from dlp import crypto, detectors
from dlp.gateway import Gateway
from dlp.smtp_gateway import serve

CARD = "4111 1111 1111 1111"          # public test number
PASS = "correct horse battery"

@pytest.fixture
def env(tmp_path):
    g = Gateway(tmp_path)
    keys = {}
    for who in ("bola@acme.example", "eve@auditor.example", "x@other.example"):
        key = crypto.new_private()
        g.register(who, crypto.public_bytes(key.public_key()))
        keys[who] = crypto.make_keyfile(key, who, g.public_key, PASS)
    return g, keys

def send(g, to, text, **kw):
    return g.process("ada@acme.example", [to], [("m.txt", text.encode())], **kw)

def labels(text):
    return {f.label for f in detectors.scan(text)}

def test_detectors():
    assert "payment_card" in labels(CARD)
    assert "payment_card" not in labels("4111 1111 1111 1112")
    assert "bvn" in labels("BVN: 22123456789") and "bvn" not in labels("order 22123456789")
    assert "bank_account" in labels("name,account number\nAda,0123456789")
    assert "private_key" in labels("-----BEGIN RSA PRIVATE KEY-----")
    assert "iban" in labels("GB82 WEST 1234 5698 7654 32")
    assert "payment_card" in labels("4111\u200b111111111111")

def test_clean_mail_is_plain(env):
    d = send(env[0], "x@other.example", "Lunch at noon?")
    assert (d.action, d.sent, d.package) == ("allow", True, None)

def test_block_warn_log(env):
    g = env[0]
    assert send(g, "x@other.example", CARD).action == "block"
    w = send(g, "eve@auditor.example", CARD)
    assert (w.action, w.sent) == ("warn", False)
    ok = send(g, "eve@auditor.example", CARD, justification="Quarterly audit sample")
    assert ok.sent and ok.package and CARD.encode() not in ok.package
    lg = send(g, "bola@acme.example", "BVN 22123456789")
    assert lg.action == "log" and lg.sent and lg.package

def test_justification_cannot_override_block(env):
    assert not send(env[0], "x@other.example", CARD, justification="please let me send it").sent

def test_strictest_recipient_wins_and_lookalikes(env):
    g = env[0]
    d = g.process("a@acme.example", ["bola@acme.example", "x@other.example"], [("m", CARD.encode())])
    assert d.action == "block"
    assert g.policy.classify("a@acme.example.evil.com") == "external"

def test_bulk_blocks(env):
    rows = "name,account\n" + "\n".join(f"n{i},{1000000000 + i}" for i in range(12))
    assert send(env[0], "x@other.example", rows).action == "block"

def test_no_key_means_no_send(env):
    d = send(env[0], "nokey@acme.example", "BVN 22123456789")
    assert d.action == "block" and not d.sent

def test_unreadable_fails_closed(env):
    g = env[0]
    for name, data in [("a.bin", bytes(range(256))), ("a.zip", b"PK\x03\x04junk"), ("a.pdf", b"%PDF-junk")]:
        assert g.process("a@acme.example", ["x@other.example"], [(name, data)]).action == "block", name

def test_office_and_zip(env):
    wb = openpyxl.Workbook()
    wb.active.append(["customer", "BVN"]); wb.active.append(["Ada", 22123456789])
    x = io.BytesIO(); wb.save(x)
    z = io.BytesIO()
    with zipfile.ZipFile(z, "w") as f:
        f.writestr("inner.xlsx", x.getvalue())
    d = env[0].process("a@acme.example", ["x@other.example"], [("data.zip", z.getvalue())])
    assert d.action == "block" and any("bvn" in r for r in d.reasons)

def test_decrypt_and_tamper(env):
    g, keys = env
    d = send(g, "bola@acme.example", "BVN 22123456789")
    name, data, _ = crypto.decrypt(d.package, keys["bola@acme.example"], PASS)
    assert (name, data) == ("m.txt", b"BVN 22123456789")
    with pytest.raises(ValueError, match="passphrase"):
        crypto.decrypt(d.package, keys["bola@acme.example"], "wrong passphrase")
    with pytest.raises(ValueError, match="not encrypted for you"):
        crypto.decrypt(d.package, keys["x@other.example"], PASS)
    bad = json.loads(d.package)
    bad["ciphertext"] = ("A" if bad["ciphertext"][0] != "A" else "B") + bad["ciphertext"][1:]
    with pytest.raises(ValueError, match="signature"):
        crypto.decrypt(json.dumps(bad), keys["bola@acme.example"], PASS)

def test_audit_has_no_secrets_and_detects_edits(env):
    g = env[0]
    send(g, "x@other.example", CARD, justification=f"card is {CARD}")
    log = g.audit.path.read_text()
    assert "4111111111111111" not in log and CARD not in log
    assert g.audit.verify()[0]
    g.audit.path.write_text(log.replace('"action": "block"', '"action": "allow"'))
    assert not g.audit.verify()[0]

def test_smtp_end_to_end(env):
    g, keys = env
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]
    c = serve(g, port=port)
    try:
        def mail(to, subject, body, reason=None):
            m = EmailMessage()
            m["From"], m["To"], m["Subject"] = "ada@acme.example", to, subject
            if reason: m["X-DLP-Justification"] = reason
            m.set_content(body)
            with smtplib.SMTP("127.0.0.1", port) as s:
                s.send_message(m)
        with pytest.raises(smtplib.SMTPDataError, match="blocked"):
            mail("x@other.example", "hi", CARD)
        with pytest.raises(smtplib.SMTPDataError, match="blocked"):
            mail("x@other.example", CARD, "see subject")
        with pytest.raises(smtplib.SMTPDataError, match="warning"):
            mail("eve@auditor.example", "sample", CARD)
        mail("eve@auditor.example", "sample", CARD, "Quarterly audit sample")
    finally:
        c.stop()
    [sent] = (g.home / "outbox").iterdir()
    out = message_from_bytes(sent.read_bytes(), policy=ep.default)
    assert b"4111" not in sent.read_bytes()
    pkg = next(out.iter_attachments()).get_content()
    name, data, _ = crypto.decrypt(pkg, keys["eve@auditor.example"], PASS)
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        assert any(CARD.encode() in z.read(n) for n in z.namelist())

def test_word_split_runs_and_hiding_places(env):
    import docx
    doc = docx.Document()
    p = doc.add_paragraph()
    for chunk in ("4111 1111 ", "1111 ", "1111"):
        p.add_run(chunk)
    buf = io.BytesIO(); doc.save(buf)
    g = env[0]
    def check(data):
        return g.process("a@acme.example", ["x@other.example"], [("r.docx", data)])
    assert any("payment_card" in r for r in check(buf.getvalue()).reasons)
    clean = io.BytesIO(); docx.Document().save(clean)
    assert check(clean.getvalue()).action == "allow"          # ordinary Word files pass
    with zipfile.ZipFile(clean, "a") as z:                    # text hidden in the picture folder
        z.writestr("word/media/notes.txt", CARD)
    assert check(clean.getvalue()).action == "block"
    wb = openpyxl.Workbook(); wb.active.title = "4111111111111111"
    x = io.BytesIO(); wb.save(x)
    assert check(x.getvalue()).action == "block"              # card number used as a sheet name
