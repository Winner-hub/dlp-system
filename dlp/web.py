"""Web send portal and audit view. Prototype: localhost only, no user login."""
import io, secrets, uuid
from pathlib import Path
from flask import Flask, abort, render_template_string, request, send_file

PAGE = """<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>Secure send</title><style>
body{font:15px/1.5 system-ui,sans-serif;max-width:760px;margin:32px auto;padding:0 16px;color:#17202a;background:#fff}
label{display:block;margin:12px 0 4px;font-weight:600}input,textarea{width:100%;box-sizing:border-box;padding:8px;font:inherit}
button{margin-top:16px;padding:10px 20px;font:inherit;cursor:pointer}.r{border-left:6px solid;padding:8px 16px;margin:16px 0;background:#f4f6f8}
.block{border-color:#c0392b}.warn{border-color:#d68910}.log{border-color:#2874a6}.allow{border-color:#1e8449}
table{border-collapse:collapse;width:100%;font-size:13px}td,th{border-bottom:1px solid #ddd;padding:6px;text-align:left;vertical-align:top}
</style><h1>Secure send</h1><p><a href="/">Send</a> · <a href="/audit">Audit log</a> · <a href="/decrypt">Decrypt a file</a></p>
{% if d %}<div class="r {{d.action}}"><h2>{{d.action|upper}} — {{ 'released' if d.sent else 'not sent' }}</h2>
<p>Destination: {{d.destination}}{% if d.package %} · encrypted{% endif %}</p>
<ul>{% for r in d.reasons %}<li>{{r}}</li>{% endfor %}</ul>
{% if d.previews %}<p>Detected (masked): {{d.previews|join(', ')}}</p>{% endif %}
{% if d.action=='warn' and not d.sent %}<p><b>To proceed,</b> give a business reason (10+ characters) below, re-attach any file and send again.</p>{% endif %}
{% if link %}<p><a href="{{link}}">Download the released file</a></p>{% endif %}</div>{% endif %}
{% if audit is not none %}<p>Integrity: <b>{{status}}</b></p><table><tr><th>Time (UTC)<th>Sender<th>To<th>Action<th>Reasons</tr>
{% for e in audit %}<tr><td>{{e.time}}<td>{{e.sender}}<td>{{e.recipients|join(', ') if e.recipients else e.recipient}}
<td>{{e.action or e.event}}<td>{{e.reasons|join('; ') if e.reasons else ''}}{% if e.justification %}<br>Reason given: {{e.justification}}{% endif %}</tr>{% endfor %}</table>
{% else %}<form method=post action="/" enctype=multipart/form-data><input type=hidden name=token value="{{token}}">
<label>From</label><input name=sender type=email required value="{{f.sender or 'ada@acme.example'}}">
<label>To (comma separated)</label><input name=to required value="{{f.to or ''}}">
<label>Message</label><textarea name=message rows=6>{{f.message or ''}}</textarea>
<label>Attachments</label><input type=file name=files multiple>
<label>Business reason (only if warned)</label><input name=justification value="{{f.justification or ''}}">
<button>Check and send</button></form>{% endif %}"""

def create_app(gateway):
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 25 * 1024 * 1024
    token, released = secrets.token_urlsafe(16), {}

    def page(**kw):
        base = dict(d=None, link=None, audit=None, status="", token=token, f={})
        return render_template_string(PAGE, **{**base, **kw})

    @app.before_request
    def local_only():   # stops DNS-rebinding access to the local portal
        if request.host.split(":")[0] not in ("127.0.0.1", "localhost"):
            abort(403)

    @app.get("/")
    def home():
        return page()

    @app.post("/")
    def send():
        f = request.form
        if not secrets.compare_digest(f.get("token", ""), token):
            abort(403)
        parts = [("message.txt", f.get("message", "").encode())] if f.get("message") else []
        parts += [(u.filename, u.read()) for u in request.files.getlist("files") if u.filename]
        if not parts:
            parts = [("message.txt", b"")]
        d = gateway.process(f.get("sender", ""), f.get("to", "").split(","), parts, "web", f.get("justification", ""))
        link = None
        if d.sent:
            key = uuid.uuid4().hex
            if d.package:
                released[key] = ("secure-message.dlpx", d.package)
            elif len(parts) == 1:
                released[key] = (Path(parts[0][0]).name, parts[0][1])
            if key in released:
                link = f"/released/{key}"
        return page(d=d, link=link, f=f)

    @app.get("/released/<key>")
    def download(key):
        if key not in released:
            abort(404)
        name, data = released[key]
        return send_file(io.BytesIO(data), as_attachment=True, download_name=name, mimetype="application/octet-stream")

    @app.get("/audit")
    def audit():
        ok, status = gateway.audit.verify()
        return page(audit=gateway.audit.entries()[::-1][:200], status=status)

    @app.get("/decrypt")
    def decryptor():
        return send_file(Path(__file__).with_name("decrypt.html"))

    return app
