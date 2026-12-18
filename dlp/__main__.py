import argparse, getpass, json, os, sys, time
from pathlib import Path
from . import crypto
from .gateway import Gateway

def main():
    p = argparse.ArgumentParser(prog="python -m dlp")
    p.add_argument("--home", default=os.environ.get("DLP_HOME", "dlp-data"))
    p.add_argument("--policy")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("gateway-key", help="print the public key recipients must trust")
    k = sub.add_parser("keygen", help="recipient: create a key pair")
    k.add_argument("email"); k.add_argument("--gateway", required=True)
    r = sub.add_parser("register", help="admin: trust a recipient's .dlppub"); r.add_argument("file")
    s = sub.add_parser("check", help="inspect files for a recipient")
    s.add_argument("files", nargs="+"); s.add_argument("--from", dest="sender", default="cli@acme.example")
    s.add_argument("--to", required=True); s.add_argument("--reason", default=""); s.add_argument("--out", default="secure-message.dlpx")
    d = sub.add_parser("decrypt"); d.add_argument("file"); d.add_argument("--key", required=True)
    sub.add_parser("verify-log")
    w = sub.add_parser("web"); w.add_argument("--port", type=int, default=8080)
    m = sub.add_parser("smtp"); m.add_argument("--port", type=int, default=8025); m.add_argument("--upstream")
    a = p.parse_args()

    if a.cmd == "decrypt":   # recipient side: needs no gateway data
        name, data, header = crypto.decrypt(Path(a.file).read_bytes(), Path(a.key).read_bytes(),
                                            getpass.getpass("Passphrase: "))
        out = Path(Path(name).name)
        with open(out, "xb") as f:
            f.write(data)
        print(f"Verified. From {header['sender']}. Saved {out}")
        return
    if a.cmd == "keygen":
        pw = getpass.getpass("New passphrase (12+ chars): ")
        if pw != getpass.getpass("Repeat: "):
            sys.exit("passphrases differ")
        key, stem = crypto.new_private(), a.email.lower().replace("@", " at ")
        pub = crypto.public_bytes(key.public_key())
        Path(stem + ".dlpkey").write_bytes(crypto.make_keyfile(key, a.email.lower(), crypto.unb64(a.gateway), pw))
        Path(stem + ".dlppub").write_text(json.dumps({"email": a.email.lower(), "public": crypto.b64(pub)}))
        print("Fingerprint:", crypto.fingerprint(pub))
        return

    g = Gateway(a.home, a.policy)
    if a.cmd == "gateway-key":
        print(crypto.b64(g.public_key))
    elif a.cmd == "register":
        rec = json.loads(Path(a.file).read_text()); der = crypto.unb64(rec["public"])
        print(f"{rec['email']}\nFingerprint: {crypto.fingerprint(der)}")
        if input("Confirmed with the owner by phone or in person? [y/N] ").lower() == "y":
            g.register(rec["email"], der); print("Registered.")
    elif a.cmd == "check":
        d = g.process(a.sender, a.to.split(","), [(Path(f).name, Path(f).read_bytes()) for f in a.files], "cli", a.reason)
        print(d.action.upper(), "released" if d.sent else "NOT sent", *d.reasons, sep="\n  ")
        if d.package:
            Path(a.out).write_bytes(d.package); print("Encrypted to", a.out)
        sys.exit(0 if d.sent else 2)
    elif a.cmd == "verify-log":
        ok, msg = g.audit.verify(); print(msg); sys.exit(0 if ok else 1)
    elif a.cmd == "web":
        from .web import create_app
        create_app(g).run("127.0.0.1", a.port)
    elif a.cmd == "smtp":
        from .smtp_gateway import serve
        c = serve(g, port=a.port, upstream=a.upstream)
        print(f"SMTP gateway on 127.0.0.1:{a.port}")
        try:
            while True: time.sleep(3600)
        except KeyboardInterrupt:
            c.stop()

if __name__ == "__main__":
    main()
