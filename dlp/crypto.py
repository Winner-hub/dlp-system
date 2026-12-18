"""Envelope encryption. AES-256-GCM content, ECDH P-256 key wrap, ECDSA gateway signature.

Only primitives that browsers support natively, so recipients can decrypt with decrypt.html.
"""
import base64, json, os, time, uuid
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

ITERATIONS = 600_000
b64 = lambda b: base64.b64encode(b).decode()
unb64 = lambda s: base64.b64decode(s, validate=True)

def new_private():
    return ec.generate_private_key(ec.SECP256R1())

def public_bytes(key):
    return key.public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)

def load_public(der):
    return ser.load_der_public_key(der)

def fingerprint(der):
    h = hashes.Hash(hashes.SHA256()); h.update(der)
    hexed = h.finalize().hex()[:32]
    return " ".join(hexed[i:i + 4] for i in range(0, 32, 4))

def _wrap_key(shared, email):
    return HKDF(hashes.SHA256(), 32, salt=b"", info=b"dlp-wrap-v1|" + email.encode()).derive(shared)

def _signed_part(env):
    return (env["header"] + "." + env["ciphertext"]).encode()

def encrypt(data, filename, recipients, sender, signing_key, ttl_days=30):
    """recipients: {email: public key DER}. Returns the .dlpx file as bytes."""
    content_key, eph, iv = AESGCM.generate_key(256), new_private(), os.urandom(12)
    slots = []
    for email, der in sorted(recipients.items()):
        kek, n = _wrap_key(eph.exchange(ec.ECDH(), load_public(der)), email), os.urandom(12)
        slots.append({"email": email, "iv": b64(n), "key": b64(AESGCM(kek).encrypt(n, content_key, email.encode()))})
    now = int(time.time())
    header = json.dumps({"v": 1, "id": str(uuid.uuid4()), "sender": sender, "created": now,
                         "expires": now + ttl_days * 86400, "epk": b64(public_bytes(eph.public_key())),
                         "iv": b64(iv), "recipients": slots}).encode()
    meta = json.dumps({"filename": filename}).encode()   # the name stays inside the ciphertext
    plain = len(meta).to_bytes(4, "big") + meta + data
    env = {"header": b64(header), "ciphertext": b64(AESGCM(content_key).encrypt(iv, plain, header))}
    r, s = decode_dss_signature(signing_key.sign(_signed_part(env), ec.ECDSA(hashes.SHA256())))
    env["signature"] = b64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))
    return json.dumps(env).encode()

def make_keyfile(private, email, gateway_public_der, passphrase):
    """The private key and the trusted gateway key, locked with the passphrase."""
    if len(passphrase) < 12:
        raise ValueError("passphrase must be at least 12 characters")
    salt, iv = os.urandom(16), os.urandom(12)
    kek = PBKDF2HMAC(hashes.SHA256(), 32, salt, ITERATIONS).derive(passphrase.encode())
    secret = json.dumps({"private": b64(private.private_bytes(ser.Encoding.DER, ser.PrivateFormat.PKCS8,
                                                              ser.NoEncryption())),
                         "gateway": b64(gateway_public_der)}).encode()
    return json.dumps({"v": 1, "email": email, "salt": b64(salt), "iterations": ITERATIONS,
                       "iv": b64(iv), "data": b64(AESGCM(kek).encrypt(iv, secret, email.encode()))}).encode()

def decrypt(envelope, keyfile, passphrase):
    """Returns (filename, data, header). Raises ValueError with a plain-language reason."""
    env, kf = json.loads(envelope), json.loads(keyfile)
    email = kf["email"]
    kek = PBKDF2HMAC(hashes.SHA256(), 32, unb64(kf["salt"]), kf["iterations"]).derive(passphrase.encode())
    try:
        secret = json.loads(AESGCM(kek).decrypt(unb64(kf["iv"]), unb64(kf["data"]), email.encode()))
    except Exception:
        raise ValueError("wrong passphrase or damaged key file") from None
    try:
        sig = unb64(env["signature"])
        der_sig = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
        load_public(unb64(secret["gateway"])).verify(der_sig, _signed_part(env), ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, KeyError, ValueError):
        raise ValueError("signature check failed: altered, or not from your organisation's gateway") from None
    raw_header = unb64(env["header"])
    header = json.loads(raw_header)
    if header["expires"] < time.time():
        raise ValueError("this file has expired; ask the sender to send it again")
    slot = next((s for s in header["recipients"] if s["email"] == email), None)
    if not slot:
        raise ValueError("this file was not encrypted for you")
    private = ser.load_der_private_key(unb64(secret["private"]), None)
    shared = private.exchange(ec.ECDH(), load_public(unb64(header["epk"])))
    content_key = AESGCM(_wrap_key(shared, email)).decrypt(unb64(slot["iv"]), unb64(slot["key"]), email.encode())
    plain = AESGCM(content_key).decrypt(unb64(header["iv"]), unb64(env["ciphertext"]), raw_header)
    n = int.from_bytes(plain[:4], "big")
    return json.loads(plain[4:4 + n])["filename"], plain[4 + n:], header
