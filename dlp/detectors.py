"""Find sensitive values in text. Findings carry a masked preview, never the raw value."""
import hashlib, re, unicodedata
from dataclasses import dataclass

@dataclass(frozen=True)
class Finding:
    label: str
    digest: str   # used only to count unique values
    preview: str

def _luhn(d):
    total = 0
    for i, c in enumerate(reversed(d)):
        n = int(c) * (2 if i % 2 else 1)
        total += n - 9 if n > 9 else n
    return total % 10 == 0

def _iban(s):
    s = s.replace(" ", "").upper()
    if not 15 <= len(s) <= 34:
        return False
    return int("".join(str(int(c, 36)) for c in s[4:] + s[:4])) % 97 == 1

def _mask(label, value):
    if label in ("private_key", "cloud_key", "api_token", "password"):
        return "[hidden]"
    if label.startswith("marker_"):
        return value.upper()
    if label == "email":
        name, _, domain = value.partition("@")
        return f"{name[:1]}***@{domain}"
    d = re.sub(r"[\s-]", "", value)
    return "*" * max(len(d) - 4, 4) + d[-4:]

PATTERNS = {
    "private_key": r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----",
    "cloud_key":   r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
    "api_token":   r"\b(?:ghp_[A-Za-z0-9]{36}|sk_live_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35})",
    "password":    r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key)\b\s*[:=]\s*[\"']?(?P<v>[^\s\"',;]{6,})",
    "email":       r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,}\b",
    "phone_ng":    r"(?<![\w+])(?:\+?234[\s-]?|0)[789][01]\d[\s-]?\d{3}[\s-]?\d{4}(?!\d)",
    "us_ssn":      r"(?<![\d-])(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![\d-])",
    "marker_restricted":   r"(?i)\b(?:strictly confidential|top secret)\b|(?-i:\bRESTRICTED\b)",
    "marker_confidential": r"(?i)(?<!strictly )\bconfidential\b",
}
COMPILED = {k: re.compile(v) for k, v in PATTERNS.items()}
CARD = re.compile(r"(?<![\w.])\d(?:[ -]?\d){12,18}(?![\w.])")
IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b")

# Numbers that are only meaningful with context: (label, number regex, keyword regex)
CONTEXTUAL = [
    ("bvn", re.compile(r"(?<!\d)\d{11}(?!\d)"), re.compile(r"(?i)(?<![a-z])(?:bvn|bank verification)")),
    ("nin", re.compile(r"(?<!\d)\d{11}(?!\d)"), re.compile(r"(?i)(?<![a-z])(?:nin(?![a-z])|national id)")),
    ("bank_account", re.compile(r"(?<!\d)\d{10}(?!\d)"),
     re.compile(r"(?i)(?<![a-z])(?:account|acct|a/c|nuban)")),
]

def normalise(text):
    text = unicodedata.normalize("NFKC", text)
    return "".join(c for c in text if unicodedata.category(c) != "Cf")  # zero-width tricks

def scan(text):
    text = normalise(text)
    found = {}

    def add(label, value):
        key = re.sub(r"[\s-]", "", value).lower()
        digest = hashlib.sha256(key.encode()).hexdigest()
        found[(label, digest)] = Finding(label, digest, _mask(label, value))

    for label, rx in COMPILED.items():
        for m in rx.finditer(text):
            add(label, m.group("v") if "v" in rx.groupindex else m.group())
    for m in CARD.finditer(text):
        d = re.sub(r"[ -]", "", m.group())
        if 13 <= len(d) <= 19 and d[0] in "23456" and len(set(d)) > 1 and _luhn(d):
            add("payment_card", d)
    for m in IBAN.finditer(text):
        if _iban(m.group()):
            add("iban", m.group())
    # A keyword counts if it is just before the number, or in a table's header row.
    header = text.split("\n", 1)[0]
    tabular = any(sep in header for sep in (",", "\t", "|", ";"))
    for label, number, keyword in CONTEXTUAL:
        in_header = tabular and keyword.search(header)
        for m in number.finditer(text):
            if in_header or keyword.search(text[max(0, m.start() - 60):m.start()]):
                add(label, m.group())
    return list(found.values())
