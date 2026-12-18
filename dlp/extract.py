"""Turn a file into text segments. Anything that cannot be fully read is reported, not ignored."""
import csv, html, io, logging, re, zipfile

MAX_BYTES = 25 * 1024 * 1024
MAX_DEPTH = 3
MAX_MEMBERS = 2000
IMAGE_MAGIC = (b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"BM", b"II*\x00", b"MM\x00*",
               b"\x01\x00\x00\x00", b"\xd7\xcd\xc6\x9a")
logging.getLogger("pypdf").setLevel(logging.ERROR)

class Result:
    def __init__(self):
        self.segments, self.unreadable = [], []
        self.budget = MAX_BYTES * 2   # total expanded bytes, against zip bombs

def extract(name, data):
    r = Result()
    r.segments.append(name)   # file names leak data too
    _walk(name, data, r, 0)
    return r

def _walk(name, data, r, depth):
    try:
        r.budget -= len(data)
        if len(data) > MAX_BYTES or r.budget < 0:
            r.unreadable.append(f"{name}: too large to inspect")
        elif data[:5] == b"%PDF-":
            _pdf(name, data, r, depth)
        elif data[:4] == b"PK\x03\x04":
            _zip(name, data, r, depth)
        else:
            _text(name, data, r)
    except Exception as exc:   # fail closed: a parser error means "not inspected"
        r.unreadable.append(f"{name}: could not be parsed ({type(exc).__name__})")

def _text(name, data, r):
    enc = "utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
    try:
        text = data.decode(enc)
    except UnicodeDecodeError:
        r.unreadable.append(f"{name}: binary or unsupported format")
        return
    if sum(c < " " and c not in "\r\n\t\f" for c in text) > len(text) * 0.01:
        r.unreadable.append(f"{name}: binary or unsupported format")
        return
    r.segments.append(text)
    if re.search(r"<[a-zA-Z/!]", text):   # HTML/XML: also scan with tags removed
        r.segments.append(html.unescape(re.sub(r"<[^>]*>", "", text)))

def _zip(name, data, r, depth):
    if depth >= MAX_DEPTH:
        r.unreadable.append(f"{name}: archive nested too deeply")
        return
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        infos = z.infolist()
        if len(infos) > MAX_MEMBERS:
            r.unreadable.append(f"{name}: too many files in archive")
            return
        office = any(i.filename == "[Content_Types].xml" for i in infos)
        if z.comment:
            _text(f"{name} comment", z.comment, r)
        for info in infos:
            if info.is_dir():
                continue
            if info.flag_bits & 1:
                r.unreadable.append(f"{name}: password-protected entry")
                continue
            if info.file_size > min(MAX_BYTES, r.budget):
                r.unreadable.append(f"{name}: expands beyond the size limit")
                continue
            r.segments.append(info.filename)
            member = z.read(info)
            lower = info.filename.lower()
            if office and lower.endswith((".xml", ".rels", ".vml")):
                r.budget -= len(member)
                xml = member.decode("utf-8", "replace")
                xml = re.sub(r"</(?:w:p|a:p|si|row|c|Relationship)>|<(?:w:br|w:tab)/>", "\n", xml)
                r.segments.append(html.unescape(re.sub(r"<[^>]*>", "", xml)))
                # sheet names, alt text, link targets and tooltips live in attributes
                r.segments.append("\n".join(map(html.unescape, re.findall(
                    r'\b(?:name|descr|title|tooltip|Target)="([^"]*)"', member.decode("utf-8", "replace")))))
            elif office and member.startswith(IMAGE_MAGIC) and ("/media/" in lower or "thumbnail" in lower):
                continue   # pictures in Office files are not OCR'd (documented limitation)
            elif office and re.search(r"/printersettings/[^/]+\.bin$", lower):
                r.segments += [member.decode("latin-1"), member.decode("utf-16-le", "replace")]
            else:
                _walk(info.filename, member, r, depth + 1)
        if office and any(i.filename.startswith("xl/") for i in infos):
            _xlsx_rows(data, r)

def _xlsx_rows(data, r):
    """Rebuild sheets as rows so that column headers give numbers their meaning."""
    import openpyxl
    wb = openpyxl.load_workbook(io.BytesIO(data), read_only=True, data_only=True)
    for ws in wb.worksheets:
        out = io.StringIO()
        writer = csv.writer(out, lineterminator="\n")
        for row in ws.iter_rows(values_only=True):
            writer.writerow("" if v is None else int(v) if isinstance(v, float) and v.is_integer() else v
                            for v in row)
        r.segments.append(out.getvalue())

def _pdf(name, data, r, depth):
    from pypdf import PdfReader
    pdf = PdfReader(io.BytesIO(data))
    if pdf.is_encrypted:
        r.unreadable.append(f"{name}: password-protected PDF")
        return
    for page in pdf.pages:
        text = page.extract_text() or ""
        r.segments.append(text)
        if not text.strip() and len(page.images):
            r.unreadable.append(f"{name}: image-only page (no OCR)")
        for ref in page.get("/Annots") or []:
            note = ref.get_object()
            r.segments.append(str(note.get("/Contents", "")))
            if "/A" in note:
                r.segments.append(str(note["/A"].get_object().get("/URI", "")))
    r.segments.extend(str(v) for v in (pdf.metadata or {}).values())
    for fname, blobs in pdf.attachments.items():
        for blob in blobs:
            _walk(fname, blob, r, depth + 1)
