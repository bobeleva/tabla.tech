"""The text a file holds, piece by piece, each with the address it stands at, and whether a quotation stands there.

A piece is a page of a PDF, a slide, a message of a mailbox, an entry of a calendar, or the whole of any other file. Where a page or a
picture holds no text of its own, it is read by tesseract, if that is installed, and says so (`how: ocr`): what
OCR read is a place to look at, and a person still looks at the page. On a Mac the system's own Vision reads as well,
through `mac_read.swift`, compiled once, and where both are there both read: each finds words the other misses. The
text of a PDF comes from pdftotext; on a Mac without it, from the system's PDFKit.

What was read is kept beside the case, in `texts/`, under the sha256 of the file, so a file is read once. The
folder holds nothing that cannot be made again, and may be deleted; it is as closed as the files themselves.
"""

import collections
import difflib
import email
import email.policy
import email.utils
import hashlib
import html
import json
import mailbox
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unicodedata
import zipfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from say import LANGUAGES

IMAGES = (".png", ".jpg", ".jpeg", ".tif", ".tiff", ".webp", ".bmp", ".gif", ".heic")
PLAIN = (".txt", ".md", ".csv", ".log", ".yaml", ".yml", ".json", ".xml", ".ics", ".html", ".htm")
MANY = 25  # letters on a page below which the page is read as a picture; a Chinese character counts for two
DIGITS = {zero + n: str(n) for zero in (0x0660, 0x06F0) for n in range(10)}  # as Arabic and Persian write them
ALIKE = {  # what OCR takes for one another, small or capital: l, I and 1, O and 0, and the twins in other alphabets
    "l": "i 1 ı", "i": "1 ı", "1": "ı", "o": "0",
    "α": "a а", "β": "b в", "γ": "y у г", "ε": "e е", "ζ": "z", "η": "h n н п", "ι": "l i 1 ı", "κ": "k к", "μ": "m u м", "ν": "v n",
    "ο": "o о 0", "π": "n п", "ρ": "p р", "τ": "t т", "υ": "u y v у", "φ": "ф", "χ": "x х", "ω": "w",
    "а": "a", "в": "b", "г": "r", "е": "e", "з": "3 z", "и": "u", "к": "k", "м": "m", "н": "h", "о": "o 0", "п": "n", "р": "p",
    "с": "c", "т": "t", "у": "y", "х": "x", "ь": "b",
}
TWINS = {ch: "".join(sorted({ch, *ALIKE.get(ch, "").split(), *(k for k, v in ALIKE.items() if ch in v.split())})) for ch in {*ALIKE, *"".join(ALIKE.values()).replace(" ", "")}}
TWINS.update({"0": "0o", "1": "1ilı", "3": "3"})  # a number quoted is not found in the letters of another alphabet
COMPILING = threading.Lock()
HAN = re.compile(r"[\u3400-\u9fff\uf900-\ufaff\U00020000-\U0003ffff]")


def run(*command):
    return subprocess.run(list(command), capture_output=True, check=True).stdout.decode("utf-8", "replace")


# How two texts are compared.

def words(text):
    """A text as its words: quotation marks and dashes as one kind, no line breaks, no hyphen at a line's end.

    Nor what is there for the eye alone: marks of direction and joining, the stroke that stretches an Arabic word,
    and the forms a PDF gives an Arabic letter by its place in the word. The Greek accent written by itself goes to its
    capital, or is an apostrophe; and the sign of increment, which some PDFs have for a Greek Delta, is that letter.
    """
    text = re.sub("(?<!\\w)[\u0384\u00b4\u1ffd]([\u0391\u0395\u0397\u0399\u039f\u03a5\u03a9])", "\\1\u0301", text.replace("\u2206", "\u0394"))
    text = re.sub("[\u0384\u00b4\u1ffd\u0374\u02b9\u1fbd\u1fbf]", "'", text)
    text = unicodedata.normalize("NFKC", text)
    text = re.sub("[\u00ad\u0640\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]", "", text)
    text = re.sub(r"[“”„«»″「」『』]", '"', re.sub(r"[‘’ʼ′‹›]", "'", re.sub(r"[‐‑‒–—−]", "-", text)))
    return re.sub(r"\s+", " ", text).strip()


def weight(text):
    """How much a text says, in letters: a Chinese character stands for about two."""
    return len(text) + len(HAN.findall(text))


def close(text, how):
    """The same with no spaces, which a text layer loses and adds, no Arabic vowel signs, which a writer may leave out,
    and one kind of digits; for OCR also no case, no marks, no accents on a Latin, Greek or Arabic letter, which a
    picture loses first, and one Greek sigma: in capitals the last one looks like the others."""
    text = re.sub("[\u064b-\u0652\u0670]", "", words(text).replace(" ", "")).translate(DIGITS)
    if how == "ocr":
        text = re.sub("(?<![\u0400-\u04ff])[\u0300-\u036f\u0653-\u0655]", "", unicodedata.normalize("NFD", text))
        text = unicodedata.normalize("NFC", text).translate({0x0671: 0x0627, 0x0649: 0x064A})  # alef wasla, yeh without its dots
        text = re.sub(r"[^\w]|_", "", text.lower().replace("|", "l").replace("\u03c2", "\u03c3")).replace("rn", "m")
    return text


def split(quotation):
    """A quotation with something left out is several, each to be found by itself."""
    return [part for part in re.split(r"\s*(?:\[\s*(?:…|\.\.\.)\s*\]|…|\.\.\.)\s*", quotation) if words(part)]


def closed(piece):
    """The close form of a piece, made once."""
    if "closed" not in piece:
        piece["closed"] = close(piece["text"], piece["how"])
    return piece["closed"]


def within(part, how, text):
    """Whether a part of a quotation stands in the close form of a text. In what OCR read, a letter may be there as one
    that looks the same; a digit at either end may not, or "Article 1" would stand in "the article is void"."""
    wanted = close(part, how)
    if wanted in text or how != "ocr":
        return wanted in text
    ends = (0, len(wanted) - 1)
    return re.search("".join(re.escape(ch) if ch not in TWINS or ch.isdigit() and n in ends else f"[{TWINS[ch]}]" for n, ch in enumerate(wanted)), text) is not None


def stands(quotation, pieces):
    """Whether every part of a quotation stands in these pieces, read one after another."""
    joined = {}
    for piece in pieces:
        joined.setdefault(piece["how"], []).append(closed(piece))
    whole = {how: "".join(texts) for how, texts in joined.items()}
    return all(any(within(part, how, text) for how, text in whole.items()) for part in split(quotation))


def find(quotation, pieces):
    """The pieces a quotation stands in; two pages that follow each other count where it runs over the break."""
    if not split(quotation):
        return []
    at = [[piece] for piece in pieces if stands(quotation, [piece])]
    if not at:
        pairs = zip(pieces, pieces[1:])
        at = [[a, b] for a, b in pairs if "page" in a["at"] and "page" in b["at"] and stands(quotation, [a, b])]
    return at


def nearest(part, pieces, least=0.75):
    """The place most like one part of a quotation that stands nowhere: (likeness, piece, the words there), or None.

    Seeds of a few characters say where to look; the window around them is then compared as a whole. A likeness
    just below one in a text layer is a quotation somebody changed, and the words there show how.
    """
    best = None
    seed = 3 if len(HAN.findall(part)) * 2 > len(words(part)) else 6
    for piece in pieces:
        plain = words(piece["text"])
        kept_at, shown = [], []
        for n, ch in enumerate(plain):  # the close form, with the way back to the words
            if ch != " ":
                kept_at.append(n)
                shown.append(ch.lower())
        text, wanted = "".join(shown), words(part).replace(" ", "").lower()
        if len(wanted) < 2 * seed or len(text) < 2 * seed:
            continue
        starts = collections.Counter()
        for n in range(0, len(wanted) - seed + 1, seed // 2):
            at = text.find(wanted[n:n + seed])
            while at != -1:
                starts[max(0, at - n) // 8] += 1
                at = text.find(wanted[n:n + seed], at + 1)
        for start, _ in starts.most_common(3):
            window = text[max(0, start * 8 - 8):start * 8 + len(wanted) + 16]
            blocks = [b for b in difflib.SequenceMatcher(None, window, wanted, autojunk=False).get_matching_blocks() if b.size > seed // 3]
            if not blocks:
                continue
            first, last = blocks[0].a, blocks[-1].a + blocks[-1].size
            like = 2 * sum(b.size for b in blocks) / (last - first + len(wanted))
            if like >= least and (best is None or like > best[0]):
                base = max(0, start * 8 - 8)
                best = (round(like, 3), piece, plain[kept_at[base + first]:kept_at[base + last - 1] + 1])
    return best


def address(found):
    """The address of pieces that stand together."""
    if len(found) == 1:
        return dict(found[0]["at"])
    return {"page": f"{found[0]['at']['page']}-{found[-1]['at']['page']}"}


# What a file holds.

def message(raw):
    """One message: its headers, its words and the names of its attachments."""
    parsed = email.message_from_bytes(raw, policy=email.policy.default)
    lines, names, plain, rich = [], [], [], []
    for name in ("Date", "From", "To", "Cc", "Subject"):
        try:
            value = str(parsed.get(name, "") or "")
        except Exception:  # a header that breaks the standard is still shown as it stands
            value = str(dict(parsed.raw_items()).get(name, ""))
        if value:
            lines.append(f"{name}: {value}")
    for part in parsed.walk():
        if part.is_multipart():
            continue
        try:
            attached = part.get_filename()
            if attached:
                names.append(attached)
            if part.get_content_maintype() == "text" and part.get_content_disposition() != "attachment":
                body = part.get_payload(decode=True) or b""
                body = body.decode(part.get_content_charset() or "utf-8", "replace")
                (rich if part.get_content_subtype() == "html" else plain).append(body)
        except (LookupError, ValueError, AttributeError):
            continue
    body = "\n".join(plain + [untagged(r) for r in rich])  # both: the two versions of one letter may differ
    moment = None
    try:
        moment = email.utils.parsedate_to_datetime(str(parsed.get("Date", ""))).isoformat()
    except (TypeError, ValueError, IndexError):
        pass
    known = str(parsed.get("Message-ID", "") or "").strip()
    text = "\n".join(lines) + "\n\n" + body + ("\n\nAttached: " + ", ".join(names) if names else "")
    return {"at": {"message_id": known} if known else {}, "how": "text", "text": text, "date": moment,
            "from": str(parsed.get("From", "") or ""), "subject": str(parsed.get("Subject", "") or "")}


def calendar(text):
    """Each entry of a calendar by itself, since the entries of a series share their title."""
    text = re.sub(r"\r?\n[ \t]", "", text)
    found = []
    for entry in re.findall(r"(?s)BEGIN:VEVENT\r?\n(.*?)END:VEVENT", text):
        fields = dict(re.findall(r"(?m)^(UID|DTSTART|RECURRENCE-ID)((?:;[^:\r\n]*)?:[^\r\n]*)", entry))
        uid = fields.get("UID", ":").partition(":")[2].strip()
        if "RECURRENCE-ID" in fields:
            uid += "/" + fields["RECURRENCE-ID"].rpartition(":")[2].strip()
        zone = re.search(r"TZID=([^:;]+)", fields.get("DTSTART", ""))
        stamp = re.search(r":(\d{8})(?:T(\d{6})(Z?))?", fields.get("DTSTART", ""))
        moment = None
        if stamp:
            moment = datetime.strptime(stamp[1] + (stamp[2] or "000000"), "%Y%m%d%H%M%S")
            try:
                moment = moment.replace(tzinfo=timezone.utc if stamp[3] else ZoneInfo(zone[1]) if zone else None)
            except (KeyError, ValueError):  # a zone named in the calendar's own way
                pass
            moment = moment.isoformat()
        entry = entry.replace("\\n", "\n").replace("\\,", ",").replace("\\;", ";")
        found.append({"at": {"uid": uid} if uid else {}, "how": "text", "text": entry, "date": moment})
    return found or [{"at": {}, "how": "text", "text": text}]


def untagged(text):
    text = re.sub(r"(?is)<(script|style)\b.*?</\1>", " ", text)
    return html.unescape(re.sub(r"<[^>]+>", " ", re.sub(r"(?i)<br\s*/?>|</(p|div|tr|li|h\d)>", "\n", text)))


def packed(path, pattern, number=None):
    with zipfile.ZipFile(path) as inside:
        names = [n for n in inside.namelist() if re.fullmatch(pattern, n)]
        names.sort(key=lambda n: [int(x) for x in re.findall(r"\d+", n)] or [0])
        texts = [(n, html.unescape(re.sub(r"<[^>]+>", "", re.sub(r"</(w:p|a:p|si|is|c)>|<w:tab/>", " ", inside.read(n).decode("utf-8", "replace"))))) for n in names]
    if number:
        return [{"at": {"page": int(re.findall(r"\d+", n)[-1])}, "how": "text", "text": t} for n, t in texts]
    return [{"at": {}, "how": "text", "text": "\n".join(t for _, t in texts)}]


def mac():
    """The reader made of what macOS has, compiled when it is first needed; None where there is none."""
    source = Path(__file__).with_name("mac_read.swift")
    if sys.platform != "darwin" or not shutil.which("swiftc"):
        return None
    made = Path.home() / "Library/Caches/tabla" / f"mac_read-{hashlib.sha256(source.read_bytes()).hexdigest()[:12]}"
    with COMPILING:
        if not made.exists():
            made.parent.mkdir(parents=True, exist_ok=True)
            half = made.with_suffix(f".{os.getpid()}")
            subprocess.run(["swiftc", "-O", str(source), "-o", str(half)], check=True, capture_output=True)
            half.replace(made)
    return made


def vision(own, path, languages):
    """The pieces the Mac's own reader finds in a file, or None where it fails."""
    try:
        return json.loads(run(str(own), str(path), *(LANGUAGES[code][2] for code in languages)))
    except subprocess.CalledProcessError:
        return None


def tesseract(image, languages):
    """The words tesseract reads in a picture, or None where it fails. Thread limits keep several runs from fighting over
    the same cores; it is given the picture and not its path, since on a Mac it looks for a path in /tmp elsewhere."""
    env, picture = {**os.environ, "OMP_THREAD_LIMIT": "1"}, Path(image).read_bytes()
    for mode in ("3", "11"):
        done = subprocess.run(["tesseract", "-", "-", "-l", "+".join(LANGUAGES[code][1] for code in languages), "--psm", mode], input=picture, capture_output=True, env=env)
        if done.returncode:
            print(f"tesseract: {done.stderr.decode('utf-8', 'replace').strip()[-200:]}", file=sys.stderr)
            return None
        text = done.stdout.decode("utf-8", "replace")
        if weight(words(text)) >= MANY:
            break
    return text


def readers(languages):
    """What reads pictures here, each with the languages of these it knows."""
    found, own = [], mac()
    if own and (known := [code for code in languages if LANGUAGES[code][2]]):
        found.append((known, lambda image: None if (read := vision(own, image, known)) is None else "\n".join(piece["text"] for piece in read)))
    if shutil.which("tesseract"):
        has = run("tesseract", "--list-langs").split()
        if ready := [code for code in languages if LANGUAGES[code][1] in has]:
            found.append((ready, lambda image: tesseract(image, ready)))
    return found


def look_at(image, languages, by):
    """The words of a picture as each reader sees them, and whether it was read in all of the languages: where it was
    not, what came out is noise in part, and it is said to be unread."""
    seen, read = [], set()
    for known, reader in by:
        text = reader(image)
        if text is not None:
            seen.append(text)
            read.update(known)
    return "\n".join(seen), "ocr" if read >= set(languages) else "unread"


def lacking(languages, kind=""):
    """The languages, as tesseract names them, that nothing here reads in a picture, or in a page of a PDF."""
    if kind == ".pdf" and not shutil.which("pdftoppm"):  # nothing but the Mac's own reader makes a picture of a page
        known = [code for code in languages if LANGUAGES[code][2]] if mac() and not shutil.which("pdftotext") else []
    else:
        known = [code for codes, _ in readers(languages) for code in codes]
    return [LANGUAGES[code][1] for code in languages if code not in known]


def pdf(path, languages):
    pages = run("pdftotext", "-raw", str(path), "-").split("\f")
    if pages and not pages[-1].strip():
        pages.pop()
    pieces = [{"at": {"page": n}, "how": "text", "text": text} for n, text in enumerate(pages, 1)]
    blank = [piece for piece in pieces if weight(words(piece["text"])) < MANY]
    if blank and not shutil.which("pdftoppm"):
        for piece in blank:
            piece["how"] = "unread"
    elif blank:
        by = readers(languages)
        with tempfile.TemporaryDirectory() as made, ThreadPoolExecutor(os.cpu_count() or 1) as pool:
            def one(piece):
                n = str(piece["at"]["page"])
                subprocess.run(["pdftoppm", "-r", "300", "-gray", "-png", "-singlefile", "-f", n, "-l", n, str(path), f"{made}/{n}"], check=True, capture_output=True)
                return look_at(f"{made}/{n}.png", languages, by)
            for piece, (text, how) in zip(blank, pool.map(one, blank)):
                if how == "unread":  # what little text it has is kept
                    piece.update(how=how, text=f"{piece['text']}\n{text}")
                elif words(text):
                    piece.update(how=how, text=text)
    return pieces


def pieces(path, languages=("en",)):
    """Everything a file says, as pieces; an empty list when nothing here can read it. Pictures are read in these languages."""
    path, kind = Path(path), Path(path).suffix.lower()
    if kind == ".pdf" and shutil.which("pdftotext"):
        found = pdf(path, languages)
    elif kind == ".pdf":
        if not (own := mac()):
            raise RuntimeError("pdftotext is not installed")
        found = vision(own, path, [code for code in languages if LANGUAGES[code][2]]) or []
        if lacking(languages, kind):
            found = [{**piece, "how": "unread"} if piece["how"] == "ocr" else piece for piece in found]
    elif kind in IMAGES:
        text, how = look_at(path, languages, readers(languages))
        found = [{"at": {}, "how": how, "text": text}]
    elif kind == ".eml":
        found = [{**message(path.read_bytes()), "at": {}}]
    elif kind == ".mbox":
        box = mailbox.mbox(path, create=False)
        found = [message(box.get_bytes(key)) for key in box.keys()]
    elif kind == ".docx":
        found = packed(path, r"word/(document|footnotes|endnotes|comments|header\d*|footer\d*)\.xml")
    elif kind == ".xlsx":
        found = packed(path, r"xl/(sharedStrings|worksheets/[^/]+)\.xml")
    elif kind == ".pptx":
        found = packed(path, r"ppt/slides/slide\d+\.xml", number=True)
    elif kind in PLAIN:
        text = path.read_text(encoding="utf-8", errors="replace")
        how = "unread" if "\ufffd" in text else "text"  # an older encoding: its letters are lost, and a person looks
        if kind in (".html", ".htm"):
            text = untagged(text)
        elif kind == ".json":
            try:
                text = json.dumps(json.loads(text), ensure_ascii=False, indent=0)
            except ValueError:
                pass
        found = [{**entry, "how": how} for entry in (calendar(text) if kind == ".ics" else [{"at": {}, "text": text}])]
    else:
        found = []
    if any(piece["how"] == "unread" for piece in found) and (missing := lacking(languages, kind)) and kind in (".pdf", *IMAGES):
        print(f"{path.name}: nothing here reads {', '.join(missing)} in it: install tesseract with its data, and poppler, or name other file_languages in case.yaml", file=sys.stderr)
    return [piece for piece in found if piece["text"].strip() or piece["how"] == "unread"]


def kept(case, carrier, languages=("en",)):
    """The pieces of a carrier's file, read once and kept under its sha256; read again when OCR is asked for in other languages."""
    store, languages, kind = case / "texts" / f"{carrier['sha256']}.json", list(languages), Path(carrier["path"]).suffix.lower()
    if store.exists():
        before = json.loads(store.read_text(encoding="utf-8"))
        hows = {p["how"] for p in before["pieces"]}
        again = (not hows or hows & {"ocr", "unread"}) and before["languages"] != languages or "unread" in hows and not lacking(languages, kind)
        if not again or kind in PLAIN:
            return before["pieces"]
    found = pieces(case / "data" / carrier["path"], languages)
    store.parent.mkdir(exist_ok=True, mode=0o700)
    half = store.with_suffix(".half")
    half.write_text(json.dumps({"languages": languages, "pieces": found}, ensure_ascii=False), encoding="utf-8")
    half.replace(store)
    return found


def addressed(found, at):
    """The pieces an address names, or all of them when it names none."""
    if "page" in at:
        numbers = [int(n) for n in re.findall(r"[0-9]+", str(at["page"]))]
        return [p for p in found if "page" not in p["at"] or numbers[0] <= p["at"]["page"] <= numbers[-1]]
    for name in ("message_id", "uid"):
        if name in at and len(found) > 1:
            return [p for p in found if p["at"].get(name) == at[name]]
    return found
