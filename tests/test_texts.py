"""What a file says, piece by piece, and whether a quotation stands there. Every text here is invented."""

import mailbox
import shutil
import sys
import zipfile
from email.message import EmailMessage
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import texts  # noqa: E402


def letter(subject, body, when="Tue, 05 Mar 2024 09:30:00 +0000", **more):
    m = EmailMessage()
    m["From"], m["To"], m["Subject"], m["Date"], m["Message-ID"] = "a@example.org", "b@example.org", subject, when, f"<{subject}@example.org>"
    m.set_content(body, cte=more.get("cte", "base64"))
    return m


def test_a_letter_is_decoded(tmp_path):
    m = letter("plan", "La deuxième tranche attend l’audit – “as agreed in clause 7”.\n")
    m.add_attachment(b"%PDF", maintype="application", subtype="pdf", filename="letter of today.pdf")
    path = tmp_path / "a.eml"
    path.write_bytes(m.as_bytes())
    found = texts.pieces(path)
    assert "deuxième" not in path.read_text(encoding="utf-8")
    assert texts.stands('La deuxième tranche attend l’audit - "as agreed in clause 7"', found) and texts.stands("letter of today.pdf", found)


def test_a_mailbox_is_read_letter_by_letter(tmp_path):
    box = mailbox.mbox(tmp_path / "all.mbox")
    for n in range(3):
        box.add(letter(f"n{n}", f"This is message number {n}."))
    box.flush()
    found = texts.pieces(tmp_path / "all.mbox")
    assert len(found) == 3 and found[1]["date"] == "2024-03-05T09:30:00+00:00"
    assert [texts.address(f) for f in texts.find("message number 1", found)] == [{"message_id": "<n1@example.org>"}]
    assert [p["at"] for p in texts.addressed(found, {"message_id": "<n2@example.org>"})] == [{"message_id": "<n2@example.org>"}]


def test_a_letter_that_is_only_html(tmp_path):
    m = EmailMessage()
    m["Subject"] = "x"
    m.set_content("<style>p{color:red}</style><p>The tranche is&nbsp;held</p><p>until the audit</p>", subtype="html")
    (tmp_path / "h.eml").write_bytes(m.as_bytes())
    found = texts.pieces(tmp_path / "h.eml")
    assert texts.stands("The tranche is held until the audit", found) and not texts.stands("color", found)


def test_both_versions_of_a_letter_are_read(tmp_path):
    m = letter("x", "the data room opens under @tom")
    m.add_alternative('<p>the data room opens under <a href="https://example.org/tom">@Tom Ashby</a></p>', subtype="html")
    (tmp_path / "b.eml").write_bytes(m.as_bytes())
    found = texts.pieces(tmp_path / "b.eml")
    assert texts.stands("under @tom", found) and texts.stands("under @Tom Ashby", found)


def test_a_quotation_over_a_page_break():
    pages = [{"at": {"page": n}, "how": "text", "text": t} for n, t in ((1, "the Escrow"), (2, "Release Schedule applies"), (3, "end"))]
    found = texts.find("Escrow Release Schedule", pages)
    assert len(found) == 1 and texts.address(found[0]) == {"page": "1-2"}
    assert texts.find("the Escrow […] applies", pages) and not texts.find("the Escrow […] end", pages)
    assert texts.find("…", pages) == []


def test_ocr_is_compared_more_loosely_and_text_is_not():
    read = {"at": {}, "how": "ocr", "text": "Margaret HaIe , Deal Lead 1O March"}
    assert texts.stands("Margaret Hale, Deal Lead 10 March", [read])
    assert not texts.stands("Margaret Hale, Deal Lead 10 March", [{**read, "how": "text"}])


def test_a_changed_quotation_is_shown_where_it_stands():
    page = {"at": {"page": 4}, "how": "text", "text": "We note that the audit of the account was finished. The second tranche is paid the day after the report. It is a copy."}
    like, piece, there = texts.nearest("The second tranche is sent the day after the report", [page])
    assert 0.8 < like < 1 and piece is page and there.startswith("The second tranche is paid") and there.endswith("the report")
    assert texts.nearest("Nothing of this kind was ever written by anybody here", [page]) is None


def test_slides_and_calendar(tmp_path):
    with zipfile.ZipFile(tmp_path / "s.pptx", "w") as z:
        for n in (10, 2):
            z.writestr(f"ppt/slides/slide{n}.xml", f"<a:p><a:t>Slide text {n}</a:t></a:p>")
    assert [p["at"]["page"] for p in texts.pieces(tmp_path / "s.pptx")] == [2, 10]
    entry = "BEGIN:VEVENT\r\nUID:abc\r\nDTSTART;TZID=Europe/London:202403{d}T100000\r\n{r}SUMMARY:Weekly mee\r\n ting\\, part two\r\nEND:VEVENT\r\n"
    (tmp_path / "c.ics").write_text("BEGIN:VCALENDAR\r\n" + entry.format(d="04", r="") + entry.format(d="11", r="RECURRENCE-ID:20240311T100000Z\r\n") + "END:VCALENDAR\r\n", newline="")
    found = texts.pieces(tmp_path / "c.ics")
    assert [p["at"]["uid"] for p in found] == ["abc", "abc/20240311T100000Z"] and found[1]["date"] == "2024-03-11T10:00:00+00:00"
    assert len(texts.find("Weekly meeting, part two", found)) == 2 and texts.addressed(found, {"uid": "abc"}) == found[:1]


def test_a_file_nothing_reads_is_empty(tmp_path):
    (tmp_path / "v.mkv").write_bytes(b"\x1aE\xdf\xa3")
    assert texts.pieces(tmp_path / "v.mkv") == []


@pytest.mark.skipif(not (shutil.which("tesseract") and shutil.which("pdftoppm")), reason="needs tesseract and poppler")
def test_a_picture_is_read(tmp_path):
    image = pytest.importorskip("PIL.Image").new("L", (1400, 200), 255)
    draw = pytest.importorskip("PIL.ImageDraw").Draw(image)
    draw.text((30, 60), "Second tranche held for audit", fill=0, font=pytest.importorskip("PIL.ImageFont").load_default(60))
    image.save(tmp_path / "p.png")
    image.save(tmp_path / "p.pdf")
    for name in ("p.png", "p.pdf"):
        found = texts.pieces(tmp_path / name)
        assert found[0]["how"] == "ocr" and texts.stands("Second tranche held for audit", found), name


def test_a_file_is_read_once_unless_ocr_is_asked_in_other_languages(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(texts, "pieces", lambda path, languages=None: calls.append(languages) or [{"at": {}, "how": path.suffix[1:], "text": "x"}])
    for name, again in (("a.text", 1), ("a.ocr", 2)):
        calls.clear()
        carrier = {"sha256": name, "path": name}
        for languages in (("en",), ["en"], ("en", "ru"), ("en", "ru"), ("en", "ru")):
            texts.kept(tmp_path, carrier, languages)
        assert len(calls) == again, name
