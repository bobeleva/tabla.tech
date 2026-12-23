"""Seven languages: the window, what it refuses, what is written into the records, and what is read in the files."""

import json
import re
import shutil
import string
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests"))

import desk as desks  # noqa: E402
import intake  # noqa: E402
import say  # noqa: E402
import texts  # noqa: E402
import window  # noqa: E402
from test_desk import ask, desk  # noqa: E402, F401
from test_intake import case, put, run  # noqa: E402, F401

SENTENCE = {
    "en": "The second tranche is held back until the audit is finished",
    "fr": "La deuxième tranche est retenue jusqu'à la fin de l'audit",
    "es": "El segundo tramo queda retenido hasta que termine la auditoría",
    "el": "Η δεύτερη δόση παρακρατείται μέχρι την ολοκλήρωση του ελέγχου",
    "ru": "Второй транш удержан до окончания аудита, срок пятое марта",
    "ar": "تحجز الدفعة الثانية حتى انتهاء التدقيق في شهر مارس",
    "zh": "第二笔款项在审计结束之前暂不支付，期限为三月五日",
}
SCRIPT = {"ar": "[\u0600-\u06ff]", "zh": "[\u4e00-\u9fff]", "ru": "[\u0400-\u04ff]", "el": "[\u0370-\u03ff]"}


def settle(folder, **more):
    settings = yaml.safe_load((folder / "case.yaml").read_text(encoding="utf-8"))
    put(folder, "case", {**settings, **more})


def test_every_language_says_everything():
    fields = lambda text: sorted(f for _, f, _, _ in string.Formatter().parse(text) if f)
    schema = json.loads((ROOT / "schema" / "case.schema.json").read_text(encoding="utf-8"))
    assert set(say.WORDS) == set(schema["$defs"]["language"]["enum"]) == {p.stem for p in (ROOT / "tools" / "words").glob("*.json")}
    assert set(say.WORDS) >= {"ar", "zh", "en", "fr", "el", "ru", "es"}
    for code, words in say.WORDS.items():
        assert words.keys() == say.WORDS["en"].keys(), code
        for key, text in words.items():
            assert text.strip() and fields(text) == fields(say.WORDS["en"][key]), (code, key)
            if code in SCRIPT:
                assert re.search(SCRIPT[code], text) or not re.search(r"[^\W\d_]", re.sub(r"\{\w+\}", "", text)), (code, key)


def test_no_language_is_written_into_the_tools():
    """What a person reads is in words/: a sentence left in a tool would be in one language for everybody. A letter by itself is no sentence."""
    for path in sorted((ROOT / "tools").glob("*.*")):
        text = path.read_text(encoding="utf-8")
        if path.name == "say.py":
            text = "".join(line for line in text.splitlines() if not re.match(r'    "(ar|zh|ru|el)": ', line))
        assert not re.search("[\u0370-\u03ff\u0400-\u04ff\u1f00-\u1fff]{2}|[\u0621-\u064a\u4e00-\u9fff]", text), path.name


def test_every_word_the_page_asks_for_is_there():
    page = (ROOT / "tools" / "window.html").read_text(encoding="utf-8")
    asked = set(re.findall(r'\b(?:T|H|L|list|jump)\("([a-z_]+)"[,)]', page)) | set(re.findall(r'data-[tlp]="([a-z_]+)"', page))
    assert len(asked) > 80 and asked <= say.WORDS["en"].keys()


@pytest.mark.parametrize("code", say.LANGUAGES)
def test_the_window_opens_and_refuses_in_the_language_chosen(ask, code):  # noqa: F811
    chosen = {"Cookie": f"tabla={ask.key}; tabla_language={code}"}
    page = ask("GET", "/", **chosen)[1].decode()
    assert f'<html lang="{code}" dir="{"rtl" if code == "ar" else "ltr"}">' in page and '"GIVEN"' not in page
    given = json.loads(re.search(r"const G=(\{.*?\}),RTL=", page)[1])
    assert given["words"] == say.WORDS[code] and given["names"]["ar"] == "العربية"
    status, error, _ = ask("POST", "/api/withdraw", {"id": "R-2", "why": " "}, **chosen)
    assert (status, error["error"]) == (409, say.WORDS[code]["say_why"])
    error = ask("GET", "/api/fact/R-99", **chosen)[1]["error"]
    assert "R-99" in error and error.replace("\u2068", "").replace("\u2069", "") == say.WORDS[code]["no_fact"].format(id="R-99")


def test_which_language_the_window_takes(ask, desk):  # noqa: F811
    refused = lambda **headers: ask("GET", "/nothing", **headers)[1]["error"]
    assert refused() == say.WORDS["en"]["nothing_here"]
    assert refused(Accept_Language="de-DE,de;q=0.9,es-MX;q=0.8,en;q=0.7") == say.WORDS["es"]["nothing_here"]
    desk.settings["language"] = "fr"
    assert refused(Accept_Language="es") == say.WORDS["fr"]["nothing_here"], "the case comes before the browser"
    assert refused(Cookie=f"tabla={ask.key}; tabla_language=zh") == say.WORDS["zh"]["nothing_here"], "and the reader before the case"
    assert refused(Cookie=f"tabla={ask.key}; tabla_language=../en") == say.WORDS["fr"]["nothing_here"]
    assert say.wanted("*") is None and say.wanted("en;q=0, ru;q=1.2.3, ar") == "ar" and say.wanted(None) is None


@pytest.mark.parametrize("code", SENTENCE)
def test_the_records_are_written_in_the_language_of_the_case(case, tmp_path, code):  # noqa: F811
    settle(case, language=code)
    desk = desks.Desk(case, "P1")  # noqa: F811
    made = desk.enter("R", f"He wrote: «{SENTENCE[code]}»", basis="party", material="yes", issues=["A"])
    note = tmp_path / "note.part"
    note.write_text(SENTENCE[code] + "\n", encoding="utf-8")
    cid, _ = desk.take(note, "note.txt")
    desk.cite("R-03", cid)
    assert desk.look("R-03")["state"] == "ok"
    words = say.WORDS[code]
    use = next(u for u in desk.uses if u["target"] == made["id"])
    assert (made["refuted_if"], use["shows"], use["limit"]) == (words["writes_refuted_if"], words["writes_shows"], words["writes_limit"])
    assert desk.claim("R-03")["cites"][0]["kind"] == words["file"]
    assert desk.evidence["carriers"][-1]["obtained"]["via"] == words["writes_via"]
    intake.seal(case)
    status, out = run(case)
    assert status == 0, out


def test_a_reason_the_page_gives_is_in_the_language_of_the_case(ask, desk):  # noqa: F811
    desk.language = "ar"
    page = ask("GET", "/", Cookie=f"tabla={ask.key}; tabla_language=zh")[1].decode()
    assert json.loads(re.search(r"const G=(\{.*?\}),RTL=", page)[1])["back_why"] == say.WORDS["ar"]["back_why"]


@pytest.mark.parametrize("wrong", [{"language": "de"}, {"language": "zh-TW"}, {"language": ["fr"]}, {"file_languages": "en"}, {"file_languages": ["en", "xx"]}])
def test_a_language_nobody_here_speaks_is_refused(case, capsys, wrong):  # noqa: F811
    settle(case, **wrong)
    assert window.main([str(case), "--port", "1", "--no-browser"]) == 2
    assert "case.yaml: " in capsys.readouterr().err
    settle(case, language=None, file_languages=None)
    assert desks.Desk(case, "P1").languages == ("en",)


def test_rows_of_one_event_and_rows_to_read_with_it(ask, desk):  # noqa: F811
    claims = yaml.safe_load((desk.case / "claims.yaml").read_text(encoding="utf-8"))
    for claim in claims:
        claim.update(event="the tranche of March", see=["R-7"], register={"العمود": "كما في السجل"})
    put(desk.case, "claims", claims)
    assert run(desk.case)[0] == 0, run(desk.case)[1]
    desk.read()
    fact = ask("GET", "/api/fact/R-1")[1]
    assert (fact["same"], fact["see"], fact["register"]) == (["R-2"], ["R-7"], {"العمود": "كما في السجل"})


# What is read in the files.

def piece(text, how="text"):
    return [{"at": {}, "how": how, "text": text}]


def test_arabic_as_a_pdf_gives_it():
    said = SENTENCE["ar"]
    assert texts.stands(said, piece("\u202b" + said.replace(" ", " \u200f").replace("الثانية", "الثـــانية") + "\u202c"))
    assert texts.stands("لا الدفعة", piece("ﻻ ﺍﻟﺪﻓﻌﺔ")), "the forms of the letters by their place"
    assert texts.stands("الدّفعة رقم 5", piece("الدفعة رقم ٥")) and not texts.stands("الدفعة رقم 5", piece("الدفعة رقم ٦"))
    assert texts.stands("أُرسلت إلى المشتري", piece("ارسلت الي المشتري", "ocr")) and not texts.stands("أُرسلت إلى المشتري", piece("ارسلت الي المشتري"))


def test_chinese_over_a_line_break_and_a_short_quotation():
    page = piece("合同第七条规定，第二笔款项在审计\n结束之前暂不支付。其余条款不变，双方另行签署补充协议。")
    assert texts.stands("第二笔款项在审计结束之前暂不支付", page) and not texts.stands("第二笔款项在审计结束之前不支付", page)
    assert desks.quotations("他写道：“暂不支付”，又说“好”。") == ["暂不支付"]
    like, _, there = texts.nearest("第二笔款项在审计完成之前暂不支付", page)
    assert 0.75 <= like < 1 and there.startswith("第二笔款项") and there.endswith("支付")


def test_greek_in_a_text_and_in_a_picture():
    said = "Ο έλεγχος της δεύτερης δόσης τελειώνει τον Μάρτιο"
    assert texts.stands(said, piece("ὁ λόγος. " + said.replace("ό", "\u1f79") + "·")), "the two code points of one accented letter"
    assert texts.stands("ΕΛΕΓΧΟΣ ΤΗΣ ΔΟΣΗΣ", piece("έλεγχος της δόσης", "ocr")) and not texts.stands("ΕΛΕΓΧΟΣ ΤΗΣ ΔΟΣΗΣ", piece("έλεγχος της δόσης"))
    assert not texts.stands(said, piece(said.replace("ύ", "υ"))), "in a text an accent counts"
    assert texts.stands("Άρθρο 7, σημείο α', απ' όλα στη Διαδικασία", piece("\u0384Αρθρο 7, σημείο α\u0374, απ\u1fbd όλα στη \u2206ιαδικασία"))
    assert desks.quotations("Έγραψε: «Πότε πληρώνεται\u037e», και ο σωλήνας 5α” είναι “εδώ από χθες·”") == ["Πότε πληρώνεται", "εδώ από χθες"]
    for name in ("Κείμενο", "ΆΡΘΡΟ"):
        assert desks.quotations(f"{name}” και «{said}»") == [said], "a stray mark after a Greek letter opens nothing"


def test_a_picture_read_in_the_letters_of_another_alphabet():
    """OCR in two languages takes a letter for its twin of the other alphabet; in a text layer that is another word."""
    for said, seen in (("Ο έλεγχος και η δόση του Μαρτίου", "O έλεγχος Kal n δόση TOU Μαρτίου"), ("А транш не оплачен", "A транш He оплачен"), ("A note to the board", "A NOTE ΤΟ THE BOARD")):
        assert texts.stands(said, piece(seen, "ocr")) and not texts.stands(said, piece(seen)), said
    assert not texts.stands("Ο έλεγχος και η δόση", piece("Ο έλεγχος και η βάση", "ocr")) and not texts.stands("the hoard is not here", piece("the board is not here", "ocr"))
    for ch, twins in texts.TWINS.items():
        assert ch in twins and all(ch in texts.TWINS[t] or ch.isdigit() or t.isdigit() for t in twins)
    for said, seen in (("Приложение 3", "Приложение заполнено не полностью"), ("срок до 3", "срок до зимы"), ("το άρθρο 1", "Το άρθρο ισχύει"), ("Article 1", "the article is void"), ("Clause 10", "clause 1 of the")):
        assert not texts.stands(said, piece(seen, "ocr")), "a number is not the letter the next word begins with"
    assert texts.stands("Article 10 of 2015", piece("ArticIe lO of 2O15", "ocr")) and texts.stands("за январь", piece("3а январь", "ocr"))


@pytest.mark.skipif(not shutil.which("tesseract"), reason="needs tesseract")
def test_a_picture_tesseract_cannot_open_is_unread(tmp_path, capsys):
    (tmp_path / "p.png").write_bytes(b"no picture")
    assert [p["how"] for p in texts.pieces(tmp_path / "p.png")] == ["unread"] and "tesseract: " in capsys.readouterr().err


def test_a_file_whose_letters_are_lost_is_unread(tmp_path):
    (tmp_path / "old.txt").write_bytes((SENTENCE["el"] + " 2024").encode("cp1253"))
    (tmp_path / "old.ics").write_bytes(f"BEGIN:VEVENT\nSUMMARY:{SENTENCE['el']}\nEND:VEVENT\n".encode("cp1253"))
    (tmp_path / "new.txt").write_text(SENTENCE["el"], encoding="utf-8")
    assert [texts.pieces(tmp_path / n)[0]["how"] for n in ("old.txt", "old.ics", "new.txt")] == ["unread", "unread", "text"]


def test_an_accent_a_picture_lost():
    assert texts.stands(SENTENCE["es"], piece(SENTENCE["es"].replace("í", "i"), "ocr")) and not texts.stands(SENTENCE["es"], piece(SENTENCE["es"].replace("í", "i")))
    assert not texts.stands("второй транш", piece("второи транш", "ocr")), "in Cyrillic it is another letter"


def test_quotation_marks_of_the_languages():
    said = desks.quotations
    assert said("كتب: ”الدفعة الثانية محجوزة“ ثم قال كلاما آخر طويلا ”ندفع يوم الجمعة“.") == ["الدفعة الثانية محجوزة", "ندفع يوم الجمعة"]
    assert said("He wrote “the first tranche” and then “the second tranche”.") == ["the first tranche", "the second tranche"]
    assert said("The 5” pipe and “held back until Friday” he wrote") == ["held back until Friday"] and said("«the 5” pipe is held back»") == ["the 5” pipe is held back"]
    assert said("Il a écrit «\u00a0la première tranche\u00a0» ; puis \"la seconde tranche\".") == ["la première tranche", "la seconde tranche"]
    assert said("他先写「第一笔款项」，又写“第二笔款项”，再写＂第三笔款项＂。") == ["第一笔款项", "第二笔款项", "第三笔款项"]


def test_the_languages_of_the_files():
    assert intake.languages_of({}) == ("en",) and intake.languages_of({"language": "ar"}) == ("ar", "en")
    assert intake.languages_of({"language": "ru", "file_languages": ["zh", "en"]}) == ("zh", "en")


@pytest.mark.skipif(not shutil.which("tesseract"), reason="needs tesseract")
def test_a_language_tesseract_lacks_is_said(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(texts, "run", lambda *_: "List of available languages (2):\neng\nosd\n")
    monkeypatch.setattr(texts, "mac", lambda: None)
    (tmp_path / "p.png").write_bytes(b"")
    assert [p["how"] for p in texts.pieces(tmp_path / "p.png", ("ar", "en", "zh"))] == ["unread"] and "nothing here reads ara, chi_sim" in capsys.readouterr().err


def test_what_reads_a_picture_and_what_is_unread(case, tmp_path, monkeypatch, capsys):  # noqa: F811
    """A Mac's own reader has no Greek: read by it alone, a page would be noise and pass for read."""
    asked, there, data = [], set(), {"eng", "ell"}
    pages = [{"at": {"page": 1}, "how": "text", "text": SENTENCE["el"]}, {"at": {"page": 2}, "how": "ocr", "text": "n6e"}]
    def run_(*command):
        asked.append(command)
        if command[0] == "tesseract":
            return "\n".join(["List (2):", *data])
        return SENTENCE["el"] + "\f\f" if command[0] == "pdftotext" else json.dumps(pages if command[1].endswith(".pdf") else [{"at": {}, "how": "ocr", "text": "by the Mac"}])
    monkeypatch.setattr(texts, "mac", lambda: Path("/mac_read"))
    monkeypatch.setattr(texts.shutil, "which", lambda name: name if name in there else None)
    monkeypatch.setattr(texts, "run", run_)
    monkeypatch.setattr(texts, "tesseract", lambda image, languages: "by tesseract in " + " ".join(languages))
    (tmp_path / "two.pdf").write_bytes(b"%PDF-1.4 two")
    (tmp_path / "p.png").write_bytes(b"p")
    hows = lambda name, *languages: [p["how"] for p in texts.pieces(tmp_path / name, languages)]
    assert hows("two.pdf", "ar", "en") == ["text", "ocr"] and asked[-1][2:] == ("ar-SA", "en-US") and hows("p.png", "ar", "en") == ["ocr"]
    assert not capsys.readouterr().err
    assert hows("two.pdf", "el", "en") == ["text", "unread"] and hows("p.png", "el", "en") == ["unread"] and "nothing here reads ell" in capsys.readouterr().err
    desk = desks.Desk(case, "P1", ("el", "en"))  # noqa: F811
    cid, _ = desk.take(tmp_path / "two.pdf", "two.pdf")
    carrier = next(c for c in desk.evidence["carriers"] if c["id"] == cid)
    texts.kept(case, carrier, ("el", "en"))
    before = len(asked)
    assert "unread" in {p["how"] for p in texts.kept(case, carrier, ("el", "en"))} and len(asked) == before, "not read again while nothing has changed"
    there.add("tesseract")
    assert texts.pieces(tmp_path / "p.png", ("el", "en"))[0] == {"at": {}, "how": "ocr", "text": "by the Mac\nby tesseract in el en"}, "both read"
    data.remove("ell")
    assert hows("p.png", "el", "en") == ["unread"] and hows("p.png", "ru", "en") == ["ocr"]
    monkeypatch.setattr(texts, "mac", lambda: None)
    assert hows("p.png", "ru", "en") == ["unread"] and hows("p.png", "en") == ["ocr"]
    there.clear()
    assert hows("p.png", "en") == ["unread"]
    with pytest.raises(RuntimeError, match="pdftotext is not installed"):
        hows("two.pdf", "en")
    there.add("pdftotext")
    assert hows("two.pdf", "en") == ["text", "unread"], "a page nothing here can make a picture of"


@pytest.mark.skipif(not (shutil.which("tesseract") and shutil.which("pdftoppm")), reason="needs tesseract and poppler")
def test_a_missing_language_leaves_the_pages_that_have_a_text(case, tmp_path, monkeypatch):  # noqa: F811
    canvas = pytest.importorskip("reportlab.pdfgen.canvas").Canvas(str(tmp_path / "two.pdf"))
    canvas.drawString(50, 700, SENTENCE["en"] + ", as agreed")
    canvas.showPage()
    canvas.drawString(50, 700, "Paid on 5 March")
    canvas.save()
    whole = texts.run
    monkeypatch.setattr(texts, "run", lambda *c: "List (1):\neng\n" if c[0] == "tesseract" else whole(*c))
    found = texts.pieces(tmp_path / "two.pdf", ("ar", "en"))
    assert [p["how"] for p in found] == ["text", "unread"] and texts.stands(SENTENCE["en"], found) and texts.stands("Paid on 5 March", found)
    desk = desks.Desk(case, "P1", ("ar", "en"))  # noqa: F811
    cid, _ = desk.take(tmp_path / "two.pdf", "two.pdf")
    desk.enter("R", f"«{SENTENCE['en']}»")
    desk.cite("R-03", cid)
    look = desk.look("R-03")
    assert look["state"] == "ok" and look["unread"] == [cid], "found, and a page is still for a person to read"
    monkeypatch.undo()
    carrier = next(c for c in desk.evidence["carriers"] if c["id"] == cid)
    if not texts.lacking(("ar", "en")):
        assert "unread" not in {p["how"] for p in texts.kept(case, carrier, ("ar", "en"))}, "read again once the data is there"
