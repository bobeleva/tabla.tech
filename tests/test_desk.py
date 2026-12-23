"""The desk and its window: changes with a history, files, confirmation, and who may ask for what."""

import http.client
import json
import shutil
import subprocess
import sys
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests"))

import desk as desks  # noqa: E402
import window  # noqa: E402
from intake import Refused  # noqa: E402
from test_intake import case, put, run  # noqa: E402, F401

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl is not installed")


@pytest.fixture
def desk(case):  # noqa: F811
    claims = yaml.safe_load((case / "claims.yaml").read_text(encoding="utf-8"))
    claims[0].update(text="The seller wrote: «the second tranche is held back»", when="2024-03-10", cites=[{"id": "S-1", "kind": "letter", "carrier": "C1"}])
    put(case, "claims", claims)
    return desks.Desk(case, "P1")


def again(desk):
    return desks.Desk(desk.case, "P1")


def test_a_change_keeps_what_was_there(desk):
    desk.change("R-1", {"text": "The seller held back the second tranche", "when": "2024-03-11"}, "the letter is of the 11th")
    line = again(desk).history[-1]
    assert line["before"] == {"text": "The seller wrote: «the second tranche is held back»", "when": "2024-03-10"}
    assert line["after"] == {"text": "The seller held back the second tranche", "when": "2024-03-11"}
    assert (line["why"], line["by"], line["about"]) == ("the letter is of the 11th", "P1", "R-1")
    assert again(desk).verify() == []
    assert run(desk.case)[0] == 0, run(desk.case)[1]


def test_nothing_changed_writes_nothing(desk):
    desk.change("R-1", {"when": "2024-03-10"})
    assert len(desk.history) == 1


def test_two_windows_do_not_overwrite_each_other(desk):
    seen = desks.digest(desk.claim("R-1"))
    desk.change("R-1", {"when": "2024-03-11"}, stamp=seen)
    with pytest.raises(Refused, match="has changed since"):
        desk.change("R-1", {"when": "2024-03-12"}, stamp=seen)
    assert desk.claim("R-1")["when"] == "2024-03-11"


def test_a_change_past_the_desk_shows(desk):
    claims = yaml.safe_load((desk.case / "claims.yaml").read_text(encoding="utf-8"))
    claims[1]["text"] = "The tranche was due on 4 March"
    put(desk.case, "claims", claims)
    assert again(desk).verify() == ["K2 was changed past the desk"]
    put(desk.case, "claims", claims[:1])
    assert again(desk).verify() == ["K2 is gone"]


def test_a_changed_history_shows(desk):
    desk.change("R-1", {"when": "2024-03-11"}, "because")
    path = desk.case / "history.jsonl"
    path.write_text(path.read_text(encoding="utf-8").replace("because", "for no reason"), encoding="utf-8")
    assert again(desk).verify() == ["line 2 of the history is not as it was written"]


def test_a_change_cut_short_is_finished(desk, monkeypatch):
    monkeypatch.setattr(desks.intake, "save", lambda *_: (_ for _ in ()).throw(OSError("the machine stopped")))
    with pytest.raises(OSError):
        desk.change("R-1", {"when": "2024-03-11"})
    monkeypatch.undo()
    assert again(desk).claim("R-1")["when"] == "2024-03-11"
    with open(desk.case / "history.jsonl", "a", encoding="utf-8") as out:
        out.write('{"n": 3, "at"')
    assert again(desk).verify() == [] and len(again(desk).history) == 2


def test_a_new_claim_takes_the_next_number(desk):
    made = desk.enter("R", "The escrow agent had the account open", when="2024-02", basis="the agent's statement", material="yes", issues=["A"])
    assert (made["known_as"], made["id"], made["stated"]["by"]) == ("R-03", "K3", "P1")
    assert desk.state(made) == "none"
    code, out = run(desk.case)
    assert code == 0, out
    assert "K3 (R-03) is material and has nothing that counts, and nothing is proposed" in out
    with pytest.raises(Refused):
        desk.enter("R", "  ")
    with pytest.raises(Refused):
        desk.enter("R", "x", issues=["B"])


def test_a_file_for_a_claim_is_read_and_offered_and_taken_over(desk, tmp_path):
    made = desk.enter("R", "He wrote: «the tranche waits for the audit», and then «we sign on Friday»")
    note = tmp_path / "up.part"
    note.write_text("Hello,\nthe tranche waits for the audit. We will sign in on Friday.\n", encoding="utf-8")
    cid, held = desk.take(note, "note.txt", before="a scan from the deal room", got="2024-03-14")
    assert (cid, held, note.exists()) == ("C3", False, False)
    assert desk.stray() == ["C3"]
    desk.cite("R-03", cid, "note", "line 2")
    assert desk.stray() == []
    look = desk.look("R-03")
    assert look["state"] == "diff" and [m["quote"] for m in look["missing"]] == ["we sign on Friday"]
    offered = [u for u in desk.uses if u["target"] == made["id"]]
    assert [(u["by"], u["disposition"]) for u in offered] == [("P3", "assurance-needed")]
    desk.change("R-03", {"text": "He wrote: «the tranche waits for the audit»"})
    assert desk.state(desk.claim("R-03")) == "new"
    assert desk.look("R-03")["state"] == "ok" and len([u for u in desk.uses if u["target"] == made["id"]]) == 1, "the same words are offered once"
    desk.confirm("R-03", "fact")
    assert next(u for u in desk.uses if u["target"] == made["id"])["disposition"] == "pass"
    assert "confirmed" in desk.claim("R-03")
    desk.change("R-03", {"text": "He wrote that the tranche waits"})
    assert "confirmed" not in desk.claim("R-03"), "what was confirmed is not what stands there now"
    desks.intake.seal(desk.case)
    code, out = run(desk.case)
    assert code == 0, out
    assert again(desk).verify() == []


def test_the_same_file_is_not_taken_twice(desk, tmp_path):
    copy = tmp_path / "again.part"
    shutil.copyfile(tmp_path / "letter.txt", copy)
    assert desk.take(copy, "again.txt") == ("C1", True)
    desk.cite("R-2", "C1", place="line 1")
    with pytest.raises(Refused, match="already has this file"):
        desk.cite("R-2", "C1", place="line 1")


def test_a_file_decided_against_is_not_taken(desk, tmp_path):
    secret = tmp_path / "secret.part"
    secret.write_text("a key")
    settings = yaml.safe_load((desk.case / "case.yaml").read_text(encoding="utf-8"))
    put(desk.case, "case", {**settings, "never_take": [{"sha256": desks.ev.sha256_file(secret), "why": "outside the agreed scope"}]})
    with pytest.raises(Refused, match="outside the agreed scope"):
        again(desk).take(secret, "other name.txt")
    with pytest.raises(Refused, match="outside the agreed scope"):
        desks.intake.take(desk.case, [{"id": "C9", "file": str(secret)}], "P1")
    assert len(list((desk.case / "data").iterdir())) == 2


def test_a_source_taken_away_takes_its_words_along(desk):
    desk.uncite("R-1", "S-1", "another letter")
    assert desk.claim("R-1")["cites"] == [] and [u["id"] for u in desk.uses] == ["U2"]
    line = desk.history[-1]
    assert line["before"]["cite"]["id"] == "S-1" and [u["id"] for u in line["before"]["uses"]] == ["U1"]
    assert desk.cite("R-1", note="the agent's note")["cites"][0]["id"] == "S-2", "the number of a source taken away is not given again"


def test_withdrawn_and_back(desk):
    with pytest.raises(Refused):
        desk.withdraw("R-2", " ")
    desk.withdraw("R-2", "written twice")
    assert "K2" not in run(desk.case)[1].replace("U2", "")
    with pytest.raises(Refused):
        desk.confirm("R-2", "fact")
    desk.restore("R-2")
    assert "withdrawn" not in desk.claim("R-2")


def test_an_assessment_changed_is_nobodys(desk):
    assert desk.claim("R-2")["dispute"]["assessed_by"] == "P1"
    desk.change("R-2", {"favours": "respondent"})
    assert "assessed_by" not in desk.claim("R-2")["dispute"]
    desk.change("R-2", {"contest": "respondent"})
    assert desk.claim("R-2")["dispute"]["contested_by"] == ["P2"]
    desk.change("R-2", {"contest": "claimant"})
    assert desk.claim("R-2")["dispute"]["contested_by"] == ["P4"]
    desk.change("R-2", {"contest": "unproven"})
    assert desk.claim("R-2")["dispute"]["contested_by"] == []
    assert run(desk.case)[0] == 0, run(desk.case)[1]
    for new in ({"favours": "us"}, {"contest": "they will"}):
        with pytest.raises(Refused):
            desk.change("R-2", new)


def test_quotations():
    assert desks.quotations('He said «it is “over” now», "and left" and „noch“; «ab» and «never closed') == ["it is “over” now", "and left"]
    assert desks.quotations("Il écrit : « la tranche est retenue ». 他说「款项暂不支付」。 كتب: «الدفعة محجوزة»، وانتهى. Er schrieb „es wartet“.") == ["la tranche est retenue", "款项暂不支付", "الدفعة محجوزة", "es wartet"]


# The window.

@pytest.fixture
def ask(desk):
    server = ThreadingHTTPServer(("127.0.0.1", 0), BaseException)
    port = server.server_address[1]
    key = window.key_of(desk.case)
    server.RequestHandlerClass = window.handler(desk, key, port)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def one(method, path, body=None, **headers):
        link = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
        sent = {"Cookie": f"tabla={key}", "X-Tabla": "1", **{k.replace("_", "-"): v for k, v in headers.items()}}
        link.request(method, path, body if isinstance(body, (bytes, type(None))) else json.dumps(body).encode(), {k: v for k, v in sent.items() if v is not None})
        answer = link.getresponse()
        data = answer.read()
        link.close()
        return answer.status, json.loads(data) if answer.headers["Content-Type"].startswith("application/json") else data, answer.headers
    one.key, one.port = key, port
    yield one
    server.shutdown()


def test_nobody_else_gets_in(ask, desk):
    if sys.platform != "win32":  # there the folder of the user is what keeps others out, and a file has no such bits
        assert (desk.case / ".window-key").stat().st_mode & 0o77 == 0
    assert ask("GET", "/api/all", Cookie=None)[0] == 403
    assert ask("GET", "/", Cookie="tabla=guess")[0] == 403
    assert ask("GET", "/api/all", Host="evil.example")[0] == 403, "a name that points here is not this machine's"
    assert ask("GET", f"/?key={ask.key}", Host="evil.example")[0] == 403
    assert ask("POST", "/api/change", {"id": "R-1", "new": {"when": "2020"}}, X_Tabla=None)[0] == 403, "a form on another page cannot send this header"
    assert desk.claim("R-1")["when"] == "2024-03-10"
    status, _, headers = ask("GET", f"/?key={ask.key}", Cookie=None)
    assert status == 303 and "HttpOnly" in headers["Set-Cookie"] and "SameSite=Strict" in headers["Set-Cookie"]
    status, page, headers = ask("GET", "/")
    assert status == 200 and "default-src 'none'" in headers["Content-Security-Policy"]
    assert b"http://" not in page.replace(b"http://www.w3.org/2000/svg", b"") and b"https://" not in page, "the page loads nothing from elsewhere"


def test_the_round_of_a_fact_through_the_window(ask, desk):
    assert [f["id"] for f in ask("GET", "/api/all")[1]["facts"]] == ["R-1", "R-2"]
    fact = ask("POST", "/api/enter", {"letters": "R", "text": "He said «we ship on Friday»", "when": "2024-04-01", "contest": "unproven", "caveats": "from memory"})[1]
    assert (fact["id"], fact["contest"], fact["caveats"], fact["state"]) == ("R-03", "unproven", "from memory", "none")
    sent = ask("POST", "/api/file?name=%D8%B1%D8%B3%D8%A7%D9%84%D8%A9.txt&access=personal", b"We ship on Friday, he said: we ship on Friday.")[1]
    assert sent == {"carrier": "C3", "name": "رسالة.txt", "held": False}
    assert ask("GET", "/api/all")[1]["stray"] == [{"id": "C3", "name": "رسالة.txt"}]
    fact = ask("POST", "/api/cite", {"id": "R-03", "carrier": "C3", "place": "line 1"})[1]
    assert fact["state"] == "new"
    fact = ask("POST", "/api/look", {"id": "R-03"})[1]
    assert fact["state"] == "ok" and fact["found"][0]["file"] == "رسالة.txt"
    fact = ask("POST", "/api/confirm", {"id": "R-03", "what": "fact", "stamp": fact["stamp"]})[1]
    assert fact["confirmed"] and fact["found"][0]["taken"]
    status, error, _ = ask("POST", "/api/change", {"id": "R-03", "new": {"text": "x"}, "stamp": "old"})
    assert status == 409 and "has changed since" in error["error"]
    assert [line["what"] for line in fact["history"]] == ["confirm", "cite", "change", "enter"]
    assert ask("GET", "/api/recent")[1][0]["what"] == "confirm"
    assert ask("POST", "/api/nothing", {"id": "R-03"})[0] == 409 and ask("GET", "/api/fact/R-99")[0] == 404
    assert ask("POST", "/api/change", b"[]")[0] == 400


def test_files_are_shown_as_words_and_in_parts(ask, desk, tmp_path):
    page = b"<script>alert(1)</script><p>Hello</p>"
    ask("POST", "/api/file?name=page.html", page)
    status, body, headers = ask("GET", "/file/C3")
    assert headers["Content-Type"].startswith("text/plain") and b"script" not in body and b"Hello" in body
    ask("POST", "/api/file?name=talk.mp4", bytes(range(256)) * 10)
    status, body, headers = ask("GET", "/file/C4", Range="bytes=250-259")
    assert status == 206 and body == bytes([250, 251, 252, 253, 254, 255, 0, 1, 2, 3]) and headers["Content-Range"] == "bytes 250-259/2560"
    assert ask("GET", "/file/../case.yaml")[0] == 404 and ask("GET", "/file/C99")[0] == 404
    assert ask("POST", "/api/file?name=empty.txt", b"")[0] == 409
    assert not list((desk.case / "inbox").iterdir())


def test_verify_from_the_command_line(desk):
    tool = [sys.executable, str(ROOT / "tools" / "desk.py"), "verify", str(desk.case)]
    done = subprocess.run(tool, capture_output=True, text=True)
    assert done.returncode == 0 and "2 claims as they were left" in done.stdout
    put(desk.case, "claims", [])
    assert subprocess.run(tool, capture_output=True, text=True).returncode == 1
