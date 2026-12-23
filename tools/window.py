"""The window of a dispute: the register in a browser on this machine, with everything the desk does.

    python tools/window.py CASE [--port 8377] [--no-browser]

It listens on 127.0.0.1 only and needs no network. The page opens with a key that is kept beside the case, so
another page in the same browser, or another user of the machine, gets nothing. What it shows of a file is the
copy in the case; the page loads nothing from anywhere else.
"""

import argparse
import hmac
import json
import mimetypes
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import traceback
import urllib.error
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

import desk as desks
import intake
from intake import Refused
from say import LANGUAGES, RIGHT_TO_LEFT, WORDS, into, say, wanted

PAGE = Path(__file__).with_name("window.html")
SHOWN = (".pdf", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".mp4", ".m4v", ".mov", ".webm", ".mp3", ".m4a", ".wav")  # what a browser shows itself
READABLE = (".txt", ".md", ".csv", ".log", ".json", ".ics", ".eml", ".html", ".htm", ".xml", ".yaml", ".yml")  # shown as the words they hold
LARGE = 30_000_000


def key_of(case):
    path = Path(case) / ".window-key"
    if not path.exists():
        with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as out:
            out.write(secrets.token_urlsafe(24))
    return path.read_text().strip()


def place_of(at):
    for name in ("page", "time", "sheet"):
        if name in at:
            return say(f"at_{name}", n=at[name])
    return say("at_letter") if "message_id" in at else say("at_entry") if "uid" in at else ""


def page(language, nonce, written="en"):
    """The page in one language: its words come with it, and the one sentence it writes into the history, in the language of the case."""
    given = {"language": language, "back_why": WORDS[written]["back_why"], "names": {code: name for code, (name, *_) in LANGUAGES.items()}, "words": WORDS[language]}
    text = PAGE.read_text(encoding="utf-8").replace("NONCE", nonce)
    text = text.replace('lang="en" dir="ltr"', f'lang="{language}" dir="{"rtl" if language in RIGHT_TO_LEFT else "ltr"}"', 1)
    return text.replace('"GIVEN"', json.dumps(given, ensure_ascii=False).replace("<", "\\u003c"), 1)


class View:
    """What the page is told about a desk, in the language it is read in."""

    def __init__(self, desk, language):
        self.desk, self.language = desk, language

    def card(self, c, touched=()):
        d = c.get("dispute", {})
        return {"id": c.get("known_as", c["id"]), "when": c.get("when", ""), "text": c["text"], "state": self.desk.state(c), "material": d.get("material", "unclear"),
                "favours": d.get("favours", "unclear"), "contest": d.get("contest", ""), "issues": d.get("issues", []), "caveats": c.get("caveats", ""),
                "confirmed": c.get("confirmed", {}).get("at", ""), "assessed": "assessed_by" in d, "withdrawn": c.get("withdrawn", {}).get("why", ""),
                "new": "stated" in c, "touched": c.get("known_as", c["id"]) in touched}

    def all(self):
        desk = self.desk
        touched = {line["about"] for line in desk.history if line["what"] in ("change", "cite", "uncite")}
        names = {c["id"]: c["name"] for c in desk.evidence["carriers"]}
        return {"title": desk.settings["title"], "issues": desk.settings.get("issues", {}), "series": desk.settings.get("series", {}),
                "facts": [self.card(c, touched) for c in desk.claims], "stray": [{"id": cid, "name": names[cid]} for cid in desk.stray()],
                "wrong": [into(self.language, w) for w in desk.verify()]}

    def fact(self, known):
        desk = self.desk
        c = desk.claim(known)
        files = {f["id"]: f for f in desk.evidence["carriers"]}
        of = {x["id"]: x for x in desk.excerpts}
        kind = lambda cid: Path(files[cid]["path"]).suffix.lower() if "path" in files[cid] else ""
        opens = lambda cid: "page" if kind(cid) in SHOWN + READABLE and kind(cid) != ".mbox" else "" if kind(cid) in ("", ".mbox") else "system" if sys.platform == "darwin" else "page"
        found = [{"text": of[u["excerpt"]]["text"], "file": files[of[u["excerpt"]]["carrier"]]["name"], "carrier": of[u["excerpt"]]["carrier"], "open": opens(of[u["excerpt"]]["carrier"]),
                  "place": into(self.language, place_of(of[u["excerpt"]]["at"])), "page": str(of[u["excerpt"]]["at"].get("page", "")).split("-")[0], "taken": u["by"] != desk.model, "ocr": "transcribed_by" in of[u["excerpt"]]}
                 for u in desk.uses if u["target"] == c["id"]]
        known_check = desk.checks.get(c["id"], {})
        fresh = known_check.get("sum") == desk.sum(c)
        name = lambda k: k.get("known_as", k["id"])
        same = [name(k) for k in desk.claims if c.get("event") and k.get("event") == c["event"] and k["id"] != c["id"]]
        see = [x for x in c.get("see", []) if x not in same]
        cites = [{**s, **({"file": files[s["carrier"]]["name"], "access": files[s["carrier"]]["access"], "open": opens(s["carrier"])} if "carrier" in s else {})} for s in c.get("cites", [])]
        lines = [{k: line[k] for k in ("n", "at", "what", "before", "after", "why") if k in line} for line in desk.history if line.get("about") == c.get("known_as", c["id"])]
        return {**self.card(c), "stamp": desks.digest(c), "basis": c.get("basis", ""), "cites": cites, "found": found, "missing": known_check.get("missing", []) if fresh else [],
                "unread": [files[x]["name"] for x in known_check.get("unread", [])] if fresh else [], "same": same, "see": see,
                "register": c.get("register", {}), "history": lines[::-1]}

    def recent(self):
        names = {c["id"]: c["name"] for c in self.desk.evidence["carriers"]}
        return [{**{k: line[k] for k in ("n", "at", "what", "about", "before", "after", "why") if k in line}, "name": names.get(line.get("about"), "")} for line in self.desk.history[:0:-1][:200]]


def handler(desk, key, port):
    hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}

    def sealed():
        """The manifest over the new list of files, with a trial stamp. A real one is asked for by hand, and is not written over."""
        with desk.lock:
            desk.settings = intake.load(desk.case, "case")  # a real stamp may have been asked for since the window opened
            if not desk.settings.get("timestamp", {}).get("test"):
                return
            try:
                intake.seal(desk.case)
                desk.settings = intake.load(desk.case, "case")
            except (Refused, OSError, subprocess.SubprocessError) as error:
                print(into(desk.language, say("not_sealed", error=error)), file=sys.stderr)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version, sys_version = "tabla", ""

        def log_message(self, *_):
            pass

        def send(self, code, body, kind="application/json; charset=utf-8", **more):
            body = body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False).encode()
            self.send_response(code)
            for name, value in {"Content-Type": kind, "Content-Length": str(len(body)), "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
                                "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY", **more}.items():
                self.send_header(name.replace("_", "-"), value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def cookie(self, name):
            given = re.search(rf"(?:^|;\s*){name}=([^;]+)", self.headers.get("Cookie", ""))
            return given[1] if given else ""

        def allowed(self):
            return self.headers.get("Host") in hosts and hmac.compare_digest(self.cookie("tabla").encode(), key.encode())

        @property
        def language(self):
            """What the reader chose in the page, else the language of the case, else what the browser asks for."""
            chosen = self.cookie("tabla_language")
            return chosen if chosen in LANGUAGES else intake.language_of(desk.settings) or wanted(self.headers.get("Accept-Language")) or "en"

        def refuse(self, code, said):
            return self.send(code, {"error": into(self.language, said)})

        def do_GET(self):
            at = urlsplit(self.path)
            if at.path == "/alive" and self.headers.get("Host") in hosts:
                return self.send(200, {"tabla": True})
            if at.path == "/" and self.headers.get("Host") in hosts and hmac.compare_digest(parse_qs(at.query).get("key", [""])[0].encode(), key.encode()):
                return self.send(303, b"", "text/plain", Location="/", Set_Cookie=f"tabla={key}; HttpOnly; SameSite=Strict; Path=/; Max-Age=31536000")
            if not self.allowed():
                return self.send(403, into(self.language, say("needs_key")).encode(), "text/plain; charset=utf-8")
            view = View(desk, self.language)
            try:
                if at.path == "/":
                    nonce = secrets.token_urlsafe(12)
                    return self.send(200, page(self.language, nonce, desk.language).encode(), "text/html; charset=utf-8", Content_Security_Policy=
                                     f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
                if at.path == "/api/all":
                    with desk.lock:
                        return self.send(200, view.all())
                if at.path == "/api/recent":
                    return self.send(200, view.recent())
                if at.path.startswith("/api/fact/"):
                    with desk.lock:
                        return self.send(200, view.fact(unquote(at.path[10:])))
                if at.path.startswith("/file/"):
                    return self.file(unquote(at.path[6:]))
            except Refused as error:
                return self.refuse(404, error)
            except (BrokenPipeError, ConnectionResetError):
                return None
            self.refuse(404, say("nothing_here"))

        do_HEAD = do_GET

        def file(self, cid):
            carrier = next((c for c in desk.evidence["carriers"] if c["id"] == cid and "path" in c), None)
            path = desk.case / "data" / carrier["path"] if carrier else None
            if path is None or not path.is_file():
                raise Refused(say("no_such_file"))
            kind = path.suffix.lower()
            if kind in READABLE:  # never as a page of its own: what came from outside is shown as words
                said = "\n\n".join(p["text"] for p in desk.text_of(cid)) or path.read_text(encoding="utf-8", errors="replace")
                return self.send(200, said.encode()[:LARGE], "text/plain; charset=utf-8")
            size, first, last, code = path.stat().st_size, 0, None, 200
            asked = re.fullmatch(r"bytes=(\d+)-(\d*)", self.headers.get("Range", ""))
            if asked and int(asked[1]) < size and int(asked[2] or size) >= int(asked[1]):  # a recording is played from the middle
                first, last, code = int(asked[1]), min(int(asked[2] or size - 1), size - 1), 206
            last = size - 1 if last is None else last
            self.send_response(code)
            shown = kind in SHOWN
            for name, value in {"Content-Type": (mimetypes.guess_type(path.name)[0] if shown else None) or "application/octet-stream", "Content-Length": str(last - first + 1),
                                "Accept-Ranges": "bytes", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
                                "Content-Disposition": "inline" if shown else f"attachment; filename={cid}{kind}", **({"Content-Range": f"bytes {first}-{last}/{size}"} if code == 206 else {})}.items():
                self.send_header(name, value)
            self.end_headers()
            if self.command == "HEAD":
                return None
            with open(path, "rb") as source:
                source.seek(first)
                left = last - first + 1
                while left > 0 and (part := source.read(min(left, 1 << 20))):
                    self.wfile.write(part)
                    left -= len(part)

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            if not self.allowed() or self.headers.get("X-Tabla") != "1":  # a header no other page can send without asking first
                self.close_connection = True
                return self.refuse(403, say("needs_key"))
            at = urlsplit(self.path)
            try:
                if at.path == "/api/file":
                    return self.send(200, self.receive(length, {k: v[0] for k, v in parse_qs(at.query).items()}))
                if length > 5_000_000:
                    self.close_connection = True
                    raise Refused(say("too_long"))
                asked = json.loads(self.rfile.read(length) or b"{}")
                return self.send(200, self.act(at.path.removeprefix("/api/"), asked))
            except Refused as error:
                return self.refuse(409, error)
            except (KeyError, TypeError, ValueError, AttributeError) as error:
                return self.refuse(400, say("not_understood", error=repr(error)))
            except (BrokenPipeError, ConnectionResetError):
                return None
            except Exception as error:  # the page must say that nothing was saved, whatever the reason
                traceback.print_exc()
                return self.refuse(500, say("not_saved", error=error))

        def act(self, word, a):
            stamp = a.get("stamp")
            if word == "change":
                desk.change(a["id"], a["new"], a.get("why"), stamp)
            elif word == "enter":
                a["id"] = desk.enter(a["letters"], a["text"], a.get("when", ""), a.get("basis", ""), a.get("why"), **{k: a[k] for k in ("material", "favours", "issues") if k in a})["known_as"]
                more = {k: a[k] for k in ("contest", "caveats") if a.get(k)}
                if more:
                    desk.change(a["id"], more)
            elif word == "confirm":
                desk.confirm(a["id"], a["what"], stamp)
            elif word == "cite":
                desk.cite(a["id"], a.get("carrier"), a.get("kind", ""), a.get("place", ""), a.get("note", ""), stamp)
            elif word == "uncite":
                desk.uncite(a["id"], a["source"], a.get("why"), stamp)
            elif word == "withdraw":
                desk.withdraw(a["id"], a.get("why", ""), stamp)
            elif word == "restore":
                desk.restore(a["id"], stamp)
            elif word == "look":
                desk.look(a["id"])
            elif word == "show":  # a file the browser does not show, in the program the system has for it
                carrier = next((c for c in desk.evidence["carriers"] if c["id"] == a["carrier"] and "path" in c), None)
                if carrier is None or sys.platform != "darwin":
                    raise Refused(say("cannot_open"))
                subprocess.run(["open", str(desk.case / "data" / carrier["path"])], check=False)
                return {}
            else:
                raise Refused(say("no_such_action"))
            with desk.lock:
                return View(desk, self.language).fact(a["id"])

        def receive(self, length, q):
            """A file comes in as it is read, never whole in memory: a recording may be larger than that."""
            inbox = desk.case / "inbox"
            inbox.mkdir(exist_ok=True, mode=0o700)
            if not length:
                raise Refused(say("file_empty"))
            if length * 2 > shutil.disk_usage(inbox).free:
                self.close_connection = True
                raise Refused(say("no_room"))
            half = inbox / f"{secrets.token_hex(8)}.part"
            try:
                with open(half, "wb") as out:
                    left = length
                    while left > 0:
                        part = self.rfile.read(min(left, 1 << 20))
                        if not part:
                            raise Refused(say("not_whole"))
                        out.write(part)
                        left -= len(part)
                cid, held = desk.take(half, q.get("name", "file"), q.get("via", ""), q.get("access", "confidential"), q.get("before", ""), q.get("got", ""))
            finally:
                half.unlink(missing_ok=True)
            if not held:
                threading.Thread(target=sealed, daemon=True).start()
            name = next(c["name"] for c in desk.evidence["carriers"] if c["id"] == cid)
            return {"carrier": cid, "name": name, "held": held}

    return Handler


def alive(port):
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(f"http://127.0.0.1:{port}/alive", timeout=2) as answer:
            return json.loads(answer.read()).get("tabla") is True
    except (OSError, ValueError, urllib.error.URLError):
        return False


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("case", type=Path)
    parser.add_argument("--port", type=int, default=8377)
    parser.add_argument("--no-browser", action="store_true")
    a = parser.parse_args(argv)
    key = key_of(a.case)
    address = f"http://127.0.0.1:{a.port}/?key={key}"
    if alive(a.port):  # the window is open already: show it again
        webbrowser.open(address)
        return 0
    try:
        examiner = intake.load(a.case, "case").get("examiner")
        if not examiner:
            raise Refused("case.yaml names no examiner")
        desk = desks.Desk(a.case, examiner)
    except Refused as error:
        print(f"refused: {error}", file=sys.stderr)
        return 2
    server = ThreadingHTTPServer(("127.0.0.1", a.port), handler(desk, key, a.port))
    server.daemon_threads = True
    print(into(desk.language, say("is_open", address=address if a.no_browser else f"http://127.0.0.1:{a.port}")))
    if not a.no_browser:
        webbrowser.open(address)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
