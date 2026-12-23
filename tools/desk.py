"""The desk of a dispute: a person adds files, corrects claims, enters new ones and confirms them.

    python tools/desk.py open CASE --by P1       start the history of a case that has none
    python tools/desk.py verify CASE             whether the history is whole and the claims are as it left them

`history.jsonl` beside the records holds one line for every change: who, when, what it was before, what it is
now, and why. A line holds the hash of the line before it and its own, so a line cannot be taken out or changed
without the next one showing it; and it holds the claim as the change left it, so a change made past the desk
shows as well. It is not signed and not time-stamped: whoever holds the folder can write the whole of it anew.
For that there is the journal (docs/event-format.md), which does not hold disputes yet.

A line is written before the records are: if the machine stops in between, the next opening finishes the change.
It cannot tell that from a hand change to the claim of the last change, and writes that over as well.
"""

import argparse
import collections
import hashlib
import json
import mimetypes
import os
import re
import sys
import threading
from pathlib import Path

import evidence as ev
import intake
import texts
from intake import Refused
from say import WORDS, say

OPEN = {"«": "»", "‹": "›", "“": "”", "”": "“”", "„": "“”", '"': '"', "＂": "＂", "「": "」", "『": "』"}  # a mark, and what closes it
ACCESS = ("confidential", "personal", "privileged")
MATERIAL, FAVOURS = ("yes", "no", "unclear"), ("claimant", "respondent", "neutral", "unclear")
INCH = re.compile("[0-9A-Za-z\u00c0-\u024f\u0370-\u03ff\u0400-\u04ff\u1f00-\u1fff]")  # after one of these ” is an inch or a stray, and opens nothing
CONTEST = ("undisputed", "respondent", "claimant", "unproven", "unclear")
SHORT = 5  # letters of a quotation below which looking it up says nothing; a Chinese character counts for two


def digest(value):
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def quotations(text):
    """What stands between quotation marks, the outermost ones; a mark that never closes opens nothing."""
    skip = set()
    while True:
        found, stack = [], []
        for i, ch in enumerate(text):
            if i in skip:
                continue
            if stack and ch in stack[-1][1]:
                _, _, start = stack.pop()
                if not stack:
                    found.append(text[start + 1:i].strip(" \u00a0\u202f.,;\u037e·\u0387،؛。，；"))
            elif ch in OPEN and not (ch == "”" and i and INCH.match(text[i - 1])):
                stack.append((ch, OPEN[ch], i))
        if not stack:
            return [q for q in dict.fromkeys(found) if texts.weight(texts.close(q, "text")) >= SHORT]
        skip.add(stack[0][2])


class Desk:
    def __init__(self, case, by, languages=None):
        self.case, self.by, self.lock = Path(case), by, threading.RLock()
        self.settings = intake.load(self.case, "case")
        self.language = intake.language_of(self.settings) or "en"
        self.languages = languages or intake.languages_of(self.settings)
        if self.settings["profile"] != "dispute":
            raise Refused("the desk is for a dispute")
        self.read()
        intake.person(self.evidence, by)
        self.model = next((a["id"] for a in self.evidence["actors"] if a["kind"] == "model"), None)
        self.history = self.lines()
        if not self.history:
            self.write("open", None, {"claims": {c["id"]: digest(c) for c in self.claims}})
        else:
            self.finish()
        self.pieces = {}

    def writes(self, key):
        """A sentence for the records, in the language of the case."""
        return WORDS[self.language][f"writes_{key}"]

    def read(self):
        self.evidence = intake.load(self.case, "evidence")
        self.claims, self.excerpts, self.uses = (intake.load(self.case, n, []) for n in ("claims", "excerpts", "uses"))
        self.checks = json.loads(p.read_text(encoding="utf-8")) if (p := self.case / "checks.json").exists() else {}

    # The history.

    def lines(self):
        path = self.case / "history.jsonl"
        if not path.exists():
            return []
        raw = path.read_bytes()
        if raw and not raw.endswith(b"\n"):  # the machine stopped in the middle of a line: nothing followed it
            raw = raw[:raw.rfind(b"\n") + 1]
            path.write_bytes(raw)
        return [json.loads(line) for line in raw.decode("utf-8").splitlines()]

    def write(self, what, about, more, why=None):
        line = {"n": len(self.history) + 1, "at": intake.now(), "by": self.by, "what": what, **({"about": about} if about else {}), **more,
                **({"why": why} if why else {}), "prev": self.history[-1]["sum"] if self.history else ""}
        line["sum"] = digest(line)
        with open(self.case / "history.jsonl", "a", encoding="utf-8") as out:
            out.write(json.dumps(line, ensure_ascii=False, sort_keys=True) + "\n")
            out.flush()
            os.fsync(out.fileno())
        self.history.append(line)
        return line

    def finish(self):
        """The last change, if the records do not show it yet."""
        line = self.history[-1]
        if "claim" in line and self.find(line["claim"]["id"]) != line["claim"]:
            before = self.left()
            before.pop(line["claim"]["id"], None)
            if all(digest(c) == before.get(c["id"], digest(c)) for c in self.claims):
                self.put(line["claim"])

    def left(self):
        """The hash every claim was left with, by the history."""
        was = {}
        for line in self.history:
            was.update(line.get("claims", {}))
            if "claim" in line:
                was[line["claim"]["id"]] = digest(line["claim"])
        return was

    def verify(self):
        wrong, prev = [], ""
        for n, line in enumerate(self.history, 1):
            rest = {k: v for k, v in line.items() if k != "sum"}
            if line["n"] != n or line["prev"] != prev or digest(rest) != line["sum"]:
                wrong.append(say("line_changed", n=n))
            prev = line["sum"]
        was, now = self.left(), {c["id"]: digest(c) for c in self.claims}
        for kid in sorted(set(was) | set(now), key=lambda k: int(k[1:])):
            if was.get(kid) != now.get(kid):
                wrong.append(say("past_changed" if kid in was and kid in now else "past_gone" if kid in was else "past_entered", id=kid))
        return wrong

    # The records.

    def find(self, known):
        return next((c for c in self.claims if known in (c["id"], c.get("known_as"))), None)

    def claim(self, known):
        found = self.find(known)
        if found is None:
            raise Refused(say("no_fact", id=known))
        return json.loads(json.dumps(found))

    def put(self, claim):
        at = next((n for n, c in enumerate(self.claims) if c["id"] == claim["id"]), None)
        if at is None:
            self.claims.append(claim)
        else:
            self.claims[at] = claim
        intake.save(self.case, "claims", self.claims)

    def store(self, what, claim, before, after, why=None):
        self.write(what, claim.get("known_as", claim["id"]), {"before": before, "after": after, "claim": claim}, why)
        self.put(claim)
        return claim

    def seen(self, claim, stamp):
        """A person changes what is there now, not what was there when the page was opened."""
        if stamp and stamp != digest(claim):
            raise Refused(say("stale"))

    def change(self, known, new, why=None, stamp=None):
        with self.lock:
            claim = self.claim(known)
            self.seen(claim, stamp)
            before, after = {}, {}
            assessed = claim.setdefault("dispute", {})
            for key, value in new.items():
                value = value.strip() if isinstance(value, str) else value
                if key in ("text", "when", "basis", "caveats"):
                    if key == "text" and not value:
                        raise Refused(say("no_text"))
                    place = claim
                elif key in ("material", "favours", "issues", "contest"):
                    self.allowed(key, value)
                    place = assessed
                else:
                    raise Refused(f"{key} is not changed here")
                old = place.get(key, [] if key == "issues" else "")
                if old == value:
                    continue
                before[key], after[key] = old, value
                if value in ("", []):
                    place.pop(key, None)
                else:
                    place[key] = value
                if key == "contest":
                    assessed["contested_by"] = self.contested(value)
                if key in ("text", "when", "basis"):
                    claim.pop("confirmed", None)
                if key in ("material", "favours", "issues", "contest"):
                    assessed.pop("assessed_by", None)
            return self.store("change", claim, before, after, why) if after else claim

    def allowed(self, key, value):
        good = {"material": lambda v: v in MATERIAL, "favours": lambda v: v in FAVOURS, "contest": lambda v: v == "" or v in CONTEST,
                "issues": lambda v: isinstance(v, list) and len(set(v)) == len(v) and set(v) <= set(self.settings.get("issues", {}))}[key]
        if not good(value):
            raise Refused(f"{key}: {value} is not one of the values")

    def contested(self, contest):
        """The party that contests it, if that is what the value says."""
        return [a["id"] for a in self.evidence["actors"] if a.get("side") == contest][:1]

    def enter(self, letters, text, when="", basis="", why=None, **assessed):
        """A new claim, under the next number of its kind."""
        with self.lock:
            text = text.strip()
            if not text:
                raise Refused(say("no_text"))
            if not re.fullmatch(r"[A-Z]{1,4}", letters):
                raise Refused(say("letters"))
            for key, value in assessed.items():
                self.allowed(key, value)
            number = max((int(m[1]) for c in self.claims if (m := re.fullmatch(letters + r"-(\d+)", c.get("known_as", "")))), default=0) + 1
            claim = {"id": f"K{intake.following(self.claims, 'K')}", "text": text, "kind": "state", "stated": {"by": self.by, "at": intake.now()}, "findings": [],
                     "refuted_if": self.writes("refuted_if"), "known_as": f"{letters}-{number:02}",
                     **({"when": when.strip()} if when.strip() else {}), **({"basis": basis.strip()} if basis.strip() else {}), "cites": [],
                     "dispute": {"material": "unclear", "contested_by": [], "favours": "unclear", "issues": [], **assessed}}
            return self.store("enter", claim, {}, {"text": text}, why)

    def confirm(self, known, what, stamp=None):
        """A person stands behind the claim as it now reads, with what was found for it, or behind its assessment."""
        with self.lock:
            claim = self.claim(known)
            self.seen(claim, stamp)
            if "withdrawn" in claim:
                raise Refused(say("withdrawn_not_confirmed"))
            if what == "assessment":
                claim.setdefault("dispute", {})["assessed_by"] = self.by
                return self.store("confirm", claim, {}, {"assessed_by": self.by})
            offered = [u["id"] for u in self.uses if u["target"] == claim["id"] and u["by"] == self.model]
            if offered:
                intake.confirm(self.case, offered, self.by, "pass")
                self.read()
            claim["confirmed"] = {"by": self.by, "at": intake.now()}
            return self.store("confirm", claim, {}, {"confirmed": claim["confirmed"], "uses": offered})

    def withdraw(self, known, why, stamp=None):
        with self.lock:
            claim = self.claim(known)
            self.seen(claim, stamp)
            if not why.strip():
                raise Refused(say("say_why"))
            claim["withdrawn"] = {"by": self.by, "at": intake.now(), "why": why.strip()}
            claim.pop("confirmed", None)
            return self.store("withdraw", claim, {}, {"withdrawn": True}, why.strip())

    def restore(self, known, stamp=None):
        with self.lock:
            claim = self.claim(known)
            self.seen(claim, stamp)
            if claim.pop("withdrawn", None) is None:
                raise Refused(say("not_withdrawn"))
            return self.store("restore", claim, {"withdrawn": True}, {})

    # Files.

    def take(self, path, name, via="", access="confidential", before="", got=""):
        """A file into the case: the id of its carrier, and whether it was there already."""
        with self.lock:
            sha = ev.sha256_file(path)
            held = next((c for c in self.evidence["carriers"] if c.get("sha256") == sha), None)
            if held:
                return held["id"], True
            never = next((n["why"] for n in self.settings.get("never_take", []) if n["sha256"] == sha), None)
            if never:
                raise Refused(say("never_taken", why=never))
            if access not in ACCESS:
                raise Refused(f"{access} is not a kind of access")
            if got and not re.fullmatch(r"\d{4}(-\d{2}(-\d{2})?)?", got):
                raise Refused(say("received_form"))
            cid = f"C{intake.following(self.evidence['carriers'], 'C')}"
            name = re.sub(r"[\x00-\x1f/\\]", "_", name)[-200:] or "file"
            kind = mimetypes.guess_type(name)[0] or "application/octet-stream"
            usual = collections.Counter(c["obtain"] for c in self.evidence["carriers"] if "obtain" in c).most_common(1)
            item = {"id": cid, "name": name, "kind": "file", "media_type": kind, "origin": "original", "access": access, "held_by": self.by, "obtain": usual[0][0] if usual else self.writes("obtain"),
                    "obtained": {"from": self.by, "via": via.strip() or self.writes("via"), "at": got or intake.now()[:10], "by": self.by,
                                 "before_intake": before.strip() or self.writes("before")}, "file": str(path)}
            shown = Path(path).with_name(f"{cid}{Path(name).suffix}")  # the suffix says how the file is read
            os.replace(path, shown)
            try:
                intake.take(self.case, [{**item, "file": str(shown)}], self.by)
            finally:
                shown.unlink(missing_ok=True)
            self.read()
            self.write("take", cid, {"after": {"name": name, "sha256": sha, "access": access, "via": item["obtained"]["via"]}})
            return cid, False

    def cite(self, known, cid=None, kind="", place="", note="", stamp=None):
        """Where a claim can be seen: a file of the case, or a person's word when there is none."""
        with self.lock:
            claim = self.claim(known)
            self.seen(claim, stamp)
            carrier = next((c for c in self.evidence["carriers"] if c["id"] == cid), None)
            if cid and carrier is None:
                raise Refused(say("no_such_file"))
            if cid and any(c.get("carrier") == cid and c.get("place", "") == place.strip() for c in claim.get("cites", [])):
                raise Refused(say("cited_already"))
            if not cid and not note.strip():
                raise Refused(say("file_or_note"))
            number = max((int(c["id"][2:]) for k in self.claims for c in k.get("cites", [])), default=0)
            number = max([number] + [int(cite["id"][2:]) for line in self.history for cite in (line.get("before", {}).get("cite"), line.get("after", {}).get("cite")) if cite]) + 1  # never the number of one taken away
            row = {"id": f"S-{number}", "kind": kind.strip() or (WORDS[self.language]["file"] if cid else self.writes("testimony")), **({"carrier": cid} if cid else {}),
                   **({"place": place.strip()} if place.strip() else {}), **({"note": note.strip()} if note.strip() else {})}
            claim.setdefault("cites", []).append(row)
            claim.pop("confirmed", None)
            return self.store("cite", claim, {}, {"cite": row})

    def uncite(self, known, sid, why=None, stamp=None):
        with self.lock:
            claim = self.claim(known)
            self.seen(claim, stamp)
            row = next((c for c in claim.get("cites", []) if c["id"] == sid), None)
            if row is None:
                raise Refused(say("no_such_source", id=sid))
            claim["cites"].remove(row)
            claim.pop("confirmed", None)
            left = {c.get("carrier") for c in claim["cites"]}
            if row.get("carrier") and row["carrier"] not in left:
                of = {x["id"]: x["carrier"] for x in self.excerpts}
                kept = [u for u in self.uses if not (u["target"] == claim["id"] and of[u["excerpt"]] == row["carrier"])]
                if len(kept) < len(self.uses):
                    gone = [u for u in self.uses if u not in kept]
                    self.uses = kept
                    claim = self.store("uncite", claim, {"cite": row, "uses": gone}, {}, why)
                    intake.save(self.case, "uses", self.uses)
                    return claim
            return self.store("uncite", claim, {"cite": row}, {}, why)

    def stray(self):
        """Files that were added here and that no claim cites yet."""
        added = [line["about"] for line in self.history if line["what"] == "take"]
        cited = {c.get("carrier") for k in self.claims for c in k.get("cites", [])}
        return [cid for cid in added if cid not in cited]

    # Quotations.

    def sum(self, claim):
        return digest([claim["text"], sorted(c["carrier"] for c in claim.get("cites", []) if "carrier" in c)])

    def state(self, claim):
        """What is known about the words of a claim: ok, diff, none (no file), void (nothing quoted), or new (not looked up)."""
        if not any("carrier" in c for c in claim.get("cites", [])):
            return "none"
        known = self.checks.get(claim["id"])
        return known["state"] if known and known["sum"] == self.sum(claim) else "new"

    def text_of(self, cid):
        if cid not in self.pieces:
            carrier = next(c for c in self.evidence["carriers"] if c["id"] == cid)
            if len(self.pieces) > 6:
                self.pieces.pop(next(iter(self.pieces)))
            self.pieces[cid] = texts.kept(self.case, carrier, self.languages) if "path" in carrier else []
        return self.pieces[cid]

    def look(self, known):
        """Look the quotations of a claim up in its files; what is found is offered by the model for a person to take over."""
        claim = self.claim(known)
        files = list(dict.fromkeys(c["carrier"] for c in claim.get("cites", []) if "carrier" in c))
        of = {x["id"]: x for x in self.excerpts}
        there = {(of[u["excerpt"]]["carrier"], texts.close(part, "text")) for u in self.uses if u["target"] == claim["id"] for part in texts.split(of[u["excerpt"]]["text"])}
        found, missing, unread = [], [], []
        read = {}
        for cid in files:
            try:
                read[cid] = self.text_of(cid)
            except Exception as error:  # a file nothing here can read is still a file of the case
                read[cid] = []
                print(f"{cid}: {error}", file=sys.stderr)
            if not read[cid] or any(p["how"] == "unread" for p in read[cid]):
                unread.append(cid)
        for q in quotations(claim["text"]):
            if any((cid, texts.close(q, "text")) in there for cid in files):
                continue
            hit = next(((cid, at[0]) for cid in files if (at := texts.find(q, read[cid]))), None)
            if hit:
                found.append((q, *hit))
                continue
            near = max((n for cid in files for part in texts.split(q) if (n := texts.nearest(part, [p for p in read[cid] if len(p["text"]) < 200_000]))), key=lambda n: n[0], default=None)
            missing.append({"quote": q, **({"near": near[2]} if near else {})})
        with self.lock:
            if self.sum(self.claim(known)) != self.sum(claim):
                return self.look(known)
            if found and self.model:
                self.offer(claim, found)
            quoted = bool(quotations(claim["text"]))
            self.checks[claim["id"]] = {"sum": self.sum(claim), "state": "diff" if missing else "ok" if quoted else "void", "missing": missing,
                                        **({"unread": unread} if unread else {}), "at": intake.now()}
            half = self.case / "checks.new"
            half.write_text(json.dumps(self.checks, ensure_ascii=False), encoding="utf-8")
            half.replace(self.case / "checks.json")
        return self.checks[claim["id"]]

    def offer(self, claim, found):
        failed = intake.fixity(self.case, self.evidence, self.by, {cid for _, cid, _ in found})
        moment = intake.now()
        for q, cid, at in found:
            if cid in failed:
                continue
            name = next(c["name"] for c in self.evidence["carriers"] if c["id"] == cid)
            eid = next((s["id"] for s in self.evidence["sources"] if s["carried_by"] == [cid] and s["name"] == name), None)
            if eid is None:
                eid = f"E{intake.following(self.evidence['sources'], 'E')}"
                self.evidence["sources"].append({"id": eid, "name": name, "method": "examine", "origin": "unclear", "printed_as": [],
                                                 **({"as_of": at[0]["date"]} if len(at) == 1 and re.search(r"T.*[+-]\d\d:\d\d$", at[0].get("date") or "") else {"edition": self.writes("edition")}), "carried_by": [cid]})
            ocr = any(p["how"] == "ocr" for p in at)
            xid, uid = f"X{intake.following(self.excerpts, 'X')}", f"U{intake.following(self.uses, 'U')}"
            self.excerpts.append({"id": xid, "carrier": cid, "source": eid, "at": texts.address(at) or {"quote": q}, "text": q, **({"transcribed_by": self.model} if ocr else {})})
            self.uses.append({"id": uid, "excerpt": xid, "target": claim["id"], "polarity": "supports", "shows": self.writes("shows"),
                              "limit": self.writes("limit_picture" if ocr else "limit"), "by": self.model, "at": moment, "disposition": "assurance-needed"})
        for name, records in (("evidence", self.evidence), ("excerpts", self.excerpts), ("uses", self.uses)):
            intake.save(self.case, name, records)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="word", required=True)
    for word in ("open", "verify"):
        command = sub.add_parser(word)
        command.add_argument("case", type=Path)
        if word == "open":
            command.add_argument("--by", required=True)
    a = parser.parse_args(argv)
    try:
        if a.word == "verify" and not (a.case / "history.jsonl").exists():
            raise Refused("the case has no history yet")
        desk = Desk(a.case, a.by if a.word == "open" else intake.load(a.case, "case")["examiner"])
        wrong = desk.verify()
        print("\n".join(wrong) if wrong else f"{len(desk.history)} lines, whole; {len(desk.claims)} claims as they were left")
        return 1 if wrong else 0
    except Refused as error:
        print(f"refused: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
