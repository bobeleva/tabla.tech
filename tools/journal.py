"""The journal of a deployment in a folder: append, point, export, verify.

    python tools/journal.py import  deals/bletchley STORE     records of a case in YAML into a new journal
    python tools/journal.py log     STORE                     the events, one a line
    python tools/journal.py check   STORE                     project the records, run their set, record the run
    python tools/journal.py point   STORE [--token F]         a point over every journal, and its time-stamp token
    python tools/journal.py export  STORE RECIPIENT FILE      what one recipient may read, as one file
    python tools/journal.py verify  FILE [--ca F]             check such a file; needs no store
    python tools/journal.py project STORE|FILE FOLDER         the records as YAML again

The journal is the only thing written; everything else is built from it. The format is docs/event-format.md.
In this stage a case has one copy and one branch, and content is not yet encrypted in the store: keep the
folder on an encrypted disk.
"""

import argparse
import hashlib
import hmac
import os
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization

import event as e
from state import RuleError, State

TABLES = """
CREATE TABLE IF NOT EXISTS events (
  case_id TEXT NOT NULL, branch TEXT NOT NULL, stream TEXT NOT NULL, seq INTEGER NOT NULL,
  id TEXT NOT NULL UNIQUE, header BLOB NOT NULL, signature BLOB NOT NULL, body BLOB, salt BLOB,
  PRIMARY KEY (case_id, branch, stream, seq)) STRICT;
CREATE TABLE IF NOT EXISTS points (
  seq INTEGER PRIMARY KEY, id TEXT NOT NULL UNIQUE, point BLOB NOT NULL, signature BLOB NOT NULL, token BLOB) STRICT;
CREATE TABLE IF NOT EXISTS heads (
  point INTEGER NOT NULL REFERENCES points(seq), place INTEGER NOT NULL, case_id TEXT NOT NULL, branch TEXT NOT NULL,
  stream TEXT NOT NULL, salt BLOB NOT NULL, root BLOB NOT NULL, size INTEGER NOT NULL, PRIMARY KEY (point, place)) STRICT;
CREATE TRIGGER IF NOT EXISTS events_stay BEFORE DELETE ON events BEGIN SELECT RAISE(ABORT, 'events are never deleted'); END;
CREATE TRIGGER IF NOT EXISTS events_fixed BEFORE UPDATE ON events
  WHEN NEW.case_id IS NOT OLD.case_id OR NEW.branch IS NOT OLD.branch OR NEW.stream IS NOT OLD.stream
    OR NEW.seq IS NOT OLD.seq OR NEW.id IS NOT OLD.id OR NEW.header IS NOT OLD.header
    OR NEW.signature IS NOT OLD.signature OR NEW.body IS NOT NULL OR NEW.salt IS NOT NULL
  BEGIN SELECT RAISE(ABORT, 'an event is never changed; its content can only be erased'); END;
CREATE TRIGGER IF NOT EXISTS points_stay BEFORE DELETE ON points BEGIN SELECT RAISE(ABORT, 'points are never deleted'); END;
CREATE TRIGGER IF NOT EXISTS points_fixed BEFORE UPDATE ON points
  WHEN NEW.seq IS NOT OLD.seq OR NEW.id IS NOT OLD.id OR NEW.point IS NOT OLD.point OR NEW.signature IS NOT OLD.signature
    OR OLD.token IS NOT NULL
  BEGIN SELECT RAISE(ABORT, 'a point is never changed; it can only receive its token'); END;
"""


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def core():
    """The build that writes: the hash of a manifest of the code and the schemas."""
    here = Path(__file__).resolve().parent
    files = sorted(here.glob("*.py")) + sorted((here.parent / "schema").glob("*.json"))
    manifest = "".join(f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.parent.name}/{f.name}\n" for f in files)
    return e.name(e.h("core", manifest.encode()))


def _secret(path, make):
    """Read a secret from its file, or make it: readable by its owner only, written before it is used."""
    if not path.exists():
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as handle:
            handle.write(make())
            handle.flush()
            os.fsync(handle.fileno())
    return path.read_bytes()


def _pem():
    return e.new_key().private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption())


class Store:
    """One deployment: its cases, its points, its keys. `device` names the key that signs; in this stage a
    key is a file, not yet a key of the Secure Enclave."""

    def __init__(self, folder, device="device"):
        self.folder = Path(folder)
        self.folder.mkdir(parents=True, exist_ok=True)
        keys = self.folder / "keys"
        self.id = _secret(keys / "deployment.id", lambda: secrets.token_hex(16).encode()).decode()
        self.seal = serialization.load_pem_private_key(_secret(keys / "deployment.pem", _pem), None)
        self.order = _secret(keys / "order.key", lambda: secrets.token_bytes(32))
        self.device, self.key = device, serialization.load_pem_private_key(_secret(keys / f"{device}.pem", _pem), None)
        self.db = sqlite3.connect(self.folder / "journal.sqlite", isolation_level=None)
        for pragma in ("journal_mode=WAL", "synchronous=FULL", "fullfsync=ON", "foreign_keys=ON", "secure_delete=ON",
                       "trusted_schema=OFF"):
            self.db.execute(f"PRAGMA {pragma}")
        self.db.executescript(TABLES)
        self.core = core()
        self.states, self.writing, self.seen = {}, False, None

    def close(self):
        self.db.close()

    def cases(self):
        return [c for c, in self.db.execute("SELECT DISTINCT case_id FROM events ORDER BY case_id")]

    def only_case(self):
        cases = self.cases()
        if len(cases) != 1:
            raise RuleError(f"the store holds {len(cases)} cases; name one")
        return cases[0]

    def rows(self, case):
        """The events of a case, the open stream first: the keys are there."""
        return self.db.execute("SELECT stream, seq, id, header, signature, body, salt FROM events WHERE case_id = ? "
                               "ORDER BY stream != 'open', stream, seq", (case,))

    def state(self, case):
        """The case after all its events, read back from the bytes and checked on the way."""
        if case not in self.states:
            state = State()
            errors = replay(state, ((e.parse(r[3]), r[2], e.parse(r[4]), r[5] and e.parse(r[5]), r[6]) for r in self.rows(case)))
            errors += state.settle()
            if errors:
                raise RuleError("; ".join(errors))
            self.states[case] = state
        return self.states[case]

    # Writing.

    @contextmanager
    def command(self):
        """Several events as one: all of them are written, or none. Records may name each other in any order."""
        if self.writing:
            yield self
            return
        self.db.execute("BEGIN IMMEDIATE")
        self.writing, self.touched = True, set()
        version, = self.db.execute("PRAGMA data_version").fetchone()
        if version != self.seen:
            self.states, self.seen = {}, version  # another process wrote: read the cases again
        try:
            yield self
            for case in sorted(self.touched):
                errors = self.states[case].settle()
                if errors:
                    raise RuleError("; ".join(errors))
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            for case in self.touched:
                self.states.pop(case, None)
            raise
        finally:
            self.writing = False

    def append(self, case, stream, kind, body, key=None):
        """One event: checked against the rules, hashed, signed, written. Returns its id."""
        key = key or self.key
        with self.command():
            if kind == "case.create":
                if case in self.cases():
                    raise RuleError("the case is open already")
                self.states[case] = State()
            state = self.state(case)
            self.touched.add(case)
            ids = state.heads.get(stream, [])
            salt = secrets.token_bytes(32)
            content = e.canonical(body)
            header = {"v": e.EVENT, "case": case, "branch": "main", "stream": stream, "seq": len(ids), "kind": kind,
                      "author": e.key_id(e.spki(key.public_key())), "recorded_at": now(), "clock": "device",
                      "core": self.core, "schema": 1, "body": e.commitment(salt, body)}
            if ids:
                header["prev"] = ids[-1]
            e.check_header(header)
            digest = e.event_id(header)
            signature = e.sign(key, digest)
            state.apply(header, digest, e.parse(content))
            wrong = None if kind == "case.create" else state.check_author(header, signature)
            if wrong:
                raise RuleError(wrong)
            self.db.execute("INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?)", (case, "main", stream, header["seq"], digest,
                            e.canonical(header), e.canonical(signature), content, salt))
        return digest

    def open_case(self, title, examiner, *, profile="deal", sample=False, public=False, stream="conf", device=None, **more):
        """A new case, the key that writes to it, and the examiner it belongs to. Returns the case and the
        examiner's record."""
        case, person = secrets.token_hex(16), secrets.token_hex(16)
        with self.command():
            self.append(case, "open", "case.create", {"title": title, "profile": profile, "sample": sample, "public": public,
                        "examiner": {"ref": person}, "home": self.id, "stream": stream, **more})
            self.append(case, "open", "key.add", {"spki": e.b64(e.spki(self.key.public_key())), "holder": "person",
                        "actor": {"ref": person}, "device": device or self.device})
            self.append(case, "open", "record.put", {"record": person, "type": "actor", "content": examiner})
        return case, person

    def add_key(self, case, device, holder, actor=None):
        """Another key that may write to the case: a second device, the orchestrator of the models, the program."""
        path = self.folder / "keys" / f"{device}.pem"
        key = serialization.load_pem_private_key(_secret(path, _pem), None)
        self.append(case, "open", "key.add", {"spki": e.b64(e.spki(key.public_key())), "holder": holder, "device": device,
                                              **({"actor": actor} if actor else {})})
        return key

    def put(self, case, kind, content, *, record=None, stream=None, reason=None, aside=None, method_item=None):
        """A record, or the next version of one. A reason goes into the event; with `aside`, into an event of
        its own in that stream, when not every reader of the record may read it."""
        state, body = self.state(case), {"record": record or secrets.token_hex(16), "type": kind, "content": content}
        standing = state.records.get(body["record"])
        stream = stream or (standing["stream"] if standing else state.case["stream"])
        if standing:
            body["prior"] = standing["event"]
        if method_item:
            body["method_item"] = method_item
        if reason:
            body["reason"] = {"stream": aside} if aside else reason
        with self.command():
            digest = self.append(case, stream, "record.put", body)
            if reason and aside:
                self.append(case, aside, "reason", {"of": digest, "text": reason})
        return body["record"]

    def receive(self, case, content, *, path=None, seen=None, stream=None, record=None, other=None):
        """A carrier: the bytes we take in, or, when the original stays where it is, how it was looked at."""
        body = {"record": record or secrets.token_hex(16), "content": content}
        if path is not None:
            digest, size, place = self._keep(case, Path(path))
            body["file"] = {"sha256": digest, "size": size, "object": place}
            if other:
                body["file"]["other"] = other
        else:
            body["seen"] = seen
        self.append(case, stream or self.state(case).case["stream"], "custody.receive", body)
        return body["record"]

    def _keep(self, case, path):
        """Copy a file into the store, hashing what is written, and name it so that the name says nothing."""
        part = self.folder / "objects" / f"{secrets.token_hex(8)}.part"
        part.parent.mkdir(parents=True, exist_ok=True)
        digest, size = hashlib.sha256(), 0
        with open(path, "rb") as source, open(part, "xb") as copy:
            while block := source.read(1 << 20):
                digest.update(block)
                size += len(block)
                copy.write(block)
            copy.flush()
            os.fsync(copy.fileno())
        files = _secret(self.folder / "keys" / f"{case}.files", lambda: secrets.token_bytes(32))
        place = hmac.new(files, digest.digest(), hashlib.sha256).hexdigest()
        target = self.folder / "objects" / place[:2] / place
        target.parent.mkdir(exist_ok=True)
        os.chmod(part, 0o400)
        os.replace(part, target)
        return digest.hexdigest(), size, place

    def number(self, case, record, number):
        self.append(case, self.state(case).records[record]["stream"], "number.assign", {"record": record, "number": number})

    def erase(self, case, records, ground, notify=None):
        """Destroy the content of records, every version of it, and the files only they hold. What stays is
        that something was there, and that it was erased, when and on what ground."""
        state, by_stream = self.state(case), {}
        for rid in records:
            stream = state.records[rid]["stream"]
            ids = [d for d in state.heads[stream] if (state.events[d][1] or {}).get("record") == rid
                   and state.events[d][0]["kind"] != "number.assign"]
            of = {d for d in ids}
            ids += [d for s, heads in state.heads.items() if s == stream for d in heads
                    if state.events[d][0]["kind"] == "reason" and (state.events[d][1] or {}).get("of") in of]
            entry = by_stream.setdefault(stream, ([], []))
            entry[0].extend(ids)
            entry[1].append(rid)
        objects = {b["file"]["object"] for ids, _ in by_stream.values() for d in ids
                   if (b := state.events[d][1]) and "file" in b}
        gone = {d for ids, _ in by_stream.values() for d in ids}
        kept = {b["file"]["object"] for d, (_, b) in state.events.items() if d not in gone and b and "file" in b}
        with self.command():
            for stream, (ids, rids) in by_stream.items():
                self.append(case, stream, "erase", {"events": ids, "records": rids, "ground": ground,
                                                    **({"notify": notify} if notify else {})})
                self.db.executemany("UPDATE events SET body = NULL, salt = NULL WHERE id = ?", [(d,) for d in ids])
        self.states.pop(case, None)
        self.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        for place in objects - kept:
            target = self.folder / "objects" / place[:2] / place
            if target.exists():
                target.unlink()
        return self.state(case)

    # Points and exports.

    def point(self):
        """One root over the heads of every journal here. Each head goes in under fresh salt, in an order only
        this deployment can compute, so the root says neither how many events there are nor whose."""
        journals = [(hmac.new(self.order, e.journal_id(c, b, s), hashlib.sha256).digest(), c, b, s)
                    for c, b, s in self.db.execute("SELECT DISTINCT case_id, branch, stream FROM events")]
        if not journals:
            raise RuleError("nothing to point at")
        with self.command():
            last = self.db.execute("SELECT seq, id FROM points ORDER BY seq DESC LIMIT 1").fetchone()
            heads, leaves = [], []
            for _, c, b, s in sorted(journals):
                ids = [e.raw(i) for i, in self.db.execute("SELECT id FROM events WHERE case_id=? AND branch=? AND stream=? "
                                                          "ORDER BY seq", (c, b, s))]
                salt, tree = secrets.token_bytes(32), e.root([e.leaf(i) for i in ids])
                heads.append((c, b, s, salt, tree, len(ids)))
                leaves.append(e.leaf(e.head_leaf(salt, e.journal_id(c, b, s), tree, len(ids))))
            point = {"v": e.POINT, "deployment": self.id, "seq": last[0] + 1 if last else 0, "at": now(),
                     "root": e.name(e.root(leaves)), "size": len(leaves)}
            if last:
                point["prev"] = last[1]
            digest = e.point_id(point)
            self.db.execute("INSERT INTO points VALUES (?,?,?,?,NULL)", (point["seq"], digest, e.canonical(point),
                            e.canonical(e.sign(self.seal, digest))))
            self.db.executemany("INSERT INTO heads VALUES (?,?,?,?,?,?,?,?)",
                                [(point["seq"], place, *head) for place, head in enumerate(heads)])
        return point

    def stamp(self, seq, token):
        """Keep the RFC 3161 token an authority gave over a point: over SHA-256 of the point's canonical bytes."""
        data, = self.db.execute("SELECT point FROM points WHERE seq = ?", (seq,)).fetchone()
        if imprint(token) != hashlib.sha256(data).hexdigest():
            raise RuleError("the token is not over this point")
        self.db.execute("UPDATE points SET token = ? WHERE seq = ?", (token, seq))

    def export(self, case, recipient, path, opened=None, at=None):
        """Everything one recipient may read, as one file, and the event that says so. The file is made at a
        new point, or at an earlier one, `at`: that is how a point stamped since goes out with its token."""
        state, opened = self.state(case), opened or {}
        there = set(state.heads) if at is None else {s for s, in self.db.execute(
            "SELECT stream FROM heads WHERE point = ? AND case_id = ?", (at, case))}
        if not there:
            raise RuleError(f"the case is not under point {at}")
        streams = [s for s in e.AUDIENCE if s in there
                   and (e.may_read(recipient, s) == e.YES or (s in opened and e.may_read(recipient, s) == e.ASK))]
        refused = [s for s in opened if s not in streams]
        if refused:
            raise RuleError(f"{', '.join(refused)}: not here, or never given to {recipient}")
        with self.command():
            point = self.point() if at is None else e.parse(
                self.db.execute("SELECT point FROM points WHERE seq = ?", (at,)).fetchone()[0])
            lines = self._lines(case, recipient, streams, point)
            data = b"".join(line + b"\n" for line in lines)
            runs = [d for d, (h, _) in state.events.items() if h["kind"] == "check.run"]
            self.append(case, state.case["stream"], "export", {
                "recipient": recipient, "streams": streams, "point": e.point_id(point),
                "sha256": hashlib.sha256(data).hexdigest(), "withheld": [w["record"] for w in e.parse(lines[0])["withheld"]],
                **({"opened": {s: opened[s] for s in streams if s in opened}} if any(s in opened for s in streams) else {}),
                **({"check": runs[-1]} if runs else {})})
        Path(path).write_bytes(data)
        return streams

    def _lines(self, case, recipient, streams, point):
        state, seq = self.state(case), point["seq"]
        heads = list(self.db.execute("SELECT place, case_id, branch, stream, salt, root, size FROM heads WHERE point = ? "
                                     "ORDER BY place", (seq,)))
        leaves = [e.leaf(e.head_leaf(h[4], e.journal_id(h[1], h[2], h[3]), h[5], h[6])) for h in heads]
        named, sizes = {}, {h[3]: h[6] for h in heads if h[1] == case}
        for s in streams:
            for digest in state.heads[s][:sizes[s]]:
                for ref in e.references(state.events[digest][1] or {}):
                    if ref.get("stream") and ref["stream"] not in streams:
                        record = state.records.get(ref["ref"], {})
                        named[ref["ref"]] = {"record": ref["ref"], "stream": ref["stream"], "type": record.get("type", "record"),
                                             **({"number": record["number"]} if record.get("number") else {})}
        signature, token = self.db.execute("SELECT signature, token FROM points WHERE seq = ?", (seq,)).fetchone()
        lines = [{"pack": e.PACK, "case": case, "recipient": recipient, "streams": streams,
                  "deployment": {"id": self.id, "spki": e.b64(e.spki(self.seal.public_key()))},
                  "withheld": sorted(named.values(), key=lambda w: w["record"])},
                 {"point": point, "signature": e.parse(signature), **({"token": e.b64(token)} if token else {})}]
        for s in streams:
            place = next(i for i, h in enumerate(heads) if (h[1], h[2], h[3]) == (case, "main", s))
            salt, tree, size = heads[place][4:7]
            lines.append({"journal": {"branch": "main", "stream": s},
                          "head": {"salt": e.b64(salt), "root": e.name(tree), "size": size, "place": place},
                          "proof": [e.name(p) for p in e.inclusion(place, leaves)]})
            for header, sign, body, salt in self.db.execute(
                    "SELECT header, signature, body, salt FROM events WHERE case_id=? AND stream=? AND seq<? ORDER BY seq", (case, s, size)):
                lines.append({"event": e.parse(header), "signature": e.parse(sign),
                              **({"salt": e.b64(salt), "body": e.parse(body)} if body is not None else {})})
        data = [e.canonical(line) for line in lines]
        seal = e.sign(self.seal, e.name(e.h("pack", b"".join(line + b"\n" for line in data))))
        return data + [e.canonical({"seal": seal})]


# Reading.

def replay(state, events):
    """Events into a state: ids, commitments and signatures first, then the rules. Returns what is wrong."""
    errors, waiting = [], []
    for header, digest, signature, body, salt in events:
        at = f"{header.get('stream')} {header.get('seq')}"
        e.check_header(header)
        if e.event_id(header) != digest:
            errors.append(f"{at}: the id is not the hash of the header")
        if body is not None and e.commitment(salt, body) != header["body"]:
            errors.append(f"{at}: the content is not what the header committed to")
        state.apply(header, digest, body)
        waiting.append((header, digest, signature))
    for header, digest, signature in waiting:
        wrong = state.check_author(header, signature)
        if wrong:
            errors.append(wrong)
        elif not e.signed(state.keys[signature["key"]]["public"], digest, signature):
            errors.append(f"{header['stream']} {header['seq']}: the signature does not hold")
    return errors


def imprint(token):
    """The message imprint of an RFC 3161 response, in hex, when it is SHA-256; read with openssl."""
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "t.tsr"
        path.write_bytes(token)
        text = subprocess.run(["openssl", "ts", "-reply", "-in", str(path), "-text"], capture_output=True, text=True).stdout
    if "Hash Algorithm: sha256" not in text or "Message data:" not in text:
        return None
    digits = ""
    for line in text.split("Message data:", 1)[1].splitlines()[1:]:
        head, dash, rest = line.partition(" - ")
        if not dash or len(head.strip()) != 4:
            break
        digits += rest[:47].replace("-", " ").replace(" ", "")
    return digits


def verify(path, ca=None):
    """Check an exported file with nothing but the file. Returns the state, the pack's first line, what is
    wrong, and what the reader should know."""
    try:
        return _verify(path, ca)
    except (KeyError, IndexError, TypeError, AttributeError, OverflowError) as error:
        raise e.FormatError(f"the file is malformed ({type(error).__name__}: {error})") from error


def _verify(path, ca):
    data = Path(path).read_bytes()
    errors, notes = [], []
    if not data.endswith(b"\n"):
        raise e.FormatError("the file is cut short")
    raw = data[:-1].split(b"\n")
    lines = [e.parse(line) for line in raw]
    if len(lines) < 5 or set(lines[-1]) != {"seal"}:
        raise e.FormatError("the file is cut short")
    pack, pointed = lines[0], lines[1]
    if pack.get("pack") != e.PACK or set(pack) != {"pack", "case", "recipient", "streams", "deployment", "withheld"}:
        raise e.FormatError(f"not a {e.PACK}")
    deployment = e.public_key(e.unb64(pack["deployment"]["spki"]))
    sealing = e.key_id(e.unb64(pack["deployment"]["spki"]))
    body = b"".join(line + b"\n" for line in raw[:-1])
    if lines[-1]["seal"]["key"] != sealing or not e.signed(deployment, e.name(e.h("pack", body)), lines[-1]["seal"]):
        errors.append("the seal of the file does not hold")
    point = pointed["point"]
    if point["v"] != e.POINT or point["deployment"] != pack["deployment"]["id"]:
        errors.append("the point is of another deployment")
    if pointed["signature"]["key"] != sealing or not e.signed(deployment, e.point_id(point), pointed["signature"]):
        errors.append("the signature of the point does not hold")
    for stream in pack["streams"]:
        if e.may_read(pack["recipient"], stream) == e.NO:
            errors.append(f"{stream} is never given to {pack['recipient']}")

    state, at = State(), 2
    found, events = [], []
    while at < len(lines) - 1:
        journal = lines[at]
        if set(journal) != {"journal", "head", "proof"}:
            raise e.FormatError(f"line {at + 1}: expected the head of a journal")
        stream, head = journal["journal"]["stream"], journal["head"]
        size = head["size"]
        here = lines[at + 1:at + 1 + size]
        if len(here) != size or any("event" not in line for line in here):
            raise e.FormatError(f"{stream}: the head counts {size} events, and the file holds fewer")
        tree = e.root([e.leaf(e.raw(e.event_id(line["event"]))) for line in here])
        if e.name(tree) != head["root"]:
            errors.append(f"{stream}: the events do not make the root of their journal")
        leaf = e.leaf(e.head_leaf(e.unb64(head["salt"]), e.journal_id(pack["case"], journal["journal"]["branch"], stream), tree, size))
        if not e.included(head["place"], point["size"], leaf, [e.raw(p) for p in journal["proof"]], e.raw(point["root"])):
            errors.append(f"{stream}: the journal is not under the point")
        for line in here:
            if line["event"].get("stream") != stream or line["event"].get("case") != pack["case"]:
                raise e.FormatError(f"{stream}: an event of another journal")
            if ("body" in line) != ("salt" in line):
                raise e.FormatError(f"{stream}: content without its salt")
            events.append((line["event"], e.event_id(line["event"]), line["signature"], line.get("body"),
                           e.unb64(line["salt"]) if "salt" in line else None))
        found.append(stream)
        at += 1 + size
    if found != pack["streams"]:
        errors.append("the journals in the file are not the ones it names")
    try:
        errors += replay(state, events) + state.settle(set(found))
    except (RuleError, e.FormatError) as error:
        errors.append(str(error))
    for digest, (header, body) in state.events.items():
        if header["kind"] == "check.run" and body:
            for stream, over in body["over"].items():
                ids = state.heads.get(stream)
                if ids is not None and (over["size"] > len(ids) or
                                        e.name(e.root([e.leaf(e.raw(i)) for i in ids[:over["size"]]])) != over["root"]):
                    errors.append(f"a check ran over a {stream} journal that is not this one")
    if "token" not in pointed:
        notes.append("the point carries no time-stamp: nothing here proves when it was made")
    else:
        token = e.unb64(pointed["token"])
        if imprint(token) != hashlib.sha256(e.canonical(point)).hexdigest():
            errors.append("the time-stamp is not over this point")
        elif ca is None:
            notes.append("the time-stamp is over this point; name its authority's certificate with --ca to verify it")
        else:
            with tempfile.TemporaryDirectory() as folder:
                (Path(folder) / "p").write_bytes(e.canonical(point))
                (Path(folder) / "t").write_bytes(token)
                run = subprocess.run(["openssl", "ts", "-verify", "-data", f"{folder}/p", "-in", f"{folder}/t", "-CAfile", str(ca)],
                                     capture_output=True, text=True)
            if "Verification: OK" not in run.stdout:
                errors.append("the time-stamp does not verify against that authority")
    if pack["withheld"]:
        notes.append(f"{len(pack['withheld'])} records named here are withheld: " + ", ".join(
            f"{w.get('number', w['type'])} ({w['stream']})" for w in pack["withheld"]))
    notes.append(f"compare with what the sender told you another way: deployment key {sealing}")
    return state, pack, errors, notes


def main(argv=None):
    import records

    parser = argparse.ArgumentParser(prog="journal.py", description=__doc__.split("\n")[0])
    sub = parser.add_subparsers(dest="do", required=True)
    for word, arguments in {"import": ("case", "store"), "log": ("store",), "check": ("store",), "point": ("store",),
                            "export": ("store", "recipient", "file"), "verify": ("file",), "project": ("what", "folder")}.items():
        command = sub.add_parser(word)
        for argument in arguments:
            command.add_argument(argument)
        if word == "point":
            command.add_argument("--token", help="the RFC 3161 response over the last point")
        if word == "export":
            command.add_argument("--at", type=int, help="an earlier point, to send it with its token")
        if word == "verify":
            command.add_argument("--ca")
    args = parser.parse_args(argv)
    try:
        if args.do == "verify":
            state, pack, errors, notes = verify(args.file, args.ca)
            print(f"{Path(args.file).name}: {len(state.events)} events in {len(pack['streams'])} journals for "
                  f"{pack['recipient']}, {len(errors)} wrong")
            for line in errors:
                print("  WRONG  " + line)
            for line in notes:
                print("  NOTE   " + line)
            return 1 if errors else 0
        if args.do == "project" and Path(args.what).is_file():
            state, _, errors, _ = verify(args.what)
            if errors:
                print("the file does not verify; nothing is projected")
                return 1
            records.write(state, Path(args.folder))
            return 0
        if args.do == "import":
            if (Path(args.store) / "journal.sqlite").exists():
                print("that store exists already")
                return 1
            store = Store(args.store)
            case = records.read(store, Path(args.case))
            print(f"{len(store.state(case).records)} records in {sum(map(len, store.state(case).heads.values()))} events")
            return 0
        if not (Path(args.what if args.do == "project" else args.store) / "journal.sqlite").exists():
            print("no journal there")
            return 1
        store = Store(args.what if args.do == "project" else args.store)
        case = store.only_case()
        if args.do == "log":
            for stream, ids in store.state(case).heads.items():
                for digest in ids:
                    header, body = store.state(case).events[digest]
                    print(f"{header['recorded_at']}  {stream:12} {header['seq']:5}  {header['kind']:16} {digest[7:19]}"
                          + ("" if body is not None else "  erased"))
        elif args.do == "project":
            records.write(store.state(case), Path(args.folder), store)
        elif args.do == "check":
            passed, errors, notes = records.check(store, case)
            print(f"{'passed' if passed else 'failed'}: {len(errors)} errors, {len(notes)} notes")
            for line in errors:
                print("  INVALID  " + line)
            return 0 if passed else 1
        elif args.do == "point":
            if args.token:
                seq, = store.db.execute("SELECT max(seq) FROM points").fetchone()
                store.stamp(seq, Path(args.token).read_bytes())
            else:
                sys.stdout.buffer.write(e.canonical(store.point()))
        elif args.do == "export":
            print("given: " + ", ".join(store.export(case, args.recipient, args.file, at=args.at)))
        return 0
    except (RuleError, e.FormatError) as error:
        print(f"refused: {error}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
