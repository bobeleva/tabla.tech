"""The journal of a deployment in a folder: append, point, export, verify.

    python tools/journal.py import  deals/bletchley STORE     records of a case in YAML into a new journal
    python tools/journal.py log     STORE                     the events, one a line
    python tools/journal.py check   STORE                     project the records, run their set, record the run
    python tools/journal.py point   STORE                     a point over every journal; --token F --ca F --at N keeps
                                                              the time-stamp an authority gave over one; --anchor
    python tools/journal.py anchor  STORE                     anchor the last point, or --at N; --upgrade fetches the
                                                              Bitcoin paths of points that wait for them
    python tools/journal.py export  STORE RECIPIENT FILE      what one recipient may read, as one file; --at N, --open
    python tools/journal.py verify  FILE [--ca F]             check such a file; needs no store; --earlier FILE,
                                                              --rekor-key F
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
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization

import anchor as A
import event as e
from state import RuleError, State, shape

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
CREATE TABLE IF NOT EXISTS doomed (object TEXT PRIMARY KEY) STRICT;
CREATE TABLE IF NOT EXISTS anchors (
  point INTEGER NOT NULL REFERENCES points(seq), kind TEXT NOT NULL, place INTEGER NOT NULL, proof BLOB NOT NULL,
  PRIMARY KEY (point, kind, place)) STRICT;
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
CREATE TRIGGER IF NOT EXISTS anchors_stay BEFORE DELETE ON anchors BEGIN SELECT RAISE(ABORT, 'anchors are never deleted'); END;
CREATE TRIGGER IF NOT EXISTS anchors_fixed BEFORE UPDATE ON anchors
  BEGIN SELECT RAISE(ABORT, 'an anchor is never changed; what a calendar adds later is kept beside it'); END;
"""


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def step(moment):
    """A few milliseconds past `moment`: as many as chance says, so that a gap between two events does not count
    the closed ones between them."""
    later = datetime.fromisoformat(moment.replace("Z", "+00:00")) + timedelta(milliseconds=1 + secrets.randbelow(9))
    return later.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def after(moment):
    """The present, and where it came from: the clock of the device, waited for when it is a little behind
    `moment`; or, when it is far behind, a step past that."""
    for _ in range(2):
        here = now()
        if here > moment:
            return here, "device"
        behind = datetime.fromisoformat(moment.replace("Z", "+00:00")) - datetime.fromisoformat(here.replace("Z", "+00:00"))
        if behind > timedelta(seconds=5):
            break
        time.sleep(behind.total_seconds() + 0.002)
    return step(moment), "held"


def _sync(folder):
    handle = os.open(folder, os.O_RDONLY)
    try:
        os.fsync(handle)
    finally:
        os.close(handle)


def core():
    """The build that writes: the hash of a manifest of the code and the schemas."""
    here = Path(__file__).resolve().parent
    files = sorted(here.glob("*.py")) + sorted((here.parent / "schema").glob("*.json"))
    manifest = "".join(f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.parent.name}/{f.name}\n" for f in files)
    return e.name(e.h("core", manifest.encode()))


def _secret(path, make, size=None):
    """Read a secret from its file, or make it: whole or not at all, readable by its owner only."""
    if not path.exists():
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        part = path.with_name(f".{secrets.token_hex(8)}.part")
        with os.fdopen(os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as handle:
            handle.write(make())
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.link(part, path)
        except FileExistsError:
            pass  # another program made it first
        finally:
            part.unlink()
        _sync(path.parent)
    data = path.read_bytes()
    if not data or size is not None and len(data) != size:
        raise RuleError(f"{path.name} is damaged: {len(data)} bytes")
    return data


def _pem():
    return e.new_key().private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption())


class Store:
    """One deployment: its cases, its points, its keys. `device` names the key that signs; in this stage a
    key is a file, not yet a key of the Secure Enclave."""

    def __init__(self, folder, device="device"):
        self.folder = Path(folder)
        try:
            import fcntl
        except ImportError:
            raise RuleError("a store needs a POSIX system; a file can be verified on any") from None
        self.folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        keys = self.folder / "keys"
        with open(self.folder / ".lock", "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.id = _secret(keys / "deployment.id", lambda: secrets.token_hex(16).encode(), 32).decode()
            self.seal = serialization.load_pem_private_key(_secret(keys / "deployment.pem", _pem), None)
            self.order = _secret(keys / "order.key", lambda: secrets.token_bytes(32), 32)
            self.device, self.key = device, serialization.load_pem_private_key(_secret(keys / f"{device}.pem", _pem), None)
            self.db = sqlite3.connect(self.folder / "journal.sqlite", isolation_level=None, timeout=30)
            for pragma in ("journal_mode=WAL", "synchronous=FULL", "fullfsync=ON", "foreign_keys=ON", "secure_delete=ON",
                           "trusted_schema=OFF"):
                self.db.execute(f"PRAGMA {pragma}")
            if not self.db.execute("SELECT 1 FROM sqlite_schema WHERE name = 'anchors_fixed'").fetchone():
                self.db.executescript(TABLES)  # a new store, or one made before anchors: what is missing is added
        if not self.db.execute("SELECT 1 FROM events LIMIT 1").fetchone() and (
                any(keys.glob("*.files")) or any(p.is_file() for p in (self.folder / "objects").rglob("*"))):
            self.db.close()
            raise RuleError("the journal is missing or empty, and the files of a case are here: put journal.sqlite back")
        self.core = core()
        self.states, self.writing, self.broken, self.seen = {}, False, None, None
        if self.db.execute("SELECT 1 FROM doomed LIMIT 1").fetchone():
            self.destroy()  # an erasure that was cut short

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
        return self.db.execute("SELECT header, id, signature, body, salt FROM events WHERE case_id = ?", (case,))

    def state(self, case):
        """The case after all its events, read back from the bytes and checked on the way."""
        if case not in self.states:
            state = State()
            errors = replay(state, [(e.parse(h), i, e.parse(s), b and e.parse(b), salt) for h, i, s, b, salt in self.rows(case)])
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
            try:
                yield self
            except BaseException as error:
                self.broken = error  # a refusal inside a command ends it, even if someone catches it
                raise
            return
        self.db.execute("BEGIN IMMEDIATE")
        self.writing, self.broken, self.touched, self.placed, self.moment = True, None, set(), [], None
        version, = self.db.execute("PRAGMA data_version").fetchone()
        if version != self.seen:
            self.states, self.seen = {}, version  # another program wrote: read the cases again
        try:
            yield self
            if self.broken:
                raise RuleError(f"the command was refused: {self.broken}")
            for case in sorted(self.touched):
                errors = self.states[case].settle()
                if errors:
                    raise RuleError("; ".join(errors))
            self.db.execute("COMMIT")
        except BaseException:
            for path in self.placed:  # copies only this command took in
                path.unlink(missing_ok=True)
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
            if self.moment is None:  # the first event of a command asks the clock; the others follow it
                point = self.db.execute("SELECT point FROM points ORDER BY seq DESC LIMIT 1").fetchone()
                self.moment, self.clock = after(max([state.last or "", e.parse(point[0])["at"] if point else ""]))
            else:
                self.moment = step(max(self.moment, state.last))
            header = {"v": e.EVENT, "case": case, "branch": "main", "stream": stream, "seq": len(ids), "kind": kind,
                      "author": e.key_id(e.spki(key.public_key())), "recorded_at": self.moment, "clock": self.clock,
                      "core": self.core, "schema": 1, "body": e.commitment(salt, body)}
            if ids:
                header["prev"] = ids[-1]
            e.check_header(header)
            digest = e.event_id(header)
            signature = e.sign(key, digest)
            state.apply(header, digest, e.parse(content))
            self.db.execute("INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?)", (case, "main", stream, header["seq"], digest,
                            e.canonical(header), e.canonical(signature), content, salt))
        return digest

    def open_case(self, title, examiner, *, profile="deal", sample=False, public=False, stream="conf", device=None, **more):
        """A new case, the key that writes to it, and the examiner it belongs to. Returns the case and the
        examiner's record."""
        case, person = secrets.token_hex(16), secrets.token_hex(16)
        with self.command():
            self.append(case, "open", "case.create", {"title": title, "profile": profile, "sample": sample, "public": public,
                        "examiner": {"ref": person}, "home": {"id": self.id, "key": e.key_id(e.spki(self.seal.public_key()))}, "stream": stream, **more})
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
        if path is None:
            body["seen"] = seen
            self.append(case, stream or self.state(case).case["stream"], "custody.receive", body)
            return body["record"]
        part, digest, size, place = self._copy(case, Path(path))  # before the command: others may write meanwhile
        try:
            body["file"] = {"sha256": digest, "size": size, "object": place, **({"other": other} if other else {})}
            with self.command():
                self._place(part, place)
                self.append(case, stream or self.state(case).case["stream"], "custody.receive", body)
        finally:
            part.unlink(missing_ok=True)
        return body["record"]

    def _object(self, place):
        return self.folder / "objects" / place[:2] / place

    def _place(self, part, place):
        target = self._object(place)
        if not target.exists():
            target.parent.mkdir(exist_ok=True)
            os.replace(part, target)
            self.placed.append(target)
            _sync(target.parent)
            _sync(target.parent.parent)

    def _copy(self, case, path):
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
        files = _secret(self.folder / "keys" / f"{case}.files", lambda: secrets.token_bytes(32), 32)
        os.chmod(part, 0o400)
        return part, digest.hexdigest(), size, hmac.new(files, digest.digest(), hashlib.sha256).hexdigest()

    def number(self, case, record, number):
        self.append(case, self.state(case).records[record]["stream"], "number.assign", {"record": record, "number": number})

    def explain(self, case, digest, text):
        """Why an event was written, said afterwards: beside it, for every reader of it."""
        self.append(case, self.state(case).events[digest][0]["stream"], "reason", {"of": digest, "text": text})

    def hold(self, case, ground):
        """A legal hold on the case. Returns what release() takes."""
        return self.append(case, self.state(case).case["stream"], "hold.set", {"ground": ground})

    def release(self, case, hold, ground):
        self.append(case, self.state(case).events[hold][0]["stream"], "hold.release", {"hold": hold, "ground": ground})

    def erase(self, case, records, ground, notify=None):
        """Destroy the content of records: every version, every event in any stream that repeats it or says
        why it was changed, what happened to a carrier, the hashes of the files it was imported from, and the
        copies only it held. What stays is that something was there, and that it was erased, when and on
        what ground. Returns what is left for a person to look at."""
        if self.writing:
            raise RuleError("erase is a command of its own")
        with self.command():
            state, rids, gone, found = self.state(case), set(records), set(), set()
            while True:
                more = {d for d, (h, b) in state.events.items() if b and d not in gone and self._holds(h, b, rids, gone)}
                found |= {state.events[d][1].get("record") for d in more}
                rids |= {state.events[d][1]["record"] for d in more if state.events[d][0]["kind"] == "custody.event"}
                if not more:
                    break
                gone |= more
            if not set(records) <= found:
                raise RuleError("erase: no such record, or nothing of it is left")
            before = set()  # an import names the files of what it brought: the records written before it
            for d, (h, b) in state.events.items():
                if h["kind"] == "import" and b and before & gone:
                    gone.add(d)
                before.add(d)
            files = {b["file"]["object"] for d in gone if "file" in (b := state.events[d][1])}
            for stream, ids in list(state.heads.items()):
                here = [d for d in ids if d in gone]
                if here:
                    whole = sorted(r for r in rids if r in state.records and state.records[r]["stream"] == stream)
                    self.append(case, stream, "erase", {"events": here, "records": whole, "ground": ground,
                                                        **({"notify": notify} if notify else {})})
                    self.db.executemany("UPDATE events SET body = NULL, salt = NULL WHERE id = ?", [(d,) for d in here])
                    for d in here:
                        state.events[d] = (state.events[d][0], None)
            self.db.executemany("INSERT OR IGNORE INTO doomed VALUES (?)", [(f,) for f in files])
        self.states.pop(case, None)
        naming = set()
        for h, b in state.events.values():
            if b and h["kind"] not in ("erase", "export") and any(r["ref"] in rids for r in e.references(b)):
                number = (state.records.get(b.get("record")) or {}).get("number")
                naming.add(number if number and h["kind"] != "ai.propose" else f"{h['kind']} ({h['stream']} {h['seq']})")
        left = ["these name what was erased; see whether they repeat it: " + ", ".join(sorted(naming))] if naming else []
        left += self.destroy()
        strays = self.strays()
        if strays:
            left.append("no event names these files; see whether one is a copy of what was erased: " + ", ".join(strays))
        self.state(case)
        return left

    def destroy(self):
        """Finish an erasure: the files it named, the records a check left in clear, and the write-ahead log,
        where the old content still stands. Returns what could not be done."""
        for folder in self.folder.glob("check-*"):
            shutil.rmtree(folder, ignore_errors=True)
        try:
            with self.command():  # nobody takes the same file in again while it goes
                for place, in self.db.execute("SELECT object FROM doomed").fetchall():
                    if place not in self._named():
                        self._object(place).unlink(missing_ok=True)
                self.db.execute("DELETE FROM doomed")
            busy, _, _ = self.db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        except sqlite3.OperationalError:
            busy = True
        return ["another program has the journal open: until it closes, the old content stays in journal.sqlite-wal; "
                "open the store again after that"] if busy else []

    def strays(self):
        """Files no event names: what a crash left, or what a journal put back from an older copy does not know
        yet. Nothing here removes them."""
        named = self._named()
        return sorted(str(p.relative_to(self.folder)) for p in (self.folder / "objects").rglob("*")
                      if p.is_file() and p.name not in named)

    def _named(self):
        return {b["file"]["object"] for c in self.cases() for _, b in self.state(c).events.values() if b and "file" in b}

    @staticmethod
    def _holds(header, body, rids, gone):
        """Whether an event carries something of these records, or speaks of an event that does."""
        kind = header["kind"]
        if kind in ("number.assign", "erase", "export", "check.run"):
            return False
        if kind == "reason":
            return body["of"] in gone
        if kind == "declassify":
            return body["body"].get("record") in rids or e.event_id(body["event"]) in gone
        return body.get("record") in rids or kind == "custody.event" and body["content"]["carrier"]["ref"] in rids

    # Points and exports.

    def held(self):
        """What the journals no longer hold of the points made over them: a journal shorter than a point saw
        it, or other events under a point, or a point missing from the run. Nobody can do this through the
        program; it is what a hand on the database file leaves. Points removed from the end together with the
        events they saw leave nothing here: that shows only against a file given out earlier."""
        wrong, last = [], None
        for seq, digest, data in self.db.execute("SELECT seq, id, point FROM points ORDER BY seq"):
            point = e.parse(data)
            if seq != (0 if last is None else last[0] + 1) or point.get("prev") != (last[1] if last else None):
                wrong.append(f"point {seq} does not follow point {last[0] if last else 'none'}: points were removed")
            last = (seq, digest)
        for seq, c, b, s_, size, tree in self.db.execute(
                "SELECT point, case_id, branch, stream, size, root FROM heads ORDER BY point"):
            ids = [e.raw(i) for i, in self.db.execute("SELECT id FROM events WHERE case_id=? AND branch=? AND stream=? "
                                                      "ORDER BY seq LIMIT ?", (c, b, s_, size))]
            if len(ids) < size:
                wrong.append(f"{s_} holds {len(ids)} events, fewer than the {size} point {seq} holds")
            elif e.root([e.leaf(i) for i in ids]) != tree:
                wrong.append(f"{s_} is not the journal point {seq} holds: its first {size} events differ")
        return wrong

    def point(self):
        """One root over the heads of every journal here. Each head goes in under fresh salt, in an order only
        this deployment can compute, so the root says neither how many events there are nor whose."""
        journals = [(hmac.new(self.order, e.journal_id(c, b, s), hashlib.sha256).digest(), c, b, s)
                    for c, b, s in self.db.execute("SELECT DISTINCT case_id, branch, stream FROM events")]
        if not journals:
            raise RuleError("nothing to point at")
        broken = self.held()
        if broken:
            raise RuleError("no point is made over journals that are not what earlier points hold: " + "; ".join(broken))
        with self.command():
            last = self.db.execute("SELECT seq, id FROM points ORDER BY seq DESC LIMIT 1").fetchone()
            heads, leaves, latest = [], [], ""
            for _, c, b, s in sorted(journals):
                ids = [e.raw(i) for i, in self.db.execute("SELECT id FROM events WHERE case_id=? AND branch=? AND stream=? "
                                                          "ORDER BY seq", (c, b, s))]
                salt, tree = secrets.token_bytes(32), e.root([e.leaf(i) for i in ids])
                heads.append((c, b, s, salt, tree, len(ids)))
                leaves.append(e.leaf(e.head_leaf(salt, e.journal_id(c, b, s), tree, len(ids))))
                header, = self.db.execute("SELECT header FROM events WHERE id = ?", (e.name(ids[-1]),)).fetchone()
                latest = max(latest, e.parse(header)["recorded_at"])
            if last:
                latest = max(latest, e.parse(self.db.execute("SELECT point FROM points WHERE seq = ?", (last[0],)).fetchone()[0])["at"])
            point = {"v": e.POINT, "deployment": self.id, "seq": last[0] + 1 if last else 0, "at": after(latest)[0],
                     "root": e.name(e.root(leaves)), "size": len(leaves)}
            if last:
                point["prev"] = last[1]
            digest = e.point_id(point)
            self.db.execute("INSERT INTO points VALUES (?,?,?,?,NULL)", (point["seq"], digest, e.canonical(point),
                            e.canonical(e.sign(self.seal, digest))))
            self.db.executemany("INSERT INTO heads VALUES (?,?,?,?,?,?,?,?)",
                                [(point["seq"], place, *head) for place, head in enumerate(heads)])
        return point

    def stamp_from(self, seq, url, ca):
        """Ask the authority at this address for a token over a point, and keep it once it verifies."""
        data, = self.db.execute("SELECT point FROM points WHERE seq = ?", (seq,)).fetchone()
        try:
            token = ask_authority(data, url)
        except (OSError, ValueError) as error:
            raise RuleError(f"point {seq} is made and is not stamped: {url} did not answer ({error}); stamp it later "
                            f"with point --token") from error
        self.stamp(seq, token, ca)
        return e.stamped(token)[1]

    def stamp(self, seq, token, ca):
        """Keep the RFC 3161 token an authority gave over a point, once openssl has verified it against the
        authority's certificate: a point takes one token, and for good."""
        row = self.db.execute("SELECT point FROM points WHERE seq = ?", (seq,)).fetchone()
        if row is None:
            raise RuleError(f"there is no point {seq}")
        data = row[0]
        if e.stamped(token)[0] != hashlib.sha256(data).digest():
            raise RuleError("the token is not over this point")
        when = e.stamped(token)[1]
        if e.parse(data)["at"] > e.skew_after(when):
            raise RuleError(f"the point is dated after its own time-stamp, {when}: the clock that wrote it is wrong")
        try:
            good = vouched(data, token, ca, when)
        except e.NoAttime as error:
            raise RuleError(str(error)) from None
        if not good:
            raise RuleError("the token does not verify against that authority")
        self.db.execute("UPDATE points SET token = ? WHERE seq = ?", (token, seq))

    def anchor(self, seq, ots=None, rekor=None, rekor_key=None):
        """Anchor a point outside the deployment: its hash to OpenTimestamps calendars (`ots`, their addresses),
        its signature to a transparency log (`rekor`, its address). Both are kept, or neither. A point takes one
        anchor of each kind; what a calendar adds later is kept beside its first proof (`upgrade`)."""
        row = self.db.execute("SELECT point, signature FROM points WHERE seq = ?", (seq,)).fetchone()
        if row is None:
            raise RuleError(f"there is no point {seq}")
        point, signature = e.parse(row[0]), e.parse(row[1])
        have = {kind for kind, in self.db.execute("SELECT DISTINCT kind FROM anchors WHERE point = ?", (seq,))}
        if ots and "ots" in have:
            raise RuleError(f"point {seq} is in OpenTimestamps already; fetch its Bitcoin path with --upgrade")
        if rekor and "rekor" in have:
            raise RuleError(f"point {seq} stands in a log already")
        with self.command():
            if ots:
                try:
                    proof = A.ots_stamp(row[0], ots)
                except (OSError, ValueError) as error:
                    raise RuleError(f"OpenTimestamps: {error}") from None
                self.db.execute("INSERT INTO anchors VALUES (?, 'ots', 0, ?)", (seq, proof))
            if rekor:  # last: the log holds for good what it takes in, so it takes in only what is kept
                try:
                    entry = A.rekor_entry(point, signature, e.spki(self.seal.public_key()), rekor, rekor_key)
                except (OSError, ValueError) as error:
                    raise RuleError(f"the log at {rekor}: {error}") from None
                self.db.execute("INSERT INTO anchors VALUES (?, 'rekor', 0, ?)", (seq, e.canonical(entry)))
        return [kind for kind, wanted in (("ots", ots), ("rekor", rekor)) if wanted]

    def upgrade(self, allowed=A.UPGRADES_FROM):
        """Ask the calendars for the Bitcoin path of each point that waits for one, and keep what they give.
        Returns the points that got one, and the calendars that did not answer."""
        got, failed = [], []
        latest = list(self.db.execute(
            "SELECT point, place, proof FROM anchors a WHERE kind = 'ots' AND place = "
            "(SELECT max(place) FROM anchors b WHERE b.point = a.point AND b.kind = 'ots') ORDER BY point"))
        for seq, place, proof in latest:
            if any(kind == "bitcoin" for _, kind, _ in A.ots_read(proof)[1]):
                continue
            try:
                better = A.ots_upgrade(proof, allowed=allowed)
            except (OSError, ValueError) as error:
                failed.append(f"point {seq}: {error}")
                continue
            if better:
                with self.command():
                    self.db.execute("INSERT INTO anchors VALUES (?, 'ots', ?, ?)", (seq, place + 1, better))
                got.append(seq)
        return got, failed

    def mark(self, tsa=None, ca=None, ots=None, rekor=None, rekor_key=None):
        """A new point with its time-stamp and its anchors, kept together or not at all."""
        try:
            with self.command():
                seq = self.point()["seq"]
                if tsa:
                    data, = self.db.execute("SELECT point FROM points WHERE seq = ?", (seq,)).fetchone()
                    try:
                        token = ask_authority(data, tsa)
                    except (OSError, ValueError) as error:
                        raise RuleError(f"{tsa} did not answer ({error})") from None
                    self.stamp(seq, token, ca)
                if ots or rekor:
                    self.anchor(seq, ots, rekor, rekor_key)
        except RuleError as error:
            raise RuleError(f"no point is kept: {error}") from None
        return seq

    def export(self, case, recipient, path, opened=None, at=None, tsa=None, ca=None, ots=None, rekor=None, rekor_key=None):
        """Everything one recipient may read, as one file, and the event that says so. The file is made at a
        new point, or at an earlier one, `at`: that is how a point stamped since goes out with its token. A new
        point that is to go out anchored is kept, with its anchors, before the file is made: a log never forgets
        a point, so the journal does not either, even when the file then cannot be given."""
        path = Path(path)
        if path.exists():
            raise RuleError(f"{path} is there already")
        if at is not None or not (ots or rekor):
            return self._give(case, recipient, path, opened, at, tsa, ca)
        broken = self.held()
        if broken:
            raise RuleError("the journals are not what the last point holds: " + "; ".join(broken))
        try:
            at = self.mark(tsa, ca, ots, rekor, rekor_key)
        except RuleError as error:
            raise RuleError(f"nothing is given, and {error}") from None
        try:
            return self._give(case, recipient, path, opened, at, None, ca)
        except RuleError as error:
            raise RuleError(f"{error}; point {at} is kept with its anchors, and nothing is given") from None

    def _give(self, case, recipient, path, opened, at, tsa, ca):
        opened = opened or {}
        part = path.with_name(f".{path.name}.part")
        broken = self.held()
        if broken:
            raise RuleError("the journals are not what the last point holds: " + "; ".join(broken))
        with self.command():
            state = self.state(case)
            if at is None:
                at = self.point()["seq"]
                if tsa:
                    data, = self.db.execute("SELECT point FROM points WHERE seq = ?", (at,)).fetchone()
                    try:
                        token = ask_authority(data, tsa)
                    except (OSError, ValueError) as error:
                        raise RuleError(f"nothing is given, and no point is kept: {tsa} did not answer ({error})") from None
                    try:
                        self.stamp(at, token, ca)
                    except RuleError as error:
                        raise RuleError(f"nothing is given, and no point is kept: {error}") from None
            sizes = {s: n for s, n in self.db.execute("SELECT stream, size FROM heads WHERE point = ? AND case_id = ?", (at, case))}
            if not sizes:
                raise RuleError(f"the case is not under point {at}")
            streams = [s for s in e.AUDIENCE if s in sizes and (
                e.may_read(recipient, s) == e.YES or s in opened and e.may_read(recipient, s) == e.ASK)]
            refused = [s for s in opened if s not in streams or e.may_read(recipient, s) == e.YES and s not in GUARDED]
            if refused:
                raise RuleError(f"{', '.join(refused)}: not here, never given to {recipient}, or theirs without a decision")
            if recipient != "team":
                unopened = [s for s in streams if s in GUARDED and not opened.get(s, "").strip()]
                if unopened:
                    raise RuleError(f"{', '.join(unopened)}: privileged or without prejudice, and no lawyer has signed an "
                                    f"access policy for this case; give it to {recipient} only by decision, with its ground "
                                    f"(--open {unopened[0]}=GROUND)")
            why = {(h["stream"], b["of"]) for h, b in state.events.values() if h["kind"] == "reason" and b}
            for s in streams:
                for digest in state.heads[s][:sizes[s]]:
                    if digest in state.erased and state.heads[s].index(state.erased[digest]) >= sizes[s]:
                        raise RuleError(f"something under point {at} was erased since; make a new point")
                for digest in state.heads[s][sizes[s]:]:
                    body = state.events[digest][1] or {}
                    if body.get("prior") in state.heads[s][:sizes[s]] and "reason" not in body and (s, digest) not in why:
                        raise RuleError(f"{s} {state.events[digest][0]['seq']} replaced since what point {at} holds, and gives no "
                                        "reason: give it with explain(), or make a new point")
            lines = self._lines(case, recipient, streams, at)
            data = b"".join(line + b"\n" for line in lines)
            digest = e.point_id(e.parse(lines[1])["point"])
            runs = [(d, b) for d, (h, b) in state.events.items() if h["kind"] == "check.run"]
            good = runs and runs[-1][1]["passed"] and all(
                runs[-1][1]["over"].get(s, {}).get("size") == n for s, n in sizes.items() if s != "log")
            try:
                with open(part, "wb") as handle:
                    handle.write(data)
                    handle.flush()
                    os.fsync(handle.fileno())
                wrong = verify(part, ca)[2] + _second_reader(part)
                if wrong:
                    raise RuleError(f"the file this export would give does not verify, and is not given: {wrong[0]}")
                self.append(case, "log", "export", {
                    "recipient": recipient, "streams": streams, "point": digest, "sha256": hashlib.sha256(data).hexdigest(),
                    "withheld": [w["record"] for w in e.parse(lines[0])["withheld"]],
                    **({"opened": opened} if opened else {}), **({"check": runs[-1][0]} if good else {})})
            except BaseException:
                part.unlink(missing_ok=True)
                raise
        os.replace(part, path)
        _sync(path.parent)
        return streams

    def _lines(self, case, recipient, streams, seq):
        state = self.state(case)
        heads = list(self.db.execute("SELECT place, case_id, branch, stream, salt, root, size FROM heads WHERE point = ? "
                                     "ORDER BY place", (seq,)))
        leaves = [e.leaf(e.head_leaf(h[4], e.journal_id(h[1], h[2], h[3]), h[5], h[6])) for h in heads]
        sizes = {h[3]: h[6] for h in heads if h[1] == case}
        shown = [state.events[d] for s in streams for d in state.heads[s][:sizes[s]]]
        point, signature, token = self.db.execute("SELECT point, signature, token FROM points WHERE seq = ?", (seq,)).fetchone()
        anchors = {kind: e.b64(proof) if kind == "ots" else e.parse(proof) for kind, proof in self.db.execute(
            "SELECT kind, proof FROM anchors a WHERE point = ? AND place = "
            "(SELECT max(place) FROM anchors b WHERE b.point = a.point AND b.kind = a.kind)", (seq,))}
        lines = [{"pack": e.PACK, "case": case, "recipient": recipient, "streams": streams, "absent": absent(recipient, streams),
                  "deployment": {"id": self.id, "spki": e.b64(e.spki(self.seal.public_key()))}, "withheld": closed(shown, streams)},
                 {"point": e.parse(point), "signature": e.parse(signature), **({"token": e.b64(token)} if token else {}),
                  **({"anchors": anchors} if anchors else {})}]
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


# Until a case carries an access policy signed by its lawyer, the streams of legal privilege and of without
# prejudice talks go to nobody but the team without a decision and its ground, whatever the default table says.
GUARDED = ("lpp-advice", "lpp-lit", "wp")

def absent(recipient, streams):
    """The streams a recipient reads by default and a file does not hold."""
    return [s for s in e.AUDIENCE if e.may_read(recipient, s) == e.YES and s not in streams]


def closed(events, streams):
    """The records these events name and these streams do not hold: what a file says it withholds."""
    events = list(events)
    named, here = set(), {b["record"] for h, b in events if b and "record" in b}
    for header, body in events:
        if body is None:
            continue
        if header["kind"] == "declassify":  # a name inside it is seen from the stream it came from
            named |= {(r["ref"], r.get("stream", body["event"]["stream"])) for r in e.references(body["body"])}
        else:
            named |= {(r["ref"], r["stream"]) for r in e.references(body) if "stream" in r}
    return [{"record": r, "stream": s} for r, s in sorted(named) if s not in streams and r not in here]


# Reading.

def replay(state, events):
    """Events into a state, in the order of the case: ids and commitments, the rules, then the signatures.
    Returns what is wrong."""
    errors, opening = [], None
    for header, digest, signature, body, salt in sorted(events, key=lambda x: str(x[0].get("recorded_at"))):
        e.check_header(header)
        at = f"{header['stream']} {header['seq']}"
        if e.event_id(header) != digest:
            errors.append(f"{at}: the id is not the hash of the header")
        if body is not None and e.commitment(salt, body) != header["body"]:
            errors.append(f"{at}: the content is not what the header committed to")
        state.apply(header, digest, body)
        key = state.keys.get(header["author"])
        if key is None and header["kind"] != "case.create":
            errors.append(f"{at}: the author's key was never added")
        elif signature["key"] != header["author"] or key and not e.signed(key["public"], digest, signature):
            errors.append(f"{at}: the signature does not hold")
        if header["kind"] == "case.create":
            opening = (digest, signature, at)
        elif header["kind"] == "key.add" and header["author"] == state.founder and opening:
            if not e.signed(key["public"], opening[0], opening[1]):
                errors.append(f"{opening[2]}: the signature does not hold")
            opening = None
    if opening:
        errors.append("the key that opened the case was never declared")
    return errors


def _second_reader(path):
    """What the second reader finds wrong in a file, when node and the reader are here; nothing otherwise."""
    reader = Path(__file__).resolve().parent.parent / "verify" / "verify.mjs"
    if not shutil.which("node") or not reader.exists():
        return []
    run = subprocess.run(["node", str(reader), str(path)], capture_output=True, text=True)
    lines = [line.split("WRONG", 1)[1].strip() for line in run.stdout.splitlines() if "WRONG" in line]
    if run.returncode and not lines:
        lines = [run.stdout.strip() or run.stderr.strip() or "the second reader refused it"]
    return [f"the second reader: {line}" for line in lines]


def ask_authority(data, url, timeout=30):
    """A token over these bytes from a time-stamping authority over HTTP (RFC 3161, section 3.4): the query is
    made by openssl, sent as is, and the answer is kept as it came."""
    import urllib.parse
    import urllib.request
    if urllib.parse.urlsplit(url).scheme not in ("http", "https"):
        raise ValueError("an authority is asked over http or https")
    with tempfile.TemporaryDirectory() as folder:
        (Path(folder) / "p").write_bytes(data)
        made = subprocess.run(["openssl", "ts", "-query", "-data", f"{folder}/p", "-sha256", "-cert", "-out", f"{folder}/q"],
                              capture_output=True, text=True)
        if made.returncode:
            raise ValueError("openssl could not make the query")
        query = (Path(folder) / "q").read_bytes()
        request = urllib.request.Request(url, data=query, headers={"Content-Type": "application/timestamp-query"})
        with urllib.request.urlopen(request, timeout=timeout) as answer:
            if answer.headers.get_content_type() != "application/timestamp-reply":
                raise ValueError(f"the answer is {answer.headers.get_content_type()}, not a time-stamp reply")
            token = answer.read()
        (Path(folder) / "r").write_bytes(token)
        asked, = _nonces(["-query", "-in", f"{folder}/q"]) or [None]
        given = _nonces(["-reply", "-in", f"{folder}/r"])
        if asked is None or given != [asked]:
            raise ValueError("the answer does not carry the nonce of the query: it is not an answer to it")
    return token


def _nonces(args):
    """The nonces openssl reads in a time-stamp query or reply."""
    text = subprocess.run(["openssl", "ts", *args, "-text"], capture_output=True, text=True).stdout
    return [line.split(":", 1)[1].strip() for line in text.splitlines() if line.strip().startswith("Nonce:")]


def vouched(data, token, ca, when=None):
    """Whether the token over these bytes was signed by the authority whose certificate this is, as at `when`."""
    return e.vouched(data, token, ca, when)


def verify(path, ca=None, earlier=None, rekor_key=None):
    """Check an exported file with nothing but the file, and, when one is given, against an earlier file of
    the same case. Returns the state, the pack's first line, what is wrong, and what the reader should know.
    `ca` is the certificate of the time-stamping authority and `rekor_key` the public key of the log, each
    from a source the reader trusts."""
    try:
        state, pack, point, errors, notes = _verify(path, ca, rekor_key)
        if earlier is not None:
            before, first, then, wrong, _ = _verify(earlier, None, None)
            more, beside = _follows(before, first, then, state, pack, point)
            errors += [f"the earlier file: {line}" for line in wrong] + more
            notes += beside
    except (KeyError, IndexError, TypeError, AttributeError, OverflowError, RecursionError) as error:
        raise e.FormatError(f"the file is malformed ({type(error).__name__}: {error})") from error
    return state, pack, errors, notes


def _follows(before, first, then, state, pack, point):
    """Whether a later file holds what an earlier one did, in place, and explains what it changed of it; and
    what could not be compared."""
    if first["case"] != pack["case"] or first["deployment"] != pack["deployment"]:
        return ["the earlier file is of another case or another deployment"], []
    if point["seq"] < then["seq"]:
        return ["the earlier file is the later one"], []
    errors, notes = [], []
    if point["seq"] == then["seq"] and point != then or point["seq"] == then["seq"] + 1 and point["prev"] != e.point_id(then):
        errors.append("the points of the two files do not follow each other: they are of two histories")
    why = {b["of"] for h, b in state.events.values() if h["kind"] == "reason" and b}
    for stream, old in before.heads.items():
        new = state.heads.get(stream)
        if new is None:
            if stream in pack["streams"] or stream in pack["absent"]:
                errors.append(f"{stream}: was in the earlier file and is gone")
            else:
                notes.append(f"{stream}: was in the earlier file, is not in this one, and was not compared")
            continue
        if new[:len(old)] != old:
            errors.append(f"{stream}: is not the same journal the earlier file held")
            continue
        for digest in new[len(old):]:
            header, body = state.events[digest]
            if header["recorded_at"] <= then["at"]:
                errors.append(f"{stream} {header['seq']}: is dated before the point of the earlier file, and was not in it")
            if body and body.get("prior") in before.events and "reason" not in body and digest not in why:
                errors.append(f"{stream} {header['seq']}: replaces a version the earlier file gave out, and gives no reason")
    return errors, notes


def _anchored(pointed, spki, rekor_key):
    """What is wrong with the anchors of a point, and what they say."""
    errors, notes = [], []
    point, anchors = pointed["point"], pointed.get("anchors", {})
    if "ots" in anchors:
        try:
            over, found = A.ots_read(e.unb64(anchors["ots"]))
        except e.FormatError as error:
            errors.append(f"the OpenTimestamps proof cannot be read: {error}")
        else:
            if over != hashlib.sha256(e.canonical(point)).digest():
                errors.append("the OpenTimestamps proof is not over this point")
            else:
                wrong, said = A.ots_notes(found)
                errors, notes = errors + wrong, notes + said
    if "rekor" in anchors:
        wrong, said, when = A.rekor_check(anchors["rekor"], point, spki, rekor_key)
        errors, notes = errors + wrong, notes + said
        if when and point["at"] > e.skew_after(when):
            errors.append(f"the point is dated {point['at']}, more than five minutes after the log took it in, {when}")
    return errors, notes


def _verify(path, ca, rekor_key=None):
    data = Path(path).read_bytes()
    errors, notes = [], []
    if not data.endswith(b"\n"):
        raise e.FormatError("the file is cut short")
    raw = data[:-1].split(b"\n")
    lines = [e.parse(line) for line in raw]
    if len(lines) < 5:
        raise e.FormatError("the file is cut short")
    pack, pointed = lines[0], lines[1]
    for what, at in (("pack.first", 0), ("pack.point", 1), ("pack.seal", -1)):
        shape(what, lines[at], f"line {at % len(lines) + 1}")
    deployment = e.public_key(e.unb64(pack["deployment"]["spki"]))
    sealing = e.key_id(e.unb64(pack["deployment"]["spki"]))
    body = b"".join(line + b"\n" for line in raw[:-1])
    if lines[-1]["seal"]["key"] != sealing or not e.signed(deployment, e.name(e.h("pack", body)), lines[-1]["seal"]):
        errors.append("the seal of the file does not hold")
    elif e.high_s(lines[-1]["seal"]):
        notes.append("the seal is in its high-S form, which this program never writes: the file may have been sealed "
                     "again without the key; compare files by their contents, not by their sha256")
    point = pointed["point"]
    e.check_moment(point["at"])
    if point["deployment"] != pack["deployment"]["id"]:
        errors.append("the point is of another deployment")
    if ("prev" in point) != (point["seq"] > 0):
        errors.append("the point names the one before it from 1 on, and only then")
    if pointed["signature"]["key"] != sealing or not e.signed(deployment, e.point_id(point), pointed["signature"]):
        errors.append("the signature of the point does not hold")
    for stream in pack["streams"]:
        if e.may_read(pack["recipient"], stream) == e.NO:
            errors.append(f"{stream} is never given to {pack['recipient']}")
    if pack["absent"] != absent(pack["recipient"], pack["streams"]):
        errors.append("the file does not say which of this recipient's journals it leaves out")

    at, found, events = 2, [], []
    while at < len(lines) - 1:
        journal = lines[at]
        shape("pack.journal", journal, f"line {at + 1}")
        stream, head = journal["journal"]["stream"], journal["head"]
        size = head["size"]
        here = lines[at + 1:min(at + 1 + size, len(lines) - 1)]
        if len(here) != size:
            raise e.FormatError(f"{stream}: the head counts {size} events, and the file holds fewer")
        for i, line in enumerate(here):
            shape("pack.event", line, f"line {at + 2 + i}")
            header = line["event"]
            if (header["stream"], header["case"], header["seq"]) != (stream, pack["case"], i):
                raise e.FormatError(f"{stream} {i}: an event of another journal, or out of its place")
            if header["recorded_at"] > point["at"]:
                errors.append(f"{stream} {i}: is dated after the point it lies under")
            events.append((header, e.event_id(header), line["signature"], line.get("body"),
                           e.unb64(line["salt"]) if "salt" in line else None))
        tree = e.root([e.leaf(e.raw(x[1])) for x in events[-size:]])
        if e.name(tree) != head["root"]:
            errors.append(f"{stream}: the events do not make the root of their journal")
        leaf = e.leaf(e.head_leaf(e.unb64(head["salt"]), e.journal_id(pack["case"], "main", stream), tree, size))
        if not e.included(head["place"], point["size"], leaf, [e.raw(p) for p in journal["proof"]], e.raw(point["root"])):
            errors.append(f"{stream}: the journal is not under the point")
        found.append(stream)
        at += 1 + size
    if found != pack["streams"]:
        errors.append("the journals in the file are not the ones it names")
    state = State(set(found))
    try:
        errors += replay(state, events)
        errors += state.settle()
    except (RuleError, e.FormatError) as error:
        errors.append(str(error))
    if state.case and state.case["home"] != {"id": pack["deployment"]["id"], "key": sealing}:
        errors.append("the case has another home than the deployment that made this file")
    if pack["withheld"] != closed(state.events.values(), pack["streams"]):
        errors.append("the list of what is withheld is not true to the events")

    notes.append(f"made at point {point['seq']}, {point['at']}; whether there is a later one, or another history of the case "
                 "under this one, no file can say: compare two with --earlier")
    if "token" not in pointed:
        notes.append("the point carries no time-stamp: nothing here proves when it was made")
    else:
        token = e.unb64(pointed["token"])
        over, when = e.stamped(token)
        if over != hashlib.sha256(e.canonical(point)).digest():
            errors.append("the time-stamp is not over this point")
        if point["at"] > e.skew_after(when):
            errors.append(f"the point is dated {point['at']}, more than five minutes after its own time-stamp, {when}")
        if ca is None:
            notes.append(f"the point carries what reads as a time-stamp of {when}; nobody has vouched for it yet: name the "
                         "certificate of its authority with --ca")
        else:
            try:
                good = vouched(e.canonical(point), token, ca, when)
            except e.NoAttime as error:
                errors.append(f"the time-stamp is not checked: {error}")
            else:
                if good:
                    notes.append(f"everything here existed by {when}, says the time-stamp of that authority, checked as at "
                                 "that time and without its revocation status")
                else:
                    errors.append("the time-stamp does not verify against that authority")
    wrong, said = _anchored(pointed, e.unb64(pack["deployment"]["spki"]), rekor_key)
    errors, notes = errors + wrong, notes + said
    if pack["absent"]:
        notes.append("the sender says there is nothing for you in: " + ", ".join(pack["absent"]))
    if pack["withheld"]:
        grounds = [w["stream"] for w in pack["withheld"]]
        notes.append(f"{len(grounds)} records named here are withheld: " + ", ".join(
            f"{grounds.count(g)} under {g}" for g in sorted(set(grounds))))
    if state.doubtful:
        notes.append("signed with a key after it was lost, before that was known; take their word only where a later event "
                     "of another key repeats it: " + ", ".join(state.doubtful))
    notes.append(f"compare with what the sender told you another way: deployment key {sealing}")
    return state, pack, point, errors, notes


def printable(text):
    """Text from a file on one line, with nothing in it that moves the cursor or turns the writing."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode() for c in text)


def anchoring(args, everything=False):
    """The calendars, the log and the log's key a command names; the usual ones for --anchor, or for `anchor`
    when it names none."""
    usual = everything and not args.ots and not args.rekor or args.anchor
    ots = args.ots or (list(A.CALENDARS) if usual else None)
    rekor = args.rekor or (A.REKOR if usual else None)
    return ots, rekor, A.log_key(args.rekor_key) if args.rekor_key else None


def main(argv=None):
    import records

    parser = argparse.ArgumentParser(prog="journal.py", description=__doc__.split("\n")[0])
    sub = parser.add_subparsers(dest="do", required=True)
    for word, arguments in {"import": ("case", "store"), "log": ("store",), "check": ("store",), "point": ("store",),
                            "export": ("store", "recipient", "file"), "verify": ("file",), "project": ("what", "folder"),
                            "hold": ("store",), "release": ("store", "hold"), "anchor": ("store",)}.items():
        command = sub.add_parser(word)
        for argument in arguments:
            command.add_argument(argument)
        if word == "point":
            command.add_argument("--token", help="an RFC 3161 response over the last point, or over --at")
            command.add_argument("--tsa", help="the address of a time-stamping authority to ask for a token over the new point")
            command.add_argument("--ca", help="the certificate of the authority that gave it, from a source you trust")
            command.add_argument("--at", type=int)
        if word in ("point", "export", "anchor"):
            command.add_argument("--anchor", action="store_true", help="anchor the new point in OpenTimestamps and in "
                                 "Sigstore's public log, at their usual addresses" if word != "anchor" else argparse.SUPPRESS)
            command.add_argument("--ots", action="append", metavar="URL",
                                 help="an OpenTimestamps calendar to hand the point to, in place of the usual ones")
            command.add_argument("--rekor", metavar="URL", help="a transparency log to put the point in, in place of "
                                 f"{A.REKOR}")
            command.add_argument("--rekor-key", help="the public key of that log, from a source you trust")
        if word == "anchor":
            command.add_argument("--at", type=int, help="the point to anchor; the last one if left out")
            command.add_argument("--upgrade", action="store_true",
                                 help="fetch from the calendars the Bitcoin path of each point that waits for one")
        if word == "export":
            command.add_argument("--at", type=int, help="an earlier point, to send it with its token")
            command.add_argument("--tsa", help="the address of a time-stamping authority: the new point goes out stamped")
            command.add_argument("--ca", help="the certificate of that authority, from a source you trust")
            command.add_argument("--open", action="append", default=[], metavar="STREAM=GROUND",
                                 help="a stream given to this recipient by decision, and why")
        if word in ("hold", "release"):
            command.add_argument("--ground", required=True, help="why: the proceedings in contemplation, or what ended them")
        if word == "verify":
            command.add_argument("--ca", help="the certificate of the time-stamping authority, from a source you trust")
            command.add_argument("--rekor-key", help="the public key of the transparency log, from a source you trust")
            command.add_argument("--earlier", help="a file of the same case you were given before")
    args = parser.parse_args(argv)
    try:
        if args.do == "verify":
            key = A.log_key(args.rekor_key) if args.rekor_key else None
            state, pack, errors, notes = verify(args.file, args.ca, args.earlier, key)
            print(f"{Path(args.file).name}: {len(state.events)} events in {len(pack['streams'])} journals for "
                  f"{pack['recipient']}, {len(errors)} wrong")
            for line in errors:  # words from the file are printed so that they cannot pass for ours
                print("  WRONG  " + printable(line))
            for line in notes:
                print("  NOTE   " + printable(line))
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
            part, changed = Path(f"{args.store}.{secrets.token_hex(8)}.part"), []
            try:
                store = Store(part)
                case = records.read(store, Path(args.case), changed)
                state = store.state(case)
                store.close()
                Path(args.store).parent.mkdir(parents=True, exist_ok=True)
                os.rename(part, args.store)
            finally:
                shutil.rmtree(part, ignore_errors=True)
            print(f"{len(state.records)} records in {sum(map(len, state.heads.values()))} events")
            for text in changed:
                print(f"  NOTE   brought to NFC: {printable(text[:60])}")
            return 0
        if not (Path(args.what if args.do == "project" else args.store) / "journal.sqlite").exists():
            print("no journal there")
            return 1
        store = Store(args.what if args.do == "project" else args.store)
        case = store.only_case()
        if args.do == "log":
            for digest, (header, body) in store.state(case).events.items():
                print(f"{header['recorded_at']}  {header['stream']:12} {header['seq']:5}  {header['kind']:16} {digest[7:19]}"
                      + ("" if body is not None else "  erased"))
        elif args.do == "project":
            records.write(store.state(case), Path(args.folder), store)
        elif args.do == "hold":
            event = store.hold(case, args.ground)
            print(f"held: nothing in this case is erased until it is released ({event})")
        elif args.do == "release":
            holds = [d for d, (h, b) in store.state(case).events.items() if h["kind"] == "hold.set" and d.startswith(args.hold)
                     or h["kind"] == "hold.set" and d[7:].startswith(args.hold)]
            if len(holds) != 1:
                raise RuleError(f"{args.hold} names {len(holds)} holds; give more of its id, as `log` prints it")
            store.release(case, holds[0], args.ground)
            print(f"released {holds[0]}")
        elif args.do == "check":
            passed, errors, notes = records.check(store, case)
            broken = store.held()
            errors, passed = errors + broken, passed and not broken
            print(f"{'passed' if passed else 'failed'}: {len(errors)} errors, {len(notes)} notes")
            for line in errors:
                print("  INVALID  " + line)
            for name in store.strays():
                print(f"  NOTE     no event names the file {name}")
            return 0 if passed else 1
        elif args.do == "point":
            if (args.token or args.tsa) and not args.ca:
                raise RuleError("a point takes one token, and for good: name the authority's certificate with --ca")
            ots, rekor, key = anchoring(args)
            if ots or rekor:
                if args.token:
                    raise RuleError("a new point is anchored as it is made; anchor an earlier one with `anchor --at`")
                seq = store.mark(args.tsa, args.ca, ots, rekor, key)
                print(f"point {seq}" + (f", stamped by {args.tsa}" if args.tsa else "") + ", anchored in "
                      + " and ".join(name for name, wanted in (("OpenTimestamps", ots), (rekor, rekor)) if wanted))
            elif args.tsa:
                point = store.point()
                when = store.stamp_from(point["seq"], args.tsa, args.ca)
                print(f"point {point['seq']} stamped by {args.tsa} at {when}")
            elif args.token:
                seq = args.at
                if seq is None:
                    seq, = store.db.execute("SELECT max(seq) FROM points").fetchone()
                store.stamp(seq, Path(args.token).read_bytes(), args.ca)
            else:
                sys.stdout.buffer.write(e.canonical(store.point()))
        elif args.do == "export":
            opened = dict(item.split("=", 1) if "=" in item else (item, "") for item in args.open)
            if args.tsa and not args.ca:
                raise RuleError("name the certificate of that authority with --ca")
            ots, rekor, key = anchoring(args)
            if (ots or rekor) and args.at is not None:
                raise RuleError("an earlier point goes out with the anchors it has; anchor it first with `anchor --at`")
            print("given: " + ", ".join(store.export(case, args.recipient, args.file, opened, args.at, args.tsa, args.ca,
                                                     ots, rekor, key)))
        elif args.do == "anchor":
            if args.upgrade:
                got, failed = store.upgrade()
                print(f"{len(got)} points got their Bitcoin path" + (f": {', '.join(map(str, got))}" if got else ""))
                for line in failed:
                    print(f"  NOTE   {printable(line)}")
                return 0
            ots, rekor, key = anchoring(args, everything=True)
            seq = args.at
            if seq is None:
                seq, = store.db.execute("SELECT max(seq) FROM points").fetchone()
                if seq is None:
                    raise RuleError("there is no point yet: make one with `point`")
            store.anchor(seq, ots, rekor, key)
            print(f"point {seq} anchored in " + " and ".join(
                name for name, wanted in (("OpenTimestamps", ots), (rekor, rekor)) if wanted))
        return 0
    except (RuleError, e.FormatError, OSError, sqlite3.Error) as error:
        print(f"refused: {printable(str(error))}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
