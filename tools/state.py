"""What a case is after its events: the records, their numbers, the keys, the holds; and the rules an event
must meet to be one of them. The store applies these rules before it writes, the reader of an export after
it has checked the bytes, so a journal that was written can be read.
"""

import json
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

import event as e

SCHEMAS = Path(__file__).resolve().parent.parent / "schema"
LETTERS = {"actor": "P", "request": "R", "carrier": "C", "source": "E", "act": "T", "excerpt": "X", "claim": "K",
           "finding": "ABCDEFGHIJLMNOPQRSTUVWXYZ", "use": "U", "custody": "V"}
OPEN_ONLY = {"case.create", "key.add", "key.revoke"}
NEVER_ERASED = OPEN_ONLY | {"number.assign", "export", "hold.set", "hold.release", "erase", "case.conclude"}


class RuleError(ValueError):
    """An event that the rules of the journal do not allow."""


def _validators():
    schemas = {p.name: json.loads(p.read_text(encoding="utf-8")) for p in SCHEMAS.glob("*.schema.json")}
    registry = Registry().with_resources((n, Resource.from_contents(s)) for n, s in schemas.items())
    kinds = [k for k in schemas["journal.schema.json"]["$defs"] if "." in k or k in ("export", "erase", "declassify", "access", "import", "reason")]
    return {k: Draft202012Validator({"$ref": f"journal.schema.json#/$defs/{k}"}, registry=registry) for k in kinds}


BODIES = _validators()


def watched_change(record, body):
    """Whether a new version changes what is never changed without a reason: a quotation, the date of an act,
    the polarity or the disposition of a use. Anything already given out needs one too; that is checked in
    settle(). Elsewhere a reason is welcome and not asked for, or every edit would carry the word "edit"."""
    old, new = record["content"] or {}, body["content"]
    watched = {"excerpt": ("text",), "act": ("at",), "use": ("polarity", "disposition")}.get(record["type"], ())
    return any(old.get(f) != new.get(f) for f in watched)


class State:
    """One case, built event by event. Each stream is read in its own order; what one stream says about
    another is checked by settle(), when all of them are in."""

    def __init__(self):
        self.case = None
        self.id = None
        self.keys = {}        # key id -> {public, holder, actor, from (seq 0 of the open stream), revoked}
        self.records = {}     # record id -> {type, stream, event, content, number, given, gone, ...}
        self.numbers = {}     # printed number -> record id
        self.events = {}      # event id -> (header, body or None)
        self.heads = {}       # stream -> ids in order
        self.holds = {}
        self.erased = {}      # event id -> the erase that names it
        self.forgotten = {}   # record id -> the stream it lay in, for records erased whole
        self.exports = []     # (when, the streams given)
        self.loose = []       # references settle() has yet to look at: (where, stream, reference)
        self.unexplained = [] # new versions without a reason: (where, stream, first written, replaced)

    # One event.

    def apply(self, header, digest, body):
        """Take one event in; body is None when it was erased. Raises before anything is changed."""
        stream, kind, at = header["stream"], header["kind"], f"{header['stream']} {header['seq']}"
        ids = self.heads.get(stream, [])
        if self.id is not None and header["case"] != self.id:
            raise RuleError(f"{at}: an event of another case")
        if header["branch"] != "main":
            raise RuleError(f"{at}: branches are not written in this stage")
        if header["seq"] != len(ids):
            raise RuleError(f"{at}: expected seq {len(ids)}")
        if ids and header["prev"] != ids[-1]:
            raise RuleError(f"{at}: prev is not the event before it")
        if digest in self.events:
            raise RuleError(f"{at}: the same event twice")
        if kind not in BODIES:
            raise RuleError(f"{at}: no such kind of event: {kind}")
        if body is not None:
            for error in BODIES[kind].iter_errors(body):
                raise RuleError(f"{at} {kind} {'/'.join(map(str, error.path))}: {error.message}")
        first = stream == "open" and header["seq"] == 0
        if first != (kind == "case.create"):
            raise RuleError(f"{at}: a case is opened by its first open event, and only by it")
        if kind in OPEN_ONLY and stream != "open":
            raise RuleError(f"{at}: {kind} lies in the open stream")
        if body is None and kind in NEVER_ERASED:
            raise RuleError(f"{at}: a {kind} is never erased")
        if body is not None:
            named = [(at, stream, ref) for ref in e.references(body)]
            getattr(self, "_" + kind.replace(".", "_"), self._plain)(header, digest, body)
            self.loose += named
        if first:
            self.id = header["case"]
        self.heads.setdefault(stream, []).append(digest)
        self.events[digest] = (header, body)

    def _plain(self, header, digest, body):
        pass

    def _case_create(self, header, digest, body):
        self.case = body

    def _key_add(self, header, digest, body):
        der = e.unb64(body["spki"])
        key = e.key_id(der)
        if key in self.keys:
            raise RuleError(f"{key} is added twice")
        self.keys[key] = {"public": e.public_key(der), "holder": body["holder"], "actor": body.get("actor"),
                          "at": header["recorded_at"], "revoked": None}

    def _key_revoke(self, header, digest, body):
        if body["key"] not in self.keys:
            raise RuleError(f"{body['key']} was never added")
        self.keys[body["key"]]["revoked"] = body["from"]

    def _blank(self, digest, stream):
        """An event of this stream whose content was erased."""
        return digest in self.events and self.events[digest][1] is None and self.events[digest][0]["stream"] == stream

    def _stub(self, rid, kind, header):
        self.records[rid] = {"type": kind, "stream": header["stream"], "number": None, "order": len(self.records),
                             "event": None, "content": None, "gone": True, "first": header["recorded_at"], "body": {}}
        return self.records[rid]

    def _version(self, header, digest, body, kind):
        """A new record, or the next version of one: in its own stream, over the version that stands."""
        rid, at, stream = body["record"], f"{header['stream']} {header['seq']}", header["stream"]
        record, prior = self.records.get(rid), body.get("prior")
        if record is None:
            if prior is not None and not self._blank(prior, stream):
                raise RuleError(f"{at}: a first version replaces nothing")
            record = self._stub(rid, kind, header)
        else:
            if prior is None or prior != record["event"] and not (record["event"] is None and self._blank(prior, stream)):
                raise RuleError(f"{at}: the version it replaces is not the one that stands")
            if record["type"] != kind or record["stream"] != stream:
                raise RuleError(f"{at}: a record keeps its type and its stream")
            if "reason" not in body:
                if record["content"] is not None and watched_change(record, body):
                    raise RuleError(f"{at}: this change needs a reason")
                self.unexplained.append((at, stream, record["first"], header["recorded_at"]))
        record.update(event=digest, content=body["content"], gone=False, at=header["recorded_at"],
                      body={k: body[k] for k in ("file", "seen", "method_item") if k in body})

    def _record_put(self, header, digest, body):
        self._version(header, digest, body, body["type"])

    def _ai_accept(self, header, digest, body):
        proposal = self.events.get(body["proposal"])
        if proposal is None or proposal[0]["kind"] != "ai.propose" or proposal[0]["stream"] != header["stream"]:
            raise RuleError("ai.accept: no such proposal in this stream before it")
        offered = proposal[1]
        if offered is not None:
            if (offered["record"], offered["type"]) != (body["record"], body["type"]):
                raise RuleError("ai.accept: another record than the proposal's")
            if (offered["content"] != body["content"]) != body["changed"]:
                raise RuleError("ai.accept: changed does not say whether the person changed the proposal")
        self._version(header, digest, body, body["type"])

    def _custody_receive(self, header, digest, body):
        self._version(header, digest, body, "carrier")

    def _custody_event(self, header, digest, body):
        if body["record"] in self.records:
            raise RuleError("custody.event: what happened is not rewritten; record another event")
        self._version(header, digest, {**body}, "custody")

    def _record_retract(self, header, digest, body):
        record, stream = self.records.get(body["record"]), header["stream"]
        if record is None and self._blank(body["prior"], stream):
            self.forgotten.setdefault(body["record"], stream)
            return
        if record is None or record["stream"] != stream or record["event"] != body["prior"] and not (
                record["event"] is None and self._blank(body["prior"], stream)):
            raise RuleError("record.retract: the version it withdraws is not the one that stands")
        record.update(event=digest, content=None, gone=True)

    def _number_assign(self, header, digest, body):
        record, number = self.records.get(body["record"]), body["number"]
        if record is None and any(self._blank(d, header["stream"]) for d in self.heads.get(header["stream"], [])):
            kind = next((k for k, letters in LETTERS.items() if len(letters) == 1 and number[0] == letters), "finding")
            record = self._stub(body["record"], kind, header)
        if record is None or record["stream"] != header["stream"]:
            raise RuleError("number.assign: no such record in this stream before it")
        if record["number"] is not None:
            raise RuleError(f"number.assign: the record is {record['number']} already")
        if number in self.numbers:
            raise RuleError(f"number.assign: {number} is taken")
        if number[0] not in LETTERS.get(record["type"], ""):
            raise RuleError(f"number.assign: {number} is not a number for {record['type']}")
        record["number"] = number
        self.numbers[number] = body["record"]

    def _hold_set(self, header, digest, body):
        self.holds[digest] = body["ground"]

    def _hold_release(self, header, digest, body):
        if body["hold"] not in self.holds:
            raise RuleError("hold.release: no such hold in force")
        del self.holds[body["hold"]]

    def _erase(self, header, digest, body):
        if self.holds:
            raise RuleError("erase: the case is under a hold")
        here = set(self.heads.get(header["stream"], []))
        for target in body["events"]:
            if target not in here:
                raise RuleError("erase: names an event that is not in this stream before it")
            if self.events[target][0]["kind"] in NEVER_ERASED:
                raise RuleError(f"erase: a {self.events[target][0]['kind']} is never erased")
            self.erased[target] = digest
        for rid in body["records"]:
            self.forgotten[rid] = header["stream"]

    def _declassify(self, header, digest, body):
        shown = body["event"]
        e.check_header(shown)
        if shown["case"] != header["case"]:
            raise RuleError("declassify: an event of another case")
        if e.commitment(e.unb64(body["salt"]), body["body"]) != shown["body"]:
            raise RuleError("declassify: the content shown is not what the event committed to")
        if e.open_to_readers_of(header["stream"], shown["stream"]):
            raise RuleError("declassify: opens nothing: its readers read that stream already")

    def _export(self, header, digest, body):
        for stream in body["streams"]:
            if e.may_read(body["recipient"], stream) == e.NO:
                raise RuleError(f"export: {stream} is never given to {body['recipient']}")
            if e.may_read(body["recipient"], stream) == e.ASK and stream not in body.get("opened", {}):
                raise RuleError(f"export: {stream} is opened to {body['recipient']} only by decision, with its ground")
        self.exports.append((header["recorded_at"], set(body["streams"])))

    # All of them.

    def settle(self, streams=None):
        """Check what crosses streams: every reference. `streams` are the ones at hand; None means all."""
        errors = []
        for at, stream, ref in self.loose:
            target, named = self.records.get(ref["ref"]), ref.get("stream")
            if target is None and ref["ref"] in self.forgotten:
                target = {"type": "record", "stream": self.forgotten[ref["ref"]]}
            if target is None:
                if streams is None or named is None or named in streams:
                    errors.append(f"{at}: names the record {ref['ref']}, which is not there")
            elif named is None and not e.open_to_readers_of(stream, target["stream"]):
                errors.append(f"{at}: names a {target['type']} of {target['stream']}, closed to a reader of {stream}, "
                              "and does not say so")
            elif named is not None and named != target["stream"]:
                errors.append(f"{at}: says the record lies in {named}, and it lies in {target['stream']}")
        for at, stream, first, replaced in self.unexplained:
            if any(first <= when < replaced and stream in given for when, given in self.exports):
                errors.append(f"{at}: replaces a version already given out, and needs a reason")
        for digest, (header, body) in self.events.items():
            if body is None and digest not in self.erased:
                errors.append(f"{header['stream']} {header['seq']}: the content is missing, and no erase says so")
        self.loose, self.unexplained = [], []
        return errors

    def check_author(self, header, signature):
        """The key that signed was added in the open stream, speaks for a person where one is needed, and was
        not revoked by then. The first key signs the opening of the case and its own adding."""
        key = self.keys.get(signature["key"])
        at = f"{header['stream']} {header['seq']}"
        if signature["key"] != header["author"]:
            return f"{at}: signed by another key than its author"
        if key is None:
            return f"{at}: the author's key was never added"
        if header["recorded_at"] < key["at"] and not (header["stream"] == "open" and header["seq"] == 0):
            return f"{at}: signed before its key was added"
        if key["revoked"] and header["recorded_at"] >= key["revoked"]:
            return f"{at}: signed after its key was revoked"
        if header["kind"] == "ai.accept" and key["holder"] != "person":
            return f"{at}: a proposal is accepted by a person"
        if header["kind"] == "ai.propose" and key["holder"] != "orchestrator":
            return f"{at}: a proposal is signed by the orchestrator"
        return None
