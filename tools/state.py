"""What a case is after its events: the records, their numbers, the keys, the holds; and the rules an event
must meet to be one of them. The store applies the rules before it writes; the reader of an export applies
the same ones after it has checked the bytes.

The events of a case have one order, that of `recorded_at`, which grows with every event whatever stream it
lies in. The store writes in that order and a reader takes the streams together in it, so what was allowed
when it was written is allowed when it is read.
"""

import json
import re
from collections import Counter
from pathlib import Path

from jsonschema import Draft202012Validator, ValidationError, validators
from referencing import Registry, Resource

import event as e

SCHEMAS = Path(__file__).resolve().parent.parent / "schema"
LETTERS = {"actor": "P", "request": "R", "carrier": "C", "source": "E", "act": "T", "excerpt": "X", "claim": "K",
           "finding": "ABCDEFGHIJLMNOPQRSTUVWXYZ", "use": "U", "custody": "V"}
OPEN_ONLY = {"case.create", "key.add", "key.revoke"}
LOG_ONLY = {"import", "check.run", "export"}
NEVER_ERASED = OPEN_ONLY | {"number.assign", "export", "check.run", "hold.set", "hold.release", "erase", "case.conclude"}
# Whose key may sign what. A person may sign everything but a model's proposal.
HOLDERS = {"orchestrator": {"ai.propose", "access"}, "core": {"check.run", "export", "import", "access", "number.assign"}}


class RuleError(ValueError):
    """An event that the rules of the journal do not allow."""


def _pattern(validator, pattern, instance, schema):
    # Python lets "$" stand before a last line end, and \d take the digits of every script; the format does not.
    if isinstance(instance, str) and not re.search(re.sub(r"\$$", r"\\Z", pattern), instance, re.ASCII):
        yield ValidationError(f"{instance!r} does not match {pattern!r}")


def _registry():
    schemas = {p.name: json.loads(p.read_text(encoding="utf-8")) for p in SCHEMAS.glob("*.schema.json")}
    return schemas["journal.schema.json"]["$defs"], Registry().with_resources(
        (n, Resource.from_contents(s)) for n, s in schemas.items())


DEFS, _REGISTRY = _registry()
_Validator = validators.extend(Draft202012Validator, {"pattern": _pattern})
SHAPES = {k: _Validator({"$ref": f"journal.schema.json#/$defs/{k}"}, registry=_REGISTRY) for k in DEFS}
KINDS = set(DEFS["header"]["properties"]["kind"]["enum"])


def shape(name, value, where):
    """Refuse a value that has not the shape the schema gives it."""
    for error in SHAPES[name].iter_errors(value):
        raise RuleError(f"{where} {'/'.join(map(str, error.path))}: {error.message[:200]}")


def same(a, b):
    """Two values are the same when their bytes are: 1 is not true."""
    return e.canonical(a) == e.canonical(b)


def watched_change(old, new, kind):
    """Whether a new version changes what is never changed without a reason: a quotation, the date of an act,
    the polarity or the disposition of a use. Elsewhere a reason is welcome and not asked for, or every edit
    would carry the word "edit"."""
    fields = {"excerpt": ("text",), "act": ("at",), "use": ("polarity", "disposition")}.get(kind, ())
    return any((f in old) != (f in new) or f in old and not same(old[f], new[f]) for f in fields)


def lies_in(kind, stream):
    """Whether an event of this kind may lie in this stream. An erasure lies where the content was."""
    return kind in KINDS and (kind not in OPEN_ONLY or stream == "open") and (
        kind == "erase" or (kind in LOG_ONLY) == (stream == "log"))


class State:
    """One case, built event by event in the order of the case. `streams` are the ones at hand; None means
    all of them, as in the store."""

    def __init__(self, streams=None):
        self.streams = streams
        self.id = self.case = self.founder = None
        self.last = ""        # recorded_at of the event before
        self.opened = None    # recorded_at of the first
        self.keys = {}        # key id -> {public, holder, actor, added, revoked: when that was recorded, or None}
        self.records = {}     # record id -> {type, stream, event, content, number, given, gone, order, body}
        self.numbers = {}     # printed number -> record id
        self.events = {}      # event id -> (header, body or None)
        self.heads = {}       # stream -> ids in order
        self.holds = {}       # stream -> {hold id}
        self.erased = {}      # event id -> the erase that names it
        self.forgotten = {}   # record id -> the stream it lay in, for records erased whole
        self.loose = []       # references settle() has yet to look at
        self.reasons = []     # reasons said to lie elsewhere: (where, stream, event)
        self.doubtful = []    # events a key signed after it was lost and before that was known

    def has(self, stream):
        return self.streams is None or stream in self.streams

    # One event.

    def apply(self, header, digest, body):
        """Take one event in; body is None when it was erased. Raises before anything is changed."""
        stream, kind, at = header["stream"], header["kind"], f"{header['stream']} {header['seq']}"
        ids = self.heads.get(stream, [])
        first = stream == "open" and header["seq"] == 0
        if self.id is not None and header["case"] != self.id:
            raise RuleError(f"{at}: an event of another case")
        if header["seq"] != len(ids):
            raise RuleError(f"{at}: expected seq {len(ids)}")
        if ids and header["prev"] != ids[-1]:
            raise RuleError(f"{at}: prev is not the event before it")
        if header["recorded_at"] <= self.last:
            raise RuleError(f"{at}: recorded_at does not grow: {header['recorded_at']} after {self.last}")
        if first != (kind == "case.create") or self.id is None and not first:
            raise RuleError(f"{at}: a case is opened by its first open event, and only by it")
        if not lies_in(kind, stream):
            raise RuleError(f"{at}: {kind} does not lie in {stream}")
        self._author(header, at)
        if body is None:
            if kind in NEVER_ERASED:
                raise RuleError(f"{at}: a {kind} is never erased")
        else:
            shape(kind, body, f"{at} {kind}")
            if kind == "declassify":  # what it shows names its own neighbours, as seen from its own stream
                named = []
            else:
                named = [(at, stream, ref) for ref in e.references(body)]
            getattr(self, "_" + kind.replace(".", "_"), self._plain)(header, digest, body)
            self.loose += named
            if isinstance(body.get("reason"), dict):
                self.reasons.append((at, body["reason"]["stream"], digest))
        if first:
            self.id, self.founder, self.opened = header["case"], header["author"], header["recorded_at"]
        self.last = header["recorded_at"]
        self.heads.setdefault(stream, []).append(digest)
        self.events[digest] = (header, body)

    def _author(self, header, at):
        """The key was in the register before, was not known to be lost, and may sign this kind."""
        kind, author = header["kind"], header["author"]
        key, first = self.keys.get(author), not self.keys and (self.founder is None or author == self.founder)
        if first and kind in ("case.create", "key.add"):
            return
        if key is None or header["recorded_at"] < key["added"] and kind != "case.create":
            raise RuleError(f"{at}: the author's key was never added before it")
        if key["holder"] != "person" and kind not in HOLDERS[key["holder"]] or key["holder"] == "person" and kind == "ai.propose":
            raise RuleError(f"{at}: a {kind} is not signed by a key of {key['holder']}")
        if key["revoked"] and header["recorded_at"] > key["revoked"]:
            raise RuleError(f"{at}: signed after its key was revoked")

    def _plain(self, header, digest, body):
        pass

    def _case_create(self, header, digest, body):
        self.case = body

    def _key_add(self, header, digest, body):
        der = e.unb64(body["spki"])
        key = e.key_id(der)
        if key in self.keys:
            raise RuleError(f"key.add: {key} is there already")
        if not self.keys and (key != header["author"] or body["holder"] != "person"):
            raise RuleError("key.add: the first key declared is the one that opened the case, and a person holds it")
        self.keys[key] = {"public": e.public_key(der), "holder": body["holder"], "actor": body.get("actor"),
                          "added": header["recorded_at"], "revoked": None}

    def _key_revoke(self, header, digest, body):
        key = self.keys.get(body["key"])
        if key is None or key["revoked"]:
            raise RuleError(f"key.revoke: {body['key']} was never added, or is revoked already")
        if body["from"] > header["recorded_at"]:
            raise RuleError("key.revoke: from a time that has not come")
        if key["holder"] == "person" and not any(
                k is not key and k["holder"] == "person" and not k["revoked"] for k in self.keys.values()):
            raise RuleError("key.revoke: no other key of a person would be left, and nobody could write to the case again; "
                            "add the new key first")
        key["revoked"] = header["recorded_at"]
        self.doubtful += [f"{h['stream']} {h['seq']}" for h, _ in self.events.values()
                          if h["author"] == body["key"] and h["recorded_at"] >= body["from"]]

    def _blank(self, digest, stream):
        """An event of this stream whose content was erased."""
        return digest in self.events and self.events[digest][1] is None and self.events[digest][0]["stream"] == stream

    def _stub(self, rid, kind, header):
        self.records[rid] = {"type": kind, "stream": header["stream"], "number": None, "order": len(self.records),
                             "event": None, "content": None, "gone": True, "given": False, "body": {}}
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
                if record["given"]:
                    raise RuleError(f"{at}: replaces a version already given out, and needs a reason")
                if record["content"] is not None and watched_change(record["content"], body["content"], kind):
                    raise RuleError(f"{at}: this change needs a reason")
        record.update(event=digest, content=body["content"], gone=False, given=False,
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
            if same(offered["content"], body["content"]) == body["changed"]:
                raise RuleError("ai.accept: changed does not say whether the person changed the proposal")
        self._version(header, digest, body, body["type"])

    def _custody_receive(self, header, digest, body):
        self._version(header, digest, body, "carrier")

    def _custody_event(self, header, digest, body):
        if body["record"] in self.records:
            raise RuleError("custody.event: what happened is not rewritten; record another event")
        self._version(header, digest, body, "custody")

    def _record_retract(self, header, digest, body):
        record, stream = self.records.get(body["record"]), header["stream"]
        if record is None and self._blank(body["prior"], stream):
            record = self._stub(body["record"], "record", header)
        if record is None or record["stream"] != stream or record["event"] != body["prior"] and not (
                record["event"] is None and self._blank(body["prior"], stream)):
            raise RuleError("record.retract: the version it withdraws is not the one that stands")
        record.update(event=digest, content=None, gone=True, given=False)

    def _number_assign(self, header, digest, body):
        stream = header["stream"]
        record, number = self.records.get(body["record"]), body["number"]
        if record is None and any(self._blank(d, stream) for d in self.heads.get(stream, [])):
            kind = next((k for k, letters in LETTERS.items() if number[0] == letters), "finding")
            record = self._stub(body["record"], kind, header)
        if record is None or record["stream"] != stream:
            raise RuleError("number.assign: no such record in this stream before it")
        if record["number"] is not None:
            raise RuleError(f"number.assign: the record is {record['number']} already")
        if number in self.numbers:
            raise RuleError(f"number.assign: {number} is taken")
        if number[0] not in LETTERS.get(record["type"], "" if record["type"] != "record" else number[0]):
            raise RuleError(f"number.assign: {number} is not a number for {record['type']}")
        record["number"] = number
        self.numbers[number] = body["record"]

    def _hold_set(self, header, digest, body):
        self.holds.setdefault(header["stream"], set()).add(digest)

    def _hold_release(self, header, digest, body):
        here = self.holds.get(header["stream"], set())
        if body["hold"] not in here:
            raise RuleError("hold.release: no such hold in force in this stream")
        here.remove(body["hold"])

    def _erase(self, header, digest, body):
        stream = header["stream"]
        if any(self.holds.values()):
            raise RuleError("erase: the case is under a hold")
        here = set(self.heads.get(stream, []))
        for target in body["events"]:
            if target not in here:
                raise RuleError("erase: names an event that is not in this stream before it")
            if self.events[target][0]["kind"] in NEVER_ERASED:
                raise RuleError(f"erase: a {self.events[target][0]['kind']} is never erased")
        for rid in body["records"]:
            record = self.records.get(rid)
            if record is None and not any(self._blank(d, stream) for d in body["events"]) or record is not None and (
                    record["stream"] != stream or record["event"] is not None and record["event"] not in body["events"]):
                raise RuleError("erase: says nothing is left of a record of which something is, or which never was")
        for target in body["events"]:
            self.erased[target] = digest
        for rid in body["records"]:
            self.forgotten[rid] = stream

    def _declassify(self, header, digest, body):
        shown, stream = body["event"], header["stream"]
        e.check_header(shown)
        if shown["kind"] == "declassify":
            raise RuleError("declassify: opens an event that opens another; open that one")
        if not lies_in(shown["kind"], shown["stream"]) or shown["recorded_at"] < self.opened:
            raise RuleError("declassify: an event that cannot lie there, or is older than the case")
        self._author(shown, "declassify")
        shape(shown["kind"], body["body"], f"{stream} {header['seq']} declassify, {shown['kind']}")
        if shown["case"] != header["case"] or shown["recorded_at"] >= header["recorded_at"]:
            raise RuleError("declassify: an event of another case, or of a later time")
        if e.commitment(e.unb64(body["salt"]), body["body"]) != shown["body"]:
            raise RuleError("declassify: the content shown is not what the event committed to")
        key, shown_id = self.keys.get(shown["author"]), e.event_id(shown)
        if key is None or body["signature"]["key"] != shown["author"] or not e.signed(key["public"], shown_id, body["signature"]):
            raise RuleError("declassify: the event shown is not signed by a key of this case")
        if e.open_to_readers_of(stream, shown["stream"]):
            raise RuleError("declassify: opens nothing: its readers read that stream already")
        if self.has(shown["stream"]) and shown_id not in self.events:
            raise RuleError("declassify: the event shown is not in its journal")

    def _export(self, header, digest, body):
        for stream in body["streams"]:
            if e.may_read(body["recipient"], stream) == e.NO:
                raise RuleError(f"export: {stream} is never given to {body['recipient']}")
            if e.may_read(body["recipient"], stream) == e.ASK and stream not in body.get("opened", {}):
                raise RuleError(f"export: {stream} is opened to {body['recipient']} only by decision, with its ground")
        if body.get("check") and not (self.events.get(body["check"], ({}, {}))[1] or {}).get("passed"):
            raise RuleError("export: names a check that did not pass")
        for record in self.records.values():
            if record["stream"] in body["streams"]:
                record["given"] = True

    def _check_run(self, header, digest, body):
        for stream, over in body["over"].items():
            ids = self.heads.get(stream)
            if not self.has(stream):
                continue
            if ids is None or over["size"] > len(ids) or e.name(
                    e.root([e.leaf(e.raw(i)) for i in ids[:over["size"]]])) != over["root"]:
                raise RuleError(f"check.run: ran over a {stream} journal that is not this one")

    # All of them.

    def settle(self):
        """What can be told only when every event is in. Returns what is wrong; unexplained() says the rest."""
        errors = []
        for at, stream, ref in self.loose:
            target, named = self.records.get(ref["ref"]), ref.get("stream")
            if target is None and ref["ref"] in self.forgotten:
                target = {"type": "record", "stream": self.forgotten[ref["ref"]]}
            if target is None:
                if named is None or self.has(named):
                    errors.append(f"{at}: names the record {ref['ref']}, which is not there")
            elif named is None and not e.open_to_readers_of(stream, target["stream"]):
                errors.append(f"{at}: names a {target['type']} of {target['stream']}, closed to a reader of {stream}, "
                              "and does not say so")
            elif named is not None and named != target["stream"]:
                errors.append(f"{at}: says the record lies in {named}, and it lies in {target['stream']}")
        given = {(h["stream"], b["of"]) for h, b in self.events.values() if h["kind"] == "reason" and b}
        blank = Counter(h["stream"] for h, b in self.events.values() if h["kind"] == "reason" and not b)
        errors += [f"{stream}: gives the reason of an event that is not there" for stream, of in sorted(given)
                   if self.streams is None and of not in self.events]
        nowhere = [(at, stream) for at, stream, digest in self.reasons if self.has(stream) and (stream, digest) not in given]
        lost = Counter(stream for _, stream in nowhere)  # an erased reason says no more of what it was the reason
        errors += [f"{at}: says its reason lies in {stream}, and it does not" for at, stream in nowhere if lost[stream] > blank[stream]]
        for digest, (header, body) in self.events.items():
            if (body is None) != (digest in self.erased):
                errors.append(f"{header['stream']} {header['seq']}: " + (
                    "the content is missing, and no erase says so" if body is None else "was erased, and its content is here"))
        self.loose = []
        return errors
