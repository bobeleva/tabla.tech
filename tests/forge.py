"""Exports made by hand, with sound hashes and signatures and whatever else a test wants wrong in them: what
a sender who holds the keys could pass off. Both readers must give the same verdict on each."""

import hashlib
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import event as e  # noqa: E402
import journal  # noqa: E402

CASE, HOME, ME = "11" * 16, "22" * 16, "33" * 16


def rid(n):
    return f"{n:032x}"


class Forge:
    """A case of one deployment, event by event, unchecked. Time goes by a millisecond an event."""

    def __init__(self, sample=True):
        self.key, self.seal, self.clock, self.streams, self.ids = e.new_key(), e.new_key(), 0, {}, {}
        self.add("open", "case.create", {"title": "Forged", "profile": "deal", "sample": sample, "public": False,
                                         "examiner": {"ref": ME}, "stream": "conf",
                                         "home": {"id": HOME, "key": e.key_id(e.spki(self.seal.public_key()))}})
        self.add("open", "key.add", self.key_body(self.key, "person", actor={"ref": ME}))
        self.add("open", "record.put", {"record": ME, "type": "actor", "content": {"name": "Examiner", "kind": "person"}})

    @staticmethod
    def key_body(key, holder, **more):
        return {"spki": e.b64(e.spki(key.public_key())), "holder": holder, "device": "test", **more}

    def add(self, stream, kind, body, key=None, erased=False, at=None, **header):
        key, lines = key or self.key, self.streams.setdefault(stream, [])
        self.clock += 1
        salt = hashlib.sha256(f"{stream} {len(lines)}".encode()).digest()
        head = {"v": e.EVENT, "case": CASE, "branch": "main", "stream": stream, "seq": len(lines), "kind": kind,
                "author": e.key_id(e.spki(key.public_key())), "clock": "device", "core": "sha256:" + "0" * 64, "schema": 1,
                "recorded_at": at or f"2026-12-19T10:{self.clock // 60000:02}:{self.clock // 1000 % 60:02}.{self.clock % 1000:03}Z",
                "body": e.commitment(salt, body)}
        if lines:
            head["prev"] = e.event_id(lines[-1]["event"])
        head.update(header)
        digest = e.event_id(head)
        line = {"event": head, "signature": e.sign(key, digest)}
        if not erased:
            line.update(salt=e.b64(salt), body=body)
        lines.append(line)
        return digest

    def put(self, n, kind, content, stream="conf", at=None, **more):
        return self.add(stream, "record.put", {"record": rid(n), "type": kind, "content": content, **more}, at=at)

    def show(self, stream, line, **more):
        """Open a closed event to the readers of this stream, as it is or with something in it changed."""
        return self.add(stream, "declassify", {"event": line["event"], "signature": line["signature"], "salt": line["salt"],
                                               "body": line["body"], "ground": "consent of 19 December", **more})

    def given(self, recipient="client", streams=("open", "conf")):
        return self.add("log", "export", {"recipient": recipient, "streams": list(streams), "point": "sha256:" + "0" * 64,
                                          "sha256": "0" * 64, "withheld": []})

    def forget(self, digest):
        for lines in self.streams.values():
            for line in lines:
                if e.event_id(line["event"]) == digest:
                    line.pop("body"), line.pop("salt")

    def write(self, path, recipient="team", streams=None, change=None):
        streams = streams or [s for s in e.AUDIENCE if s in self.streams]
        heads = []
        for s in sorted(self.streams):
            tree = e.root([e.leaf(e.raw(e.event_id(line["event"]))) for line in self.streams[s]])
            heads.append((s, hashlib.sha256(s.encode()).digest(), tree, len(self.streams[s])))
        leaves = [e.leaf(e.head_leaf(salt, e.journal_id(CASE, "main", s), tree, n)) for s, salt, tree, n in heads]
        point = {"v": e.POINT, "deployment": HOME, "seq": 0, "at": "2026-12-19T11:00:00.000Z", "root": e.name(e.root(leaves)),
                 "size": len(leaves)}
        try:
            withheld = journal.closed([(x["event"], x.get("body")) for s in streams for x in self.streams[s]], streams)
        except (e.FormatError, KeyError, TypeError, AttributeError):
            withheld = []  # the events are broken on purpose, and the readers are to say so
        lines = [{"pack": e.PACK, "case": CASE, "recipient": recipient, "streams": streams, "withheld": withheld,
                  "absent": journal.absent(recipient, streams),
                  "deployment": {"id": HOME, "spki": e.b64(e.spki(self.seal.public_key()))}},
                 {"point": point, "signature": e.sign(self.seal, e.point_id(point))}]
        for s in streams:
            place = next(i for i, h in enumerate(heads) if h[0] == s)
            _, salt, tree, size = heads[place]
            lines.append({"journal": {"branch": "main", "stream": s}, "proof": [e.name(p) for p in e.inclusion(place, leaves)],
                          "head": {"salt": e.b64(salt), "root": e.name(tree), "size": size, "place": place}})
            lines += self.streams[s]
        if change:
            change(lines)
        data = b"".join(e.canonical(line) + b"\n" for line in lines)
        data += e.canonical({"seal": e.sign(self.seal, e.name(e.h("pack", data)))}) + b"\n"
        Path(path).write_bytes(data)
        return path


def python_reads(path):
    return subprocess.run([sys.executable, str(ROOT / "tools" / "journal.py"), "verify", str(path)], capture_output=True, text=True)


def node_reads(path):
    return subprocess.run(["node", str(ROOT / "verify" / "verify.mjs"), str(path)], capture_output=True, text=True)
