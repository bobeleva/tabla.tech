"""Anchors of a point: OpenTimestamps calendars and a Rekor log, here as throwaway services over HTTP that answer
as the real ones do. What both readers take, and what they refuse.

    python -m pytest tests/test_anchor.py
"""

import base64
import hashlib
import http.server
import json
import sqlite3
import sys
import threading
import time

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed

from forge import e, journal, rid
from test_check import ROOT
from test_journal import both, case, needs_node, store  # noqa: F401, F811  (the fixtures of the journal tests)

sys.path.insert(0, str(ROOT / "tools"))
import anchor as A  # noqa: E402
from state import RuleError  # noqa: E402

HEIGHT = 900_000


def serve(handler):
    server = http.server.HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_port}"


class Calendar:
    """An OpenTimestamps calendar: it takes a hash, answers with the path to its own commitment, and once
    `mined`, with the path from that commitment to a Bitcoin block's merkle root."""

    def __init__(self):
        self.mined, self.salt, self.commitments, self.roots = False, hashlib.sha256(str(time.time_ns()).encode()).digest()[:8], {}, {}
        outer = self

        class Answer(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                message = self.rfile.read(int(self.headers["Content-Length"]))
                commitment = hashlib.sha256(message + outer.salt).digest()
                outer.commitments[commitment] = message
                self.reply(200, b"\xf0" + A._blob(outer.salt) + b"\x08" + b"\x00" + A.PENDING + A._blob(A._blob(outer.url.encode())))

            def do_GET(self):
                commitment = bytes.fromhex(self.path.rsplit("/", 1)[1])
                if not outer.mined or commitment not in outer.commitments:
                    return self.reply(404, b"Not found")
                sibling = hashlib.sha256(b"another transaction").digest()
                root = hashlib.sha256(hashlib.sha256(sibling + commitment).digest()).digest()
                outer.roots[commitment] = root
                self.reply(200, b"\xf1" + A._blob(sibling) + b"\x08\x08" + b"\x00" + A.BITCOIN + A._blob(A._number(HEIGHT)))

            def reply(self, status, body):
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.server, self.url = serve(Answer)


class Log:
    """A Rekor log of API v1: it checks the signature it is given over the hash, keeps a hashedrekord, and
    answers with the entry, its inclusion proof, a signed checkpoint and a signed entry timestamp."""

    TREE = 1193050959916656506

    def __init__(self, folder):
        self.key, self.leaves, self.bodies, self.refuse, self.clock = ec.generate_private_key(ec.SECP256R1()), [], [], False, None
        self.signer = self.key  # what signs checkpoints and promises; a test may put another key here
        for n in range(5):
            self.add(json.dumps({"filler": n}).encode())
        self.pem = folder / "rekor.pub"
        folder.mkdir(exist_ok=True)
        self.pem.write_bytes(self.key.public_key().public_bytes(serialization.Encoding.PEM,
                                                               serialization.PublicFormat.SubjectPublicKeyInfo))
        outer = self

        class Answer(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                proposed = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if outer.refuse:
                    return self.reply(500, {"message": "down for maintenance"})
                spec = proposed["spec"]
                key = serialization.load_pem_public_key(base64.b64decode(spec["signature"]["publicKey"]["content"]))
                try:
                    key.verify(base64.b64decode(spec["signature"]["content"]), bytes.fromhex(spec["data"]["hash"]["value"]),
                               ec.ECDSA(Prehashed(hashes.SHA256())))
                except Exception:
                    return self.reply(400, {"message": "signature does not verify"})
                body = json.dumps({"apiVersion": "0.0.1", "kind": "hashedrekord", "spec": spec}, separators=(",", ":")).encode()
                if body in outer.bodies:
                    self.send_response(409)
                    self.send_header("Location", f"/api/v1/log/entries/{outer.uuid(outer.bodies.index(body))}")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.reply(201, outer.entry(outer.add(body)))

            def do_GET(self):
                uuid = self.path.rsplit("/", 1)[1]
                found = [i for i in range(len(outer.bodies)) if outer.uuid(i) == uuid]
                self.reply(200, outer.entry(found[0])) if found else self.reply(404, {"message": "no such entry"})

            def reply(self, status, value):
                body = json.dumps(value).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.server, self.url = serve(Answer)

    def add(self, body):
        self.bodies.append(body)
        self.leaves.append(e.leaf(body))
        return len(self.bodies) - 1

    def uuid(self, index):
        return f"{self.TREE:016x}" + self.leaves[index].hex()

    def entry(self, index):
        der = e.spki(self.key.public_key())
        size, root = len(self.leaves), e.root(self.leaves)
        note = f"127.0.0.1 - {self.TREE}\n{size}\n{base64.b64encode(root).decode()}\nTimestamp: {time.time_ns()}\n"
        signature = self.signer.sign(note.encode(), ec.ECDSA(hashes.SHA256()))
        hint = hashlib.sha256(e.spki(self.signer.public_key())).digest()[:4]
        checkpoint = note + "\n" + f"\u2014 127.0.0.1 {base64.b64encode(hint + signature).decode()}\n"
        body = base64.b64encode(self.bodies[index]).decode()
        record = {"body": body, "integratedTime": self.clock or int(time.time()), "logID": hashlib.sha256(der).hexdigest(),
                  "logIndex": index}
        promise = json.dumps(record, sort_keys=True, separators=(",", ":")).encode()
        record["verification"] = {
            "inclusionProof": {"checkpoint": checkpoint, "hashes": [h.hex() for h in e.inclusion(index, self.leaves)],
                               "logIndex": index, "rootHash": root.hex(), "treeSize": size},
            "signedEntryTimestamp": base64.b64encode(self.signer.sign(promise, ec.ECDSA(hashes.SHA256()))).decode()}
        return {self.uuid(index): record}


@pytest.fixture
def calendars():
    made = [Calendar(), Calendar()]
    yield made
    for c in made:
        c.server.shutdown()


@pytest.fixture
def log(tmp_path):
    made = Log(tmp_path / "log")
    yield made
    made.server.shutdown()


def anchored(store, case, calendars, log, **more):
    made, = store.db.execute("SELECT count(*) FROM points").fetchone()
    store.put(case, "request", {"area": "Code"}, record=rid(50 + made))
    return store.mark(ots=[c.url for c in calendars], rekor=log.url, rekor_key=A.log_key(log.pem), **more)


def give(store, case, path, seq):
    store.export(case, "client", path, at=seq)
    return path


def test_a_point_is_anchored_as_it_is_made(store, case, calendars, log, tmp_path):
    seq = anchored(store, case, calendars, log)
    kinds = [k for k, in store.db.execute("SELECT kind FROM anchors WHERE point = ? ORDER BY kind", (seq,))]
    assert kinds == ["ots", "rekor"]
    path = give(store, case, tmp_path / "1.jsonl", seq)
    errors, notes = journal.verify(path, rekor_key=A.log_key(log.pem))[2:]
    assert not errors, errors
    assert any("waits at 2 OpenTimestamps calendars" in n for n in notes)
    assert any(f"stands as entry 5 of the log 127.0.0.1 - {Log.TREE}" in n and "says the log's signature" in n for n in notes)
    errors, notes = journal.verify(path)[2:]
    assert not errors and any("nobody has vouched for that log yet" in n for n in notes)


@needs_node
def test_both_readers_take_an_anchored_file(store, case, calendars, log, tmp_path):
    seq = anchored(store, case, calendars, log)
    out = both(give(store, case, tmp_path / "1.jsonl", seq))
    assert "OpenTimestamps" in out


def test_the_calendars_learn_nothing_of_the_point(store, case, calendars, log):
    seq = anchored(store, case, calendars, log)
    data, = store.db.execute("SELECT point FROM points WHERE seq = ?", (seq,)).fetchone()
    handed = [m for c in calendars for m in c.commitments.values()]
    assert handed and hashlib.sha256(data).digest() not in handed


@needs_node
def test_the_bitcoin_path_is_fetched_once_it_is_there(store, case, calendars, log, tmp_path):
    seq = anchored(store, case, calendars, log)
    assert store.upgrade(allowed=tuple(c.url for c in calendars)) == ([], [])
    for c in calendars:
        c.mined = True
    assert store.upgrade(allowed=(calendars[0].url,)) == ([seq], [])
    assert store.upgrade(allowed=tuple(c.url for c in calendars)) == ([], []), "a point with its path is not asked again"
    path = give(store, case, tmp_path / "1.jsonl", seq)
    errors, notes = journal.verify(path)[2:]
    roots = [r[::-1].hex() for r in calendars[0].roots.values()]
    assert not errors and any(f"before Bitcoin block {HEIGHT} was mined, if that block's merkle root is {roots[0]}" in n
                              for n in notes), notes
    assert f"Bitcoin block {HEIGHT}" in both(path)
    places = [p for p, in store.db.execute("SELECT place FROM anchors WHERE point = ? AND kind = 'ots'", (seq,))]
    assert places == [0, 1], "what a calendar adds is kept beside the first proof"


def test_a_calendar_elsewhere_is_not_asked(store, case, calendars, log):
    anchored(store, case, calendars, log)
    for c in calendars:
        c.mined = True
    assert store.upgrade() == ([], []), "only calendars of OpenTimestamps and its known operators are asked, over https"


def test_an_export_goes_out_anchored(store, case, calendars, log, tmp_path):
    store.put(case, "request", {"area": "Code"}, record=rid(5))
    store.export(case, "client", tmp_path / "1.jsonl", ots=[c.url for c in calendars], rekor=log.url,
                 rekor_key=A.log_key(log.pem))
    errors, notes = journal.verify(tmp_path / "1.jsonl", rekor_key=A.log_key(log.pem))[2:]
    assert not errors and any("says the log's signature" in n for n in notes)


def test_a_point_the_log_does_not_take_is_not_kept(store, case, calendars, log, tmp_path):
    store.put(case, "request", {"area": "Code"}, record=rid(5))
    before = store.db.execute("SELECT count(*) FROM points").fetchone()
    log.refuse = True
    with pytest.raises(RuleError, match="no point is kept: the log at .* answered 500"):
        store.mark(ots=[c.url for c in calendars], rekor=log.url)
    with pytest.raises(RuleError, match="nothing is given, and no point is kept"):
        store.export(case, "client", tmp_path / "1.jsonl", rekor=log.url)
    assert store.db.execute("SELECT count(*) FROM points").fetchone() == before
    assert store.db.execute("SELECT count(*) FROM anchors").fetchone() == (0,)
    assert not (tmp_path / "1.jsonl").exists()


def test_too_few_calendars_keep_no_point(store, case, calendars, log):
    store.put(case, "request", {"area": "Code"}, record=rid(5))
    calendars[1].server.shutdown()
    calendars[1].server.server_close()
    with pytest.raises(RuleError, match="no point is kept: OpenTimestamps: 1 of 2 calendars answered"):
        store.mark(ots=[c.url for c in calendars], rekor=log.url)
    assert store.db.execute("SELECT count(*) FROM points").fetchone() == (0,)


def test_a_point_takes_one_anchor_of_each_kind(store, case, calendars, log):
    seq = anchored(store, case, calendars, log)
    with pytest.raises(RuleError, match="stands in a log already"):
        store.anchor(seq, rekor=log.url)
    with pytest.raises(RuleError, match="in OpenTimestamps already"):
        store.anchor(seq, ots=[calendars[0].url])


def test_an_earlier_point_is_anchored_later(store, case, calendars, log, tmp_path):
    store.put(case, "request", {"area": "Code"}, record=rid(5))
    seq = store.point()["seq"]
    assert store.anchor(seq, rekor=log.url) == ["rekor"]
    errors, notes = journal.verify(give(store, case, tmp_path / "1.jsonl", seq), rekor_key=A.log_key(log.pem))[2:]
    assert not errors and any("says the log's signature" in n for n in notes)


def test_anchors_are_never_changed(store, case, calendars, log):
    anchored(store, case, calendars, log)
    for sql in ("DELETE FROM anchors", "UPDATE anchors SET proof = x'00'"):
        with pytest.raises(sqlite3.IntegrityError, match="never"):
            store.db.execute(sql)


def test_a_store_made_before_anchors_gets_them(tmp_path):
    store = journal.Store(tmp_path / "store")
    store.db.executescript("DROP TRIGGER anchors_fixed; DROP TRIGGER anchors_stay; DROP TABLE anchors;")
    store.close()
    again = journal.Store(tmp_path / "store")
    assert again.db.execute("SELECT count(*) FROM anchors").fetchone() == (0,)
    again.close()


# What a sender who holds the keys could pass off: anchors of another point, or of nothing.

def resealed(store, path, change, to):
    lines = [json.loads(line) for line in path.read_bytes().splitlines()]
    change(lines[1])
    data = [e.canonical(line) for line in lines[:-1]]
    body = b"".join(line + b"\n" for line in data)
    to.write_bytes(body + e.canonical({"seal": e.sign(store.seal, e.name(e.h("pack", body)))}) + b"\n")
    return to


@pytest.fixture
def two(store, case, calendars, log, tmp_path):
    """Two anchored points and a file at the second."""
    first = anchored(store, case, calendars, log)
    second = anchored(store, case, calendars, log)
    return give(store, case, tmp_path / "1.jsonl", first), give(store, case, tmp_path / "2.jsonl", second)


def anchors_of(path):
    return json.loads(path.read_bytes().splitlines()[1])["anchors"]


@needs_node
def test_a_proof_of_another_point_is_refused_by_both(store, two, tmp_path):
    other = anchors_of(two[0])
    path = resealed(store, two[1], lambda p: p["anchors"].update(ots=other["ots"]), tmp_path / "a.jsonl")
    both(path, wrong="the OpenTimestamps proof is not over this point")
    path = resealed(store, two[1], lambda p: p["anchors"].update(rekor=other["rekor"]), tmp_path / "b.jsonl")
    both(path, wrong="the log entry is not over this point")


@needs_node
def test_an_entry_outside_its_tree_is_refused_by_both(store, two, tmp_path):
    def bend(p):
        proof = p["anchors"]["rekor"]["inclusionProof"]
        proof["hashes"][0] = hashlib.sha256(proof["hashes"][0].encode()).hexdigest()
    both(resealed(store, two[1], bend, tmp_path / "a.jsonl"), wrong="the log entry is not in the tree its proof names")


@needs_node
def test_a_proof_that_cannot_be_read_is_refused_by_both(store, two, tmp_path):
    def cut(p):
        p["anchors"]["ots"] = e.b64(e.unb64(p["anchors"]["ots"])[:-3])
    both(resealed(store, two[1], cut, tmp_path / "a.jsonl"), wrong="the OpenTimestamps proof cannot be read")


def test_a_log_signed_by_another_key_is_not_vouched_for(store, case, calendars, log, tmp_path):
    log.signer = ec.generate_private_key(ec.SECP256R1())
    store.put(case, "request", {"area": "Code"}, record=rid(5))
    with pytest.raises(RuleError, match="the checkpoint is not signed by the log's key"):
        store.mark(rekor=log.url, rekor_key=A.log_key(log.pem))
    seq = store.mark(rekor=log.url)  # without the key the entry is kept, and nobody vouches for it
    path = give(store, case, tmp_path / "1.jsonl", seq)
    assert not journal.verify(path)[2]
    errors = journal.verify(path, rekor_key=A.log_key(log.pem))[2]
    assert "the checkpoint is not signed by the log's key" in errors
    assert "the log's signed promise of the entry (its signed entry timestamp) does not hold" in errors


def test_a_promise_of_another_time_does_not_hold(store, two, log, tmp_path):
    path = resealed(store, two[1], lambda p: p["anchors"]["rekor"].update(integratedTime=1), tmp_path / "a.jsonl")
    errors = journal.verify(path, rekor_key=A.log_key(log.pem))[2]
    assert errors == ["the log's signed promise of the entry (its signed entry timestamp) does not hold"]


def test_a_point_dated_after_the_log_took_it_is_wrong(store, case, calendars, log, tmp_path):
    log.clock = int(time.time()) - 3600
    seq = anchored(store, case, calendars, log)
    errors = journal.verify(give(store, case, tmp_path / "1.jsonl", seq), rekor_key=A.log_key(log.pem))[2]
    assert any("more than five minutes after the log took it in" in x for x in errors), errors


def test_the_commands_anchor_and_check(store, case, calendars, log, tmp_path, capsys):
    store.put(case, "request", {"area": "Code"}, record=rid(5))
    store.close()
    folder = str(store.folder)
    places = sum([["--ots", c.url] for c in calendars], [])
    assert journal.main(["point", folder, *places, "--rekor", log.url, "--rekor-key", str(log.pem)]) == 0
    assert "anchored in OpenTimestamps and " + log.url in capsys.readouterr().out
    assert journal.main(["export", folder, "client", str(tmp_path / "1.jsonl"), "--at", "0"]) == 0
    assert journal.main(["verify", str(tmp_path / "1.jsonl"), "--rekor-key", str(log.pem)]) == 0
    assert "says the log's signature" in capsys.readouterr().out
    assert journal.main(["anchor", folder, "--upgrade"]) == 0
    assert "0 points got their Bitcoin path" in capsys.readouterr().out
    assert journal.main(["anchor", folder, "--rekor", log.url]) == 1
    assert "stands in a log already" in capsys.readouterr().out
    store.__init__(store.folder)  # the fixture closes it again


# The format of a proof, against the reference implementation where it is installed.

def test_a_proof_reads_as_the_reference_implementation_reads_it(store, case, calendars, log):
    ots = pytest.importorskip("opentimestamps.core.timestamp")
    from opentimestamps.core.notary import BitcoinBlockHeaderAttestation, PendingAttestation
    from opentimestamps.core.serialize import BytesDeserializationContext, BytesSerializationContext
    seq = anchored(store, case, calendars, log)
    for c in calendars:
        c.mined = True
    store.upgrade(allowed=(calendars[0].url,))
    proof, = store.db.execute("SELECT proof FROM anchors WHERE point = ? AND kind = 'ots' AND place = 1", (seq,)).fetchone()
    theirs = ots.DetachedTimestampFile.deserialize(BytesDeserializationContext(proof))
    data, = store.db.execute("SELECT point FROM points WHERE seq = ?", (seq,)).fetchone()
    assert theirs.file_digest == hashlib.sha256(data).digest()
    attested = {(m, type(a).__name__) for m, a in theirs.timestamp.all_attestations()}
    ours = {(m, {"pending": "PendingAttestation", "bitcoin": "BitcoinBlockHeaderAttestation"}[k]) for m, k, _ in A.ots_read(proof)[1]}
    assert attested == ours and len(ours) == 3
    out = BytesSerializationContext()
    theirs.serialize(out)
    assert out.getbytes() == proof, "the bytes are the ones the reference implementation writes"
    assert PendingAttestation and BitcoinBlockHeaderAttestation
