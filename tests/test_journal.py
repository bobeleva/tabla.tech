"""The journal: what it refuses to write, what both readers refuse to take, and a deal from the first request
to the end, under a time-stamp from a test authority.

    python -m pytest tests
"""

import json
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

import forge
from forge import Forge, e, journal, rid
from test_check import BLETCHLEY, ROOT, tsa

sys.path.insert(0, str(ROOT / "tools"))
import check as case_check  # noqa: E402
import records  # noqa: E402
from state import RuleError  # noqa: E402

needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")


def both(path, wrong=None):
    """Both readers take the file, or both refuse it, the first one for the reason given."""
    ours, theirs = forge.python_reads(path), forge.node_reads(path)
    assert "Traceback" not in ours.stderr, ours.stderr
    assert (ours.returncode, theirs.returncode) == ((1, 1) if wrong else (0, 0)), ours.stdout + theirs.stdout + theirs.stderr
    if wrong:
        assert wrong in ours.stdout, ours.stdout
    return ours.stdout


# The bytes.

@needs_node
def test_vectors_in_both():
    vectors = ROOT / "vectors" / "format-1.json"
    run = subprocess.run(["node", str(ROOT / "verify" / "verify.mjs"), "--vectors", str(vectors)], capture_output=True, text=True)
    assert run.returncode == 0, run.stdout
    v = json.loads(vectors.read_text(encoding="utf-8"))
    for c in v["canonical"]:
        assert e.canonical(json.loads(c["json"])).hex() == c["hex"], c["what"]
        assert e.canonical(e.parse(bytes.fromhex(c["hex"]))).hex() == c["hex"]
    for c in v["refused"]:
        with pytest.raises(e.FormatError):
            e.parse(bytes.fromhex(c["hex"]))
    for c in v["events"]:
        assert e.commitment(e.unb64(c["salt"]), c["body"]) == c["header"]["body"]
        assert e.canonical(c["header"]).hex() == c["hex"] and e.event_id(c["header"]) == c["id"]
        assert e.signed(e.public_key(e.unb64(c["spki"])), c["id"], c["signature"])
    for t in v["trees"]:
        leaves = [e.leaf(f"leaf {i}".encode()) for i in range(t["size"])]
        assert e.name(e.root(leaves)) == t["root"]
        for p in t["inclusion"]:
            assert [e.name(x) for x in e.inclusion(p["index"], leaves)] == p["proof"]
            assert e.included(p["index"], t["size"], leaves[p["index"]], [e.raw(x) for x in p["proof"]], e.raw(t["root"]))
        for c in t["consistency"]:
            proof = e.consistency(c["old"], leaves)
            assert [e.name(x) for x in proof] == c["proof"]
            assert e.consistent(c["old"], t["size"], e.root(leaves[:c["old"]]), e.root(leaves), proof)
    for c in v["heads"]:
        j = c["journal"]
        assert e.name(e.head_leaf(e.unb64(c["salt"]), e.journal_id(j["case"], j["branch"], j["stream"]), e.raw(c["root"]), c["size"])) == c["leaf"]
    assert {s: list(cells) for s, cells in e.AUDIENCE.items()} == v["audience"]


def test_one_head_at_two_points_gives_two_leaves():
    v = json.loads((ROOT / "vectors" / "format-1.json").read_text(encoding="utf-8"))
    first, second = v["heads"][:2]
    assert (first["root"], first["size"], first["journal"]) == (second["root"], second["size"], second["journal"])
    assert first["leaf"] != second["leaf"]


# Bletchley, through the journal and back.

@pytest.fixture(scope="module")
def bletchley(tmp_path_factory):
    store = journal.Store(tmp_path_factory.mktemp("bletchley"))
    return store, records.read(store, BLETCHLEY)


def test_bletchley_comes_back_the_same(bletchley, tmp_path):
    store, case = bletchley
    records.write(store.state(case), tmp_path)

    def sorted_records(value):
        return sorted(value, key=lambda r: r["id"]) if isinstance(value, list) and value and "id" in value[0] else value

    def tidy(folder):
        errors, data = case_check.structure_errors(folder)
        assert not errors, errors
        for carrier in data["evidence"]["carriers"]:
            carrier.pop("sha256", None), carrier.pop("seen", None)
        data["evidence"] = {k: sorted_records(v) for k, v in data["evidence"].items()}
        return {k: sorted_records(v) for k, v in data.items()}
    assert tidy(tmp_path) == tidy(BLETCHLEY)
    errors, _, hard, report, _ = case_check.evaluate(tmp_path)
    assert (errors, hard, report.failed) == ([], [], []) and report.passed == 95


@needs_node
@pytest.mark.parametrize("recipient, streams, closed", [
    ("team", {"open", "conf", "pd"}, 0), ("client", {"open", "conf"}, 8), ("counsel", {"open", "conf", "pd"}, 0),
    ("expert", {"open"}, 0), ("other_side", {"open"}, 0), ("court", {"open"}, 0)])
def test_each_recipient_gets_their_own(bletchley, tmp_path, recipient, streams, closed):
    store, case = bletchley
    out = tmp_path / "pack.jsonl"
    assert set(store.export(case, recipient, out)) == streams
    both(out)
    state, pack, errors, _ = journal.verify(out)
    assert not errors and len(pack["withheld"]) == closed
    if "pd" not in streams:
        assert b"Sign every reply" not in out.read_bytes() and b"Are you sure every figure" not in out.read_bytes()
    if recipient == "other_side":
        assert b"Certificate transparency" not in out.read_bytes() and b"Public DNS" not in out.read_bytes()


# What the store refuses to write.

@pytest.fixture
def store(tmp_path):
    return journal.Store(tmp_path / "store")


@pytest.fixture
def case(store):
    return store.open_case("A small deal", {"name": "Examiner", "kind": "person", "side": "buyer"}, sample=True)[0]


def test_a_command_is_written_whole_or_not_at_all(store, case):
    before = len(store.state(case).events)
    with pytest.raises(RuleError, match="which is not there"), store.command():
        store.put(case, "request", {"area": "Code", "requested": "All of it", "received": "Nothing yet"})
        store.put(case, "source", {"name": "Code", "carried_by": [{"ref": rid(9)}]})
    assert len(store.state(case).events) == before


def test_records_of_one_command_may_name_each_other(store, case):
    with store.command():
        store.put(case, "act", {"kind": "said", "recorded_in": {"ref": rid(1)}}, record=rid(2))
        store.receive(case, {"name": "Notes", "derived_from": {"act": {"ref": rid(2)}}}, record=rid(1),
                      seen={"held_by": store.state(case).case["examiner"], "by": [store.state(case).case["examiner"]], "how": "interview"})
    assert len(store.state(case).records) == 3


def test_a_closed_record_is_named_as_closed(store, case):
    private = store.put(case, "actor", {"name": "A witness", "kind": "person"}, stream="pd")
    with pytest.raises(RuleError, match="closed to a reader of conf"):
        store.put(case, "act", {"performer": {"ref": private}})
    store.put(case, "act", {"performer": {"ref": private, "stream": "pd"}})


def test_a_quotation_is_not_changed_without_a_reason(store, case):
    quote = store.put(case, "excerpt", {"text": "We never stored passwords in clear."})
    store.put(case, "excerpt", {"text": "We never stored passwords in clear.", "translation": "…"}, record=quote)
    with pytest.raises(RuleError, match="needs a reason"):
        store.put(case, "excerpt", {"text": "We stored passwords in clear."}, record=quote)
    store.put(case, "excerpt", {"text": "We rarely stored passwords in clear."}, record=quote, reason="misread on the scan")


def test_what_was_given_out_is_not_changed_without_a_reason(store, case, tmp_path):
    request = store.put(case, "request", {"area": "Code", "received": "Nothing yet"})
    store.put(case, "request", {"area": "Code", "received": "Two repositories"}, record=request)
    store.export(case, "client", tmp_path / "pack.jsonl")
    with pytest.raises(RuleError, match="already given out"):
        store.put(case, "request", {"area": "Code", "received": "Nine repositories"}, record=request)
    store.put(case, "request", {"area": "Code", "received": "Nine repositories"}, record=request,
              reason="the seller opened the other seven", aside="lpp-lit")
    why = [b for h, b in store.state(case).events.values() if h["kind"] == "reason"]
    assert [b["text"] for b in why] == ["the seller opened the other seven"]


def test_text_that_looks_like_a_reference_stays_text(store, case):
    odd = {"text": '{"ref": "0"}', "at": {"quote": "decimal"}}
    record = store.put(case, "excerpt", odd)
    assert store.state(case).records[record]["content"] == odd


def test_values_the_journal_does_not_hold(store, case):
    for value, why in ((1.5, "fraction"), (None, "null"), (2**53, "2\\^53"), ("e\u0301", "NFC"), ("\ud800", "surrogate")):
        with pytest.raises(e.FormatError, match=why):
            store.put(case, "input", {"name": "x", "data": value})


def test_the_database_keeps_what_was_written(store, case):
    db = sqlite3.connect(store.folder / "journal.sqlite")
    for statement in ("DELETE FROM events", "UPDATE events SET body = x'7b7d'", "UPDATE events SET seq = seq + 10",
                      "UPDATE events SET body = NULL, salt = x'00'"):
        with pytest.raises(sqlite3.IntegrityError):
            db.execute(statement)


def test_a_change_behind_the_triggers_is_found(store, case):
    db = sqlite3.connect(store.folder / "journal.sqlite")
    db.execute("DROP TRIGGER events_fixed")
    db.execute("UPDATE events SET body = CAST(replace(CAST(body AS TEXT), 'A small deal', 'A large deal') AS BLOB) WHERE seq = 0")
    db.commit()
    with pytest.raises(RuleError, match="not what the header committed to"):
        journal.Store(store.folder).state(case)


def test_two_programs_do_not_write_over_each_other(store, case):
    other = journal.Store(store.folder)
    other.put(case, "request", {"area": "Code"}, record=rid(5))
    with pytest.raises(RuleError, match="the version it replaces"):
        store.append(case, "conf", "record.put", {"record": rid(5), "type": "request", "content": {"area": "Mine"}})
    assert [h["seq"] for h, _ in other.state(case).events.values() if h["stream"] == "conf"] == [0]


# Erasure.

@needs_node
def test_erased_content_is_gone_and_the_journal_holds(store, case, tmp_path):
    secret = tmp_path / "payroll.csv"
    secret.write_text("Jane Doe;4200\n")
    me = store.state(case).case["examiner"]
    carrier = store.receive(case, {"name": "Account of Jane Doe"}, path=secret, stream="pd")
    store.number(case, carrier, "C1")
    quote = store.put(case, "excerpt", {"carrier": {"ref": carrier}, "text": "Jane Doe;4200"}, stream="pd")
    store.put(case, "use", {"excerpt": {"ref": quote, "stream": "pd"}, "by": me, "shows": "one figure"})
    store.point()
    kept = list((store.folder / "objects").rglob("*"))
    assert any(p.is_file() for p in kept)
    hold = store.append(case, "pd", "hold.set", {"ground": "a dispute is expected"})
    with pytest.raises(RuleError, match="under a hold"):
        store.erase(case, [carrier, quote], "end of the project")
    store.append(case, "pd", "hold.release", {"hold": hold, "ground": "settled"})
    store.erase(case, [carrier, quote], "NDA, clause 7: destroy on completion")
    assert not [p for p in (store.folder / "objects").rglob("*") if p.is_file()]
    store.db.close()
    assert not any(b"Jane Doe" in p.read_bytes() for p in store.folder.rglob("*") if p.is_file())
    again = journal.Store(store.folder)
    assert again.state(case).records[carrier]["gone"]
    again.export(case, "team", tmp_path / "pack.jsonl")
    both(tmp_path / "pack.jsonl")


# What both readers refuse in a file whose hashes and signatures are sound.

def closed_key(f):
    f.put(1, "act", {"performer": {"ref": rid(2)}})
    f.put(2, "actor", {"name": "A witness"}, stream="pd")


def wrong_stream(f):
    f.put(1, "act", {"performer": {"ref": rid(2), "stream": "lpp-lit"}})
    f.put(2, "actor", {"name": "A witness"}, stream="pd")


def unknown_key(f):
    f.add("conf", "record.put", {"record": rid(1), "type": "request", "content": {}}, key=e.new_key())


def revoked_key(f):
    f.add("open", "key.revoke", {"key": e.key_id(e.spki(f.key.public_key())), "from": "2026-12-19T10:00:00.005Z", "reason": "lost"})
    f.put(1, "request", {})


def key_elsewhere(f):
    f.add("conf", "key.add", Forge.key_body(e.new_key(), "person", actor={"ref": forge.ME}))


def skips_a_version(f):
    first = f.put(1, "request", {"v": 1})
    f.put(1, "request", {"v": 2}, prior=first)
    f.put(1, "request", {"v": 3}, prior=first)


def two_firsts(f):
    f.put(1, "request", {"v": 1})
    f.put(1, "request", {"v": 2})


def silent_quote(f):
    first = f.put(1, "excerpt", {"text": "yes"})
    f.put(1, "excerpt", {"text": "no"}, prior=first)


def silent_after_export(f):
    first = f.put(1, "request", {"v": 1})
    f.add("conf", "export", {"recipient": "client", "streams": ["open", "conf"], "point": "sha256:" + "0" * 64, "sha256": "0" * 64, "withheld": []})
    f.put(1, "request", {"v": 2}, prior=first)


def changes_type(f):
    first = f.put(1, "request", {"v": 1})
    f.put(1, "claim", {"v": 2}, prior=first)


def number_twice(f):
    for n in (1, 2):
        f.put(n, "claim", {})
        f.add("conf", "number.assign", {"record": rid(n), "number": "K1"})


def number_of_another_kind(f):
    f.put(1, "claim", {})
    f.add("conf", "number.assign", {"record": rid(1), "number": "X1"})


def hides_content(f):
    f.put(1, "claim", {})
    f.forget(f.put(2, "claim", {}))


def erases_under_hold(f):
    gone = f.put(1, "claim", {})
    f.add("conf", "hold.set", {"ground": "a dispute"})
    f.add("conf", "erase", {"events": [gone], "records": [rid(1)], "ground": "tidy"})
    f.forget(gone)


def erases_a_number(f):
    f.put(1, "claim", {})
    number = f.add("conf", "number.assign", {"record": rid(1), "number": "K1"})
    f.add("conf", "erase", {"events": [number], "records": [], "ground": "tidy"})


def proposal(f, changed=False, by=None, content=None):
    models = e.new_key()
    f.add("open", "key.add", Forge.key_body(models, "orchestrator"))
    f.put(9, "actor", {"name": "A model", "kind": "model"})
    offer = {"record": rid(1), "type": "claim", "content": {"text": "It scales"}}
    digest = f.add("conf", "ai.propose", {**offer, "model": {"ref": rid(9)}, "prompt": "sha256:" + "1" * 64, "input": "sha256:" + "2" * 64}, key=models)
    f.add("conf", "ai.accept", {**offer, "content": content or offer["content"], "proposal": digest, "changed": changed}, key=models if by == "model" else None)


def model_accepts_itself(f):
    proposal(f, by="model")


def accepts_from_elsewhere(f):
    models = e.new_key()
    f.add("open", "key.add", Forge.key_body(models, "orchestrator"))
    f.put(9, "actor", {"name": "A model", "kind": "model"})
    offer = {"record": rid(1), "type": "claim", "content": {"text": "It scales"}}
    digest = f.add("pd", "ai.propose", {**offer, "model": {"ref": rid(9)}, "prompt": "sha256:" + "1" * 64, "input": "sha256:" + "2" * 64}, key=models)
    f.add("conf", "ai.accept", {**offer, "proposal": digest, "changed": False})


def odd_reference(f):
    f.put(1, "claim", {"act": {"ref": "T1"}})


def odd_decimal(f):
    f.put(1, "input", {"name": "rates", "data": {"decimal": "1,5"}})


def wrong_shape(f):
    f.add("conf", "record.put", {"record": rid(1), "type": "opinion", "content": {}})


def hides_an_edit(f):
    proposal(f, content={"text": "It does not scale"})


def shows_other_content(f):
    f.put(1, "actor", {"name": "A witness"}, stream="pd")
    line = f.streams["pd"][0]
    f.add("conf", "declassify", {"event": line["event"], "salt": line["salt"], "body": {**line["body"], "content": {"name": "Nobody"}}, "ground": "consent"})


def opens_nothing(f):
    f.put(1, "claim", {})
    line = f.streams["conf"][0]
    f.add("pd", "declassify", {"event": line["event"], "salt": line["salt"], "body": line["body"], "ground": "none"})


def rewrites_custody(f):
    f.add("conf", "custody.receive", {"record": rid(1), "content": {"name": "Disk"}, "seen": {"held_by": {"ref": forge.ME}, "by": [{"ref": forge.ME}], "how": "examine"}})
    body = {"record": rid(2), "content": {"carrier": {"ref": rid(1)}, "type": "transfer", "at": "2026-12-19", "by": {"ref": forge.ME}, "outcome": "success"}}
    f.add("conf", "custody.event", body)
    f.add("conf", "custody.event", body)


def check_of_another_journal(f):
    f.put(1, "claim", {})
    f.add("conf", "check.run", {"set": "deal", "over": {"conf": {"size": 1, "root": "sha256:" + "0" * 64}}, "passed": True, "errors": [], "notes": 0})


def gives_away(f):
    f.add("conf", "export", {"recipient": "other_side", "streams": ["conf"], "point": "sha256:" + "0" * 64, "sha256": "0" * 64, "withheld": []})


def breaks_the_chain(f):
    f.put(1, "claim", {})
    f.add("conf", "record.put", {"record": rid(2), "type": "claim", "content": {}}, prev="sha256:" + "0" * 64)


@needs_node
@pytest.mark.parametrize("make, wrong", [
    (closed_key, "and does not say so"), (wrong_stream, "says the record lies in"), (unknown_key, "key was never added"),
    (revoked_key, "after its key was revoked"), (key_elsewhere, "lies in the open stream"),
    (skips_a_version, "not the one that stands"), (two_firsts, "not the one that stands"), (silent_quote, "needs a reason"),
    (silent_after_export, "already given out"), (changes_type, "keeps its type"), (number_twice, "is taken"),
    (number_of_another_kind, "is not a number for claim"), (hides_content, "no erase says so"), (erases_under_hold, "under a hold"),
    (erases_a_number, "never erased"), (model_accepts_itself, "accepted by a person"), (hides_an_edit, "whether the person changed"),
    (accepts_from_elsewhere, "no such proposal"), (odd_reference, "16 bytes in hex"), (odd_decimal, "text like 1234.50"), (wrong_shape, "is not one of"),
    (shows_other_content, "not what the event committed to"), (opens_nothing, "opens nothing"), (rewrites_custody, "not rewritten"),
    (check_of_another_journal, "not this one"), (gives_away, "only by decision"), (breaks_the_chain, "prev is not the event before it")])
def test_both_refuse(tmp_path, make, wrong):
    f = Forge()
    make(f)
    both(f.write(tmp_path / "pack.jsonl"), wrong)


@needs_node
def test_both_take_what_is_sound(tmp_path):
    f = Forge()
    proposal(f)
    f.put(2, "actor", {"name": "A witness"}, stream="pd")
    f.put(3, "act", {"performer": {"ref": rid(2), "stream": "pd"}})
    line = f.streams["pd"][0]
    f.add("conf", "declassify", {"event": line["event"], "salt": line["salt"], "body": line["body"], "ground": "consent of 19 December"})
    first = f.put(4, "use", {"polarity": "supports"})
    f.put(4, "use", {"polarity": "limits"}, prior=first, reason={"stream": "lpp-lit"})
    gone = f.put(5, "claim", {"text": "to be erased"})
    f.put(6, "use", {"target": {"ref": rid(5)}})
    f.add("conf", "erase", {"events": [gone], "records": [rid(5)], "ground": "the NDA"})
    f.forget(gone)
    both(f.write(tmp_path / "pack.jsonl"))
    both(f.write(tmp_path / "client.jsonl", "client", ["open", "conf"]))


def swap(field, value):
    def change(lines):
        lines[-1]["event"][field] = value
    return change


@needs_node
@pytest.mark.parametrize("what, change", [
    ("another time in a header", swap("recorded_at", "2026-12-18T00:00:00.000Z")),
    ("another content", lambda lines: lines[-1]["body"].update(type="request")),
    ("another salt", lambda lines: lines[-1].update(salt=e.b64(b"\0" * 32))),
    ("the last event dropped", lambda lines: lines.pop()),
    ("the last event dropped and the count lowered", lambda lines: (lines.pop(), lines[-2]["head"].update(size=1) if "head" in lines[-2] else None)),
    ("a journal left out", lambda lines: lines.__delitem__(slice(2, 6))),
    ("another place under the point", lambda lines: next(x for x in lines if "head" in x)["head"].update(place=0)),
    ("another root of the deployment", lambda lines: lines[1]["point"].update(root="sha256:" + "0" * 64)),
    ("a stream that is never given", lambda lines: lines[0].update(recipient="expert", streams=["open", "lpp-lit"])),
    ("no such recipient", lambda lines: lines[0].update(recipient="press")),
    ("a field that is missing", lambda lines: lines[1].pop("signature")),
])
def test_both_refuse_a_changed_file(tmp_path, what, change):
    f = Forge()
    f.put(1, "claim", {"text": "one"})
    f.put(2, "claim", {"text": "two"})
    path = f.write(tmp_path / "pack.jsonl", change=change)
    assert (forge.python_reads(path).returncode, forge.node_reads(path).returncode) == (1, 1), what


@needs_node
@pytest.mark.parametrize("edit", [
    lambda d: d[:-40], lambda d: d.replace(b'"seq":1', b'"seq":1.0', 1), lambda d: d.replace(b'"seq":1', b'"seq":1,"seq":1', 1),
    lambda d: d.replace(b'{"pack"', b'{ "pack"', 1) if b'{"pack"' in d else b" " + d, lambda d: d + b"{}\n", lambda d: b"", lambda d: b"\n" * 9,
    lambda d: d.replace(b"Forged", b"F\xc3rged", 1)])
def test_both_refuse_bytes_that_are_not_the_format(tmp_path, edit):
    f = Forge()
    f.put(1, "claim", {"text": "one"})
    path = Path(f.write(tmp_path / "pack.jsonl"))
    path.write_bytes(edit(path.read_bytes()))
    ours, theirs = forge.python_reads(path), forge.node_reads(path)
    assert (ours.returncode, theirs.returncode) == (1, 1) and "Traceback" not in ours.stderr


# A deal, step by step: thirteen steps from the opening to a dispute over it.

@needs_node
def test_a_deal_from_request_to_the_end(tmp_path):
    store = journal.Store(tmp_path / "store")
    tick = "2026-11-10T10:00+02:00"
    # 1. The scope: what the case is, and the method its findings answer to.
    case, me = store.open_case("Project Lindworm", {"name": "Examiner", "kind": "person", "side": "buyer", "role": "examiner"},
                               target="Lindworm Ltd", zone="+02:00", method="Technical verification, v1.0")
    store.number(case, me, "P1")
    mine = {"ref": me}

    def add(kind, number, content, **more):
        record = store.put(case, kind, content, **more)
        store.number(case, record, number)
        return {"ref": record}
    with store.command():
        seller = add("actor", "P2", {"name": "Lindworm Ltd", "kind": "company", "side": "seller"})
        cto = add("actor", "P3", {"name": "CTO", "kind": "person", "side": "seller"})
        model = add("actor", "P4", {"name": "A language model", "kind": "model"})
        # 2. What we ask for.
        code = add("request", "R1", {"area": "Code", "requested": "Read access to the repositories", "received": "nothing yet", "at": "2026-11-09"})
    # 3, 4. The data room may be read and not taken away: a carrier without a file.
    closed = {"access": "confidential", "held_by": seller, "obtain": "from the seller, under the NDA"}
    with store.command():
        room = {"ref": store.receive(case, {"name": "Repository of the gateway", "kind": "repository", "origin": "original", "revision": "a1b2c3d", **closed,
                                            "obtained": {"from": seller, "via": "read access in the data room", "at": tick, "by": mine}},
                                     seen={"held_by": seller, "how": "examine", "at": tick, "by": [mine], "present": [cto]})}
        store.number(case, room["ref"], "C1")
        source = add("source", "E1", {"name": "Gateway code", "request": code, "named": True, "method": "examine", "origin": "seller",
                                      "printed_as": ["gateway code"], "edition": "a1b2c3d", "carried_by": [room]})
    store.put(case, "request", {"area": "Code", "requested": "Read access to the repositories", "received": "one repository of three",
                                "not_received": "the other two", "at": "2026-11-09"}, record=code["ref"])
    # 5. A scanner's report: a file we hold.
    report = tmp_path / "scan.sarif"
    report.write_text('{"version": "2.1.0", "runs": []}\n')
    with store.command():
        scan = {"ref": store.receive(case, {"name": "Scan of the gateway", "kind": "file", "media_type": "application/sarif+json", "origin": "derived",
                                            "path": "scan.sarif", "derived_from": {"carrier": room, "by": mine, "tool": "semgrep 1.140", "how": "scan", "at": tick},
                                            "obtained": {"from": mine, "via": "our own run", "at": tick, "by": mine}, **{**closed, "held_by": mine}}, path=report)}
        store.number(case, scan["ref"], "C2")
        scanned = add("source", "E2", {"name": "Scan of the gateway", "request": code, "named": False, "method": "test", "origin": "seller",
                                       "printed_as": ["scan"], "as_of": "2026-11-10", "carried_by": [scan]})
        # 6. An interview: what was said, and the notes of it.
        store.put(case, "act", {"kind": "said", "performer": cto, "at": "2026-11-11T15:00+02:00", "status": "established", "recorded_in": {"ref": rid(77)}}, record=rid(76))
        store.number(case, rid(76), "T1")
        store.receive(case, {"name": "Notes of the interview", "kind": "record", "media_type": "text/markdown", "origin": "derived", "made_by": mine,
                             "derived_from": {"act": {"ref": rid(76)}}, "path": "notes.md", **{**closed, "held_by": mine},
                             "obtained": {"from": mine, "via": "written after the call", "at": "2026-11-11T17:00+02:00", "by": mine}}, path=__file__, record=rid(77))
        store.number(case, rid(77), "C3")
        talk = add("source", "E3", {"name": "Interview with the CTO", "method": "interview", "origin": "seller", "gap": "no request asked for it",
                                    "printed_as": ["interview"], "as_of": "2026-11-11", "conversations": 1, "carried_by": [{"ref": rid(77)}]})
    # 7, 8. A finding, with its price, its route and the item of the method it answers.
    f1 = {"area": "Security", "title": "The gateway holds its keys in the code", "kind": "observation", "author": mine, "severity": "High",
          "likelihood": "High", "confidence": "High", "routes": ["price", "before_close"], "evidence": [source, scanned],
          "cost": {"staffing": {"engineers": [1, 1], "months": [{"decimal": "0.5"}, 1]}}, "stated": {"rating": "Red", "sources": ["gateway code; scan"]}}
    with store.command():
        finding = add("finding", "F1", f1, method_item="4.2")
        quote = add("excerpt", "X1", {"carrier": room, "source": source, "by": mine, "at": {"path": "gw/auth.py", "lines": 12, "revision": "a1b2c3d"}, "text": 'KEY = "…"'})
        add("use", "U1", {"excerpt": quote, "target": finding, "polarity": "supports", "by": mine, "at": "2026-11-10T11:00+02:00",
                          "disposition": "pass", "shows": "a signing key stands in the source", "rival": "the key may be a test key; ask"})
    assert records.check(store, case)[0]
    # 9. The seller answers, and the finding is weighed again: a new version. What was given out needs a reason.
    store.export(case, "client", tmp_path / "day5.jsonl")
    calmer = {**f1, "likelihood": "Medium"}
    with pytest.raises(RuleError, match="already given out"):
        store.put(case, "finding", calmer, record=finding["ref"], method_item="4.2")
    store.put(case, "finding", calmer, record=finding["ref"], method_item="4.2", reason="the seller showed the key was rotated in March")
    # 10. A model proposes, a person accepts: under two keys.
    models = store.add_key(case, "orchestrator", "orchestrator")
    offer = {"record": rid(80), "type": "claim", "content": {"text": "The gateway has no single point of failure", "kind": "state", "act": {"ref": rid(76)},
                                                           "excerpt": quote, "findings": [finding]}}
    proposed = store.append(case, "conf", "ai.propose", {**offer, "model": model, "prompt": "sha256:" + "1" * 64, "input": "sha256:" + "2" * 64}, key=models)
    with pytest.raises(RuleError, match="accepted by a person"):
        store.append(case, "conf", "ai.accept", {**offer, "proposal": proposed, "changed": False}, key=models)
    store.append(case, "conf", "ai.accept", {**offer, "proposal": proposed, "changed": False})
    store.number(case, rid(80), "K1")
    # 11. The report: the set passes, and the client gets a file that both readers take, under a time-stamp.
    store.put(case, "report", {"report": "Red-flag memo v1.0", "concluded_at": "2026-11-20"})
    passed, errors, notes = records.check(store, case)
    assert passed, errors
    assert any("seen and not kept" in n for n in notes)
    point = store.point()
    stamping = tmp_path / "tsa"
    stamping.mkdir()
    (stamping / "point.json").write_bytes(e.canonical(point))
    token = tsa(stamping, stamping / "point.json")
    if token is not None:
        store.stamp(point["seq"], token.read_bytes())
        with pytest.raises(sqlite3.IntegrityError):
            store.stamp(point["seq"], token.read_bytes())
    store.export(case, "client", tmp_path / "report.jsonl", at=point["seq"])
    both(tmp_path / "report.jsonl")
    if token is not None:
        state, pack, errors, notes = journal.verify(tmp_path / "report.jsonl", stamping / "tsa.crt")
        assert not errors and not any("time-stamp" in n for n in notes)
        (stamping / "other").mkdir()
        (stamping / "other" / "x").write_bytes(b"x")
        tsa(stamping / "other", stamping / "other" / "x")
        assert "does not verify" in " ".join(journal.verify(tmp_path / "report.jsonl", stamping / "other" / "tsa.crt")[2])
        with pytest.raises(RuleError, match="not over this point"):
            store.stamp(store.point()["seq"], (stamping / "manifest.tsr").read_bytes())
    # The report can be rebuilt from the file alone.
    records.write(journal.verify(tmp_path / "report.jsonl")[0], tmp_path / "rebuilt")
    assert "rotated" not in (tmp_path / "rebuilt" / "findings.yaml").read_text()
    # 12. The end: what is owed, then the seller's material destroyed, the journal still whole.
    store.append(case, "conf", "case.conclude", {"outcome": "report delivered", "obligations": [
        {"do": "destroy", "what": "everything derived from the repository", "ground": "NDA, clause 7", "until": "2026-12-31"},
        {"do": "keep", "what": "the report and the journal", "ground": "engagement letter, clause 3", "until": "2032-12-31"}]})
    store.erase(case, [scan["ref"], quote["ref"]], "NDA, clause 7")
    assert len([p for p in (store.folder / "objects").rglob("*") if p.is_file()]) == 1  # our own notes stay
    # 13. Years later someone disputes it: the journal still says what stood when, and what was given to whom.
    store.export(case, "team", tmp_path / "end.jsonl")
    both(tmp_path / "end.jsonl")
    old, new = journal.verify(tmp_path / "day5.jsonl")[0], journal.verify(tmp_path / "end.jsonl")[0]
    assert old.records[finding["ref"]]["content"]["likelihood"] == "High"
    assert new.records[finding["ref"]]["content"]["likelihood"] == "Medium"
    leaves = [e.leaf(e.raw(i)) for i in new.heads["conf"]]
    n = len(old.heads["conf"])
    assert e.consistent(n, len(leaves), e.root([e.leaf(e.raw(i)) for i in old.heads["conf"]]), e.root(leaves), e.consistency(n, leaves))
