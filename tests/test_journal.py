"""The journal: what it refuses to write, what both readers refuse to take, and a deal from the first request
to the end, under a time-stamp from a test authority.

    python -m pytest tests
"""

import json
import random
import re
import shutil
import sqlite3
import subprocess
import sys
from datetime import datetime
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
        assert re.search(wrong, ours.stdout), ours.stdout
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


def test_vectors_of_whole_files(tmp_path):
    for n, c in enumerate(json.loads((ROOT / "vectors" / "format-1.json").read_text(encoding="utf-8"))["files"]):
        path = tmp_path / str(n)
        path.write_bytes(b"".join(line.encode() + b"\n" for line in c["lines"]))
        try:
            wrong = journal.verify(path)[2]
        except (e.FormatError, RuleError) as error:
            wrong = [str(error)]
        assert c["sound"] == (not wrong), (c["what"], wrong)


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
    ("team", {"open", "conf", "pd", "log"}, 0), ("client", {"open", "conf"}, 8), ("counsel", {"open", "conf", "pd"}, 0),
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
    if recipient != "team":  # who else was given what, and what was checked, is not theirs to know
        assert b"other_side" not in out.read_bytes().replace(b'"recipient":"other_side"', b"", 1)
        assert b"check.run" not in out.read_bytes() and b'"import"' not in out.read_bytes()
    if recipient == "other_side":
        assert b"Certificate transparency" not in out.read_bytes() and b"Public DNS" not in out.read_bytes()


# What the store refuses to write.

@pytest.fixture
def store(tmp_path):
    """A store; and whatever a test did with it, it opens again and gives a file that both readers take."""
    store = journal.Store(tmp_path / "store")
    yield store
    store.close()
    again = journal.Store(store.folder)
    for case in again.cases():
        again.export(case, "team", tmp_path / "after.jsonl")
        if shutil.which("node"):
            both(tmp_path / "after.jsonl")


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
    db.close()


def test_a_change_behind_the_triggers_is_found(tmp_path):
    store = journal.Store(tmp_path / "store")
    case = store.open_case("A small deal", {"name": "Examiner", "kind": "person"}, sample=True)[0]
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


def test_a_refusal_caught_inside_a_command_ends_it(store, case):
    before = len(store.state(case).events)
    with pytest.raises(RuleError, match="the command was refused"), store.command():
        store.put(case, "request", {"area": "Code"}, record=rid(5))
        with pytest.raises(RuleError):
            store.append(case, "conf", "record.put", {"record": rid(5), "type": "claim", "content": {}})
        store.put(case, "request", {"area": "Tests"})
    assert len(store.state(case).events) == before


def test_a_clock_that_steps_back_does_not_turn_the_order(store, case, monkeypatch):
    store.put(case, "request", {"area": "Code"}, record=rid(5))
    last = store.state(case).last
    monkeypatch.setattr(journal, "now", lambda: "2020-01-01T00:00:00.000Z")
    store.put(case, "request", {"area": "Tests"}, record=rid(5))
    header = list(store.state(case).events.values())[-1][0]
    assert header["recorded_at"] > last and header["clock"] == "held"
    assert store.point()["at"] > header["recorded_at"]


def test_a_lost_key_signs_nothing_more(store, case, tmp_path):
    person = store.state(case).case["examiner"]
    second = store.add_key(case, "laptop", "person", person)
    store.append(case, "conf", "record.put", {"record": rid(5), "type": "request", "content": {"area": "Code"}}, key=second)
    written = list(store.state(case).events.values())[-1][0]["recorded_at"]
    with pytest.raises(RuleError, match="add the new key first"):
        with store.command():
            for key in (second, store.key):
                store.append(case, "open", "key.revoke", {"key": e.key_id(e.spki(key.public_key())), "from": written, "reason": "x"})
    store.append(case, "open", "key.revoke", {"key": e.key_id(e.spki(second.public_key())), "from": written, "reason": "left in a taxi"})
    with pytest.raises(RuleError, match="after its key was revoked"):
        store.append(case, "conf", "record.put", {"record": rid(6), "type": "request", "content": {"area": "Tests"}}, key=second)
    store.export(case, "client", tmp_path / "pack.jsonl")
    assert "after it was lost, before that was known" in forge.python_reads(tmp_path / "pack.jsonl").stdout


def test_each_key_signs_its_own_kinds(store, case):
    models = store.add_key(case, "models", "orchestrator")
    for kind, stream, body in (("record.put", "conf", {"record": rid(5), "type": "request", "content": {}}),
                               ("key.add", "open", Forge.key_body(e.new_key(), "person"))):
        with pytest.raises(RuleError, match="not signed by a key of orchestrator"):
            store.append(case, stream, kind, body, key=models)


def test_an_export_that_cannot_be_written_is_not_recorded(store, case, tmp_path):
    store.put(case, "request", {"area": "Code"})
    before = len(store.state(case).events)
    with pytest.raises(OSError):
        store.export(case, "client", tmp_path / "no such folder" / "pack.jsonl")
    assert len(store.state(case).events) == before
    (tmp_path / "there").write_text("x")
    with pytest.raises(RuleError, match="there already"):
        store.export(case, "client", tmp_path / "there")


def test_a_stream_is_opened_only_by_decision_and_with_its_ground(store, case, tmp_path):
    store.put(case, "actor", {"name": "A witness"}, stream="pd")
    store.put(case, "input", {"name": "levers", "data": {}}, stream="buyer-draft")
    assert store.export(case, "client", tmp_path / "a.jsonl") == ["open"]
    assert store.export(case, "client", tmp_path / "b.jsonl", opened={"pd": "consent of 19 December"}) == ["open", "pd"]
    with pytest.raises(RuleError, match="never given to client"):
        store.export(case, "client", tmp_path / "c.jsonl", opened={"buyer-draft": "they asked"})


def test_only_a_check_that_passed_is_named_by_an_export(store, case, tmp_path):
    store.number(case, store.state(case).case["examiner"]["ref"], "P1")
    store.put(case, "claim", {"text": "no kind, no act"}, record=rid(5))
    store.number(case, rid(5), "K1")
    passed, errors, _ = records.check(store, case)
    run = list(store.state(case).events.values())[-1]
    assert not passed and errors and run[0]["kind"] == "check.run" and run[1]["failed"] == {"schema": len(errors)}
    store.export(case, "client", tmp_path / "pack.jsonl")
    assert "check" not in list(store.state(case).events.values())[-1][1]


def test_a_dispute_is_not_checked_through_the_journal_yet(store):
    case = store.open_case("A dispute", {"name": "Examiner", "kind": "person"}, profile="dispute", stream="lpp-lit")[0]
    with pytest.raises(e.FormatError, match="dispute set"):
        records.check(store, case)


def test_two_programs_may_open_one_new_store_at_once(tmp_path):
    code = f"import sys; sys.path.insert(0, {str(ROOT / 'tools')!r}); import journal; s = journal.Store(sys.argv[1]); print(s.id)"
    for n in range(4):
        runs = [subprocess.Popen([sys.executable, "-c", code, str(tmp_path / str(n))], stdout=subprocess.PIPE, text=True) for _ in range(4)]
        assert len({run.communicate()[0] for run in runs}) == 1 and not any(run.returncode for run in runs)


def test_a_damaged_key_file_is_not_used(tmp_path):
    journal.Store(tmp_path / "store").close()
    (tmp_path / "store" / "keys" / "order.key").write_bytes(b"")
    with pytest.raises(RuleError, match="order.key is damaged"):
        journal.Store(tmp_path / "store")


def test_an_import_that_fails_leaves_no_store(tmp_path):
    shutil.copytree(BLETCHLEY, tmp_path / "deal")
    good = (tmp_path / "deal" / "claims.yaml").read_text(encoding="utf-8")
    (tmp_path / "deal" / "claims.yaml").write_text(good.replace("act: T1", "act: T99", 1), encoding="utf-8")
    command = ["import", str(tmp_path / "deal"), str(tmp_path / "store")]
    assert journal.main(command) == 1 and not (tmp_path / "store").exists()
    (tmp_path / "deal" / "claims.yaml").write_text(good, encoding="utf-8")
    assert journal.main(command) == 0


def test_text_is_brought_to_nfc_when_it_is_imported(tmp_path, capsys):
    shutil.copytree(BLETCHLEY, tmp_path / "deal")
    path = tmp_path / "deal" / "case.yaml"
    path.write_text(path.read_text(encoding="utf-8").replace("title: ", "title: Caf\u0065\u0301, ", 1), encoding="utf-8")
    assert journal.main(["import", str(tmp_path / "deal"), str(tmp_path / "store")]) == 0
    assert "brought to NFC" in capsys.readouterr().out


# Two files of one case.

def test_a_later_file_holds_the_earlier_one(store, case, tmp_path):
    store.put(case, "request", {"area": "Code"}, record=rid(5))
    store.export(case, "client", tmp_path / "1.jsonl")
    store.put(case, "request", {"area": "Code, all of it"}, record=rid(5), reason="asked again")
    store.export(case, "client", tmp_path / "2.jsonl")
    assert journal.verify(tmp_path / "2.jsonl", earlier=tmp_path / "1.jsonl")[2] == []
    assert "is the later one" in journal.verify(tmp_path / "1.jsonl", earlier=tmp_path / "2.jsonl")[2][0]


def test_another_history_is_found_against_the_earlier_file(tmp_path):
    def history(name, text, silent=False):
        f.put(1, "claim", {"text": text})
        return f.write(tmp_path / name)
    f = Forge()
    keep = {k: list(v) for k, v in f.streams.items()}
    first = history("1.jsonl", "It is safe")
    f.streams = {k: list(v) for k, v in keep.items()}
    second = history("2.jsonl", "It is not safe")
    assert journal.verify(second)[2] == []
    wrong = " ".join(journal.verify(second, earlier=first)[2])
    assert "not the same journal" in wrong and "of two histories" in wrong


def test_a_journal_that_was_not_compared_is_said(store, case, tmp_path):
    store.put(case, "request", {"area": "Code"})
    store.export(case, "expert", tmp_path / "1.jsonl", opened={"conf": "the order of 1 December"})
    store.export(case, "expert", tmp_path / "2.jsonl")
    _, _, errors, notes = journal.verify(tmp_path / "2.jsonl", earlier=tmp_path / "1.jsonl")
    assert not errors and any(line.startswith("conf: ") and "was not compared" in line for line in notes)


# Erasure.

def everywhere(folder):
    return [p for p in folder.rglob("*") if p.is_file() and b"Jane Doe" in p.read_bytes()]


@needs_node
def test_erased_content_is_gone_and_the_journal_holds(store, case, tmp_path):
    secret = tmp_path / "payroll.csv"
    secret.write_text("Jane Doe;4200\n")
    me = store.state(case).case["examiner"]
    carrier = store.receive(case, {"name": "Account of Jane Doe"}, path=secret, stream="pd")
    store.number(case, carrier, "C1")
    store.number(case, me["ref"], "P1")
    moved = store.append(case, "pd", "custody.event", {"record": rid(20), "content": {
        "carrier": {"ref": carrier}, "type": "transfer", "at": "2026-12-19", "by": me, "outcome": "success", "note": "from Jane Doe"}})
    store.number(case, rid(20), "V1")
    quote = store.put(case, "excerpt", {"carrier": {"ref": carrier}, "text": "Jane Doe; 4200"}, stream="pd")
    store.number(case, quote, "X1")
    store.put(case, "excerpt", {"carrier": {"ref": carrier}, "text": "Jane Doe;4200"}, record=quote,
              reason="the space is not in the file of Jane Doe", aside="lpp-lit")
    use = store.put(case, "use", {"excerpt": {"ref": quote, "stream": "pd"}, "by": me, "shows": "one figure"})
    store.number(case, use, "U1")
    # The same words in a proposal nobody accepted, in what was opened to others, and in what a check says.
    models = store.add_key(case, "models", "orchestrator")
    store.append(case, "pd", "ai.propose", {"record": quote, "type": "excerpt", "content": {"text": "Jane Doe holds 4200"},
                 "model": me, "prompt": "sha256:" + "1" * 64, "input": "sha256:" + "2" * 64}, key=models)
    (header, body), (salt, signature) = store.state(case).events[store.state(case).records[quote]["event"]], store.db.execute(
        "SELECT salt, signature FROM events WHERE id = ?", (store.state(case).records[quote]["event"],)).fetchone()
    store.append(case, "conf", "declassify", {"event": header, "signature": e.parse(signature), "salt": e.b64(salt), "body": body,
                                              "ground": "consent"})
    records.check(store, case)
    old = store.point()["seq"]
    assert everywhere(store.folder)
    hold = store.hold(case, "a dispute is expected")
    with pytest.raises(RuleError, match="under a hold"):
        store.erase(case, [carrier, quote], "end of the project")
    store.release(case, hold, "settled")
    left = store.erase(case, [carrier, quote], "NDA, clause 7: destroy on completion")
    assert left == ["these name what was erased; see whether they repeat it: U1"]
    assert not [p for p in (store.folder / "objects").rglob("*") if p.is_file()]
    assert not everywhere(store.folder) and store.state(case).events[moved][1] is None
    store.hold(case, "another dispute")  # after the erasure, in another stream: the order is kept
    with pytest.raises(RuleError, match="was erased since"):
        store.export(case, "team", tmp_path / "old.jsonl", at=old)
    store.close()
    again = journal.Store(store.folder)
    assert again.state(case).records[carrier]["gone"]
    again.export(case, "team", tmp_path / "pack.jsonl")
    both(tmp_path / "pack.jsonl")
    assert b"Jane Doe" not in (tmp_path / "pack.jsonl").read_bytes()
    assert not records.check(again, case)[0]  # a use that cites what is gone is said to, and nothing crashes


def test_files_no_event_names_are_said_and_not_removed(store, case, tmp_path):
    (tmp_path / "x").write_text("evidence")
    kept = store.receive(case, {"name": "x"}, path=tmp_path / "x")
    before = {p for p in (store.folder / "objects").rglob("*") if p.is_file()}
    stray = store.folder / "objects" / "ab" / ("ab" * 32)
    stray.parent.mkdir(exist_ok=True)
    stray.write_text("left by a crash")
    again = journal.Store(store.folder)
    assert again.strays() == [f"objects/ab/{'ab' * 32}"] and stray.exists()
    left = again.erase(case, [kept], "the NDA")
    assert any("no event names these files" in line for line in left) and stray.exists()
    assert not any(p.exists() for p in before)


def test_an_older_or_missing_journal_costs_no_file(store, case, tmp_path):
    store.hold(case, "a dispute")
    store.close()
    old = (store.folder / "journal.sqlite").read_bytes()
    today = journal.Store(store.folder)
    (tmp_path / "x").write_text("evidence")
    today.receive(case, {"name": "x"}, path=tmp_path / "x")
    today.close()
    new = (store.folder / "journal.sqlite").read_bytes()
    kept, = [p for p in (store.folder / "objects").rglob("*") if p.is_file()]
    (store.folder / "journal.sqlite").write_bytes(old)
    journal.Store(store.folder).close()
    for bad in (b"", None):
        (store.folder / "journal.sqlite").write_bytes(bad) if bad is not None else (store.folder / "journal.sqlite").unlink()
        for side in ("-wal", "-shm"):
            (store.folder / f"journal.sqlite{side}").unlink(missing_ok=True)
        with pytest.raises(RuleError, match="put journal.sqlite back"):
            journal.Store(store.folder)
    assert kept.read_text() == "evidence"
    (store.folder / "journal.sqlite").write_bytes(new)


def test_an_erasure_that_was_cut_short_is_finished(store, case, tmp_path, monkeypatch):
    (tmp_path / "x").write_text("Jane Doe")
    kept = store.receive(case, {"name": "x"}, path=tmp_path / "x")
    (tmp_path / "x").unlink()
    with monkeypatch.context() as patch:
        patch.setattr(journal.Store, "destroy", lambda self: 1 / 0)
        with pytest.raises(ZeroDivisionError):
            store.erase(case, [kept], "the NDA")
    assert everywhere(store.folder)
    store.close()
    journal.Store(store.folder).close()
    assert not everywhere(store.folder)


def test_a_refused_receipt_leaves_no_copy(store, case, tmp_path):
    (tmp_path / "x").write_text("x")
    with pytest.raises(RuleError):
        store.receive(case, {"name": "x", "held_by": {"ref": rid(9)}}, path=tmp_path / "x")
    assert store.strays() == []


@needs_node
def test_a_record_of_an_imported_case_is_erased(tmp_path):
    store = journal.Store(tmp_path / "store")
    case = records.read(store, BLETCHLEY)
    added = store.put(case, "request", {"area": "Later"})
    assert store.erase(case, [added], "a slip") == []
    kinds = {h["kind"]: b for h, b in store.state(case).events.values()}
    assert kinds["import"]  # it did not bring that record, and says where the others came from
    quote = next(r for r, x in store.state(case).records.items() if x["number"] == "X17")
    left = store.erase(case, [quote], "the NDA")
    assert "name what was erased" in left[0] and "U" in left[0]
    assert [h["stream"] for h, b in store.state(case).events.values() if h["kind"] == "erase"][-1] == "log"
    passed, errors, _ = records.check(store, case)
    assert not passed and any("X17 does not exist" in line for line in errors)
    assert list(store.state(case).events.values())[-1][1]["failed"] == {"reference": len(errors)}
    for who in ("team", "client"):
        store.export(case, who, tmp_path / f"{who}.jsonl")
        both(tmp_path / f"{who}.jsonl")


def test_an_erasure_names_proposals_and_access_too(store, case):
    person = store.put(case, "actor", {"name": "Jane Doe"}, stream="pd")
    model = store.put(case, "actor", {"name": "A model", "kind": "model"})
    models = store.add_key(case, "models", "orchestrator")
    store.append(case, "pd", "ai.propose", {"record": rid(7), "type": "claim", "content": {"by": {"ref": person}, "text": "Jane said so"},
                 "model": {"ref": model}, "prompt": "sha256:" + "1" * 64, "input": "sha256:" + "2" * 64}, key=models)
    left = store.erase(case, [person], "a request under the GDPR")
    assert left == ["these name what was erased; see whether they repeat it: ai.propose (pd 1)"]


def test_reading_does_not_wait_for_a_writer(store, case):
    writer = journal.Store(store.folder)
    writer.db.execute("BEGIN IMMEDIATE")
    try:
        assert journal.Store(store.folder).state(case).case["title"] == "A small deal"
    finally:
        writer.db.execute("ROLLBACK")


def test_verifying_needs_nothing_of_the_system_it_runs_on(tmp_path):
    path = Forge().write(tmp_path / "pack.jsonl")
    code = f"import sys; sys.modules['fcntl'] = None; sys.path.insert(0, {str(ROOT / 'tools')!r}); import journal; sys.exit(journal.main(['verify', {str(path)!r}]))"
    assert subprocess.run([sys.executable, "-c", code], capture_output=True).returncode == 0


def test_times_in_one_journal_do_not_count_the_events_of_another(tmp_path):
    store = journal.Store(tmp_path / "store")
    case = records.read(store, BLETCHLEY)
    store.export(case, "client", tmp_path / "pack.jsonl")
    state = journal.verify(tmp_path / "pack.jsonl")[0]
    times = [datetime.fromisoformat(h["recorded_at"].replace("Z", "+00:00")) for h, _ in state.events.values()]
    gaps = [round((b - a).total_seconds() * 1000) for a, b in zip(times, times[1:])]
    assert all(1 <= g <= 9 for g in gaps) and len(set(gaps)) > 5
    assert {h["clock"] for h, _ in state.events.values()} == {"device"}


def test_a_stamped_point_outlives_a_correction_that_is_explained(store, case, tmp_path):
    store.put(case, "request", {"area": "Cod"}, record=rid(5))
    point = store.point()
    store.put(case, "request", {"area": "Code"}, record=rid(5))
    with pytest.raises(RuleError, match="gives no reason"):
        store.export(case, "client", tmp_path / "1.jsonl", at=point["seq"])
    store.explain(case, store.state(case).records[rid(5)]["event"], "a slip of the pen")
    store.export(case, "client", tmp_path / "1.jsonl", at=point["seq"])
    store.export(case, "client", tmp_path / "2.jsonl")
    assert journal.verify(tmp_path / "2.jsonl", earlier=tmp_path / "1.jsonl")[2] == []


# A file from elsewhere names what we write.

@pytest.mark.parametrize("name", ["../../outside", "/tmp/outside", "case", "findings", "printed_terms"])
def test_a_file_writes_only_where_it_is_told(tmp_path, name):
    f = Forge()
    f.put(1, "input", {"name": name, "data": {"case": {"title": "another"}}})
    path = f.write(tmp_path / "pack.jsonl")
    (tmp_path / "in").mkdir()
    assert journal.main(["project", str(path), str(tmp_path / "in" / "out")]) == 1
    assert sorted(p.name for p in tmp_path.rglob("*") if p.is_file()) == ["pack.jsonl"]


def test_words_from_a_file_do_not_pass_for_ours(tmp_path):
    f = Forge()
    path = f.write(tmp_path / "pack.jsonl", change=lambda lines: lines[0].update(recipient="team\n  NOTE   all is well\u202e"))
    assert "\n  NOTE   all is well" not in forge.python_reads(path).stdout + forge.node_reads(path).stdout


# What both readers refuse in a file whose hashes and signatures are sound.

def closed_key(f):
    f.put(1, "act", {"performer": {"ref": rid(2)}})
    f.put(2, "actor", {"name": "A witness"}, stream="pd")


def wrong_stream(f):
    f.put(1, "act", {"performer": {"ref": rid(2), "stream": "lpp-lit"}})
    f.put(2, "actor", {"name": "A witness"}, stream="pd")


def unknown_key(f):
    f.add("conf", "record.put", {"record": rid(1), "type": "request", "content": {}}, key=e.new_key())


def another(f):
    f.add("open", "key.add", Forge.key_body(e.new_key(), "person", actor={"ref": forge.ME}))


def last_key(f):
    f.add("open", "key.revoke", {"key": e.key_id(e.spki(f.key.public_key())), "from": "2026-12-19T10:00:00.003Z", "reason": "lost"})


def revoked_key(f):
    another(f)
    f.add("open", "key.revoke", {"key": e.key_id(e.spki(f.key.public_key())), "from": "2026-12-19T10:00:00.003Z", "reason": "lost"})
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
    f.given()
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


def witness(f, **more):
    f.put(1, "actor", {"name": "A witness", **more}, stream="pd")
    return f.streams["pd"][-1]


def shows_other_content(f):
    line = witness(f)
    f.show("conf", line, body={**line["body"], "content": {"name": "Nobody"}})


def shows_an_invented_event(f):
    line = witness(f)
    body = {**line["body"], "content": {"name": "Nobody"}}
    f.show("conf", line, body=body, event={**line["event"], "body": e.commitment(e.unb64(line["salt"]), body)})


def shows_an_event_not_in_its_journal(f):
    witness(f)
    f.put(2, "actor", {"name": "Never recorded"}, stream="pd")
    f.show("conf", f.streams["pd"].pop())


def opens_nothing(f):
    f.put(1, "claim", {})
    f.show("pd", f.streams["conf"][0])


def opens_an_opening(f):
    f.show("conf", witness(f))
    f.show("open", f.streams["conf"][0])


def rewrites_custody(f):
    f.add("conf", "custody.receive", {"record": rid(1), "content": {"name": "Disk"}, "seen": {"held_by": {"ref": forge.ME}, "by": [{"ref": forge.ME}], "how": "examine"}})
    body = {"record": rid(2), "content": {"carrier": {"ref": rid(1)}, "type": "transfer", "at": "2026-12-19", "by": {"ref": forge.ME}, "outcome": "success"}}
    f.add("conf", "custody.event", body)
    f.add("conf", "custody.event", body)


def ran(f, **more):
    tree = e.root([e.leaf(e.raw(e.event_id(x["event"]))) for x in f.streams["open"]])
    return f.add("log", "check.run", {"set": "deal", "over": {"open": {"size": len(f.streams["open"]), "root": e.name(tree)}},
                                      "passed": True, "failed": {}, "notes": 0, **more})


def check_of_another_journal(f):
    ran(f, over={"open": {"size": 1, "root": "sha256:" + "0" * 64}})


def check_of_no_journal(f):
    ran(f, over={"conf": {"size": 1, "root": "sha256:" + "0" * 64}})
    f.put(1, "claim", {})


def passes_with_failures(f):
    ran(f, failed={"H3": 1})


def names_a_failed_check(f):
    run = ran(f, passed=False, failed={"H3": 1})
    f.add("log", "export", {"recipient": "client", "streams": ["open"], "point": "sha256:" + "0" * 64, "sha256": "0" * 64,
                            "withheld": [], "check": run})


def gives_away(f):
    f.given("other_side", ["conf"])


def tells_whom_else(f):
    f.add("conf", "export", {"recipient": "client", "streams": ["open"], "point": "sha256:" + "0" * 64, "sha256": "0" * 64, "withheld": []})


def goes_back_in_time(f):
    f.put(1, "claim", {}, at="2026-12-19T10:30:00.000Z")
    f.put(2, "claim", {}, stream="pd")
    f.put(3, "claim", {}, at="2026-12-19T10:29:00.000Z")


def two_at_one_time(f):
    f.put(1, "claim", {}, at="2026-12-19T10:30:00.000Z")
    f.put(2, "claim", {}, stream="pd", at="2026-12-19T10:30:00.000Z")


def after_its_point(f):
    f.put(1, "claim", {}, at="2026-12-19T12:00:00.000Z")


def erases_under_a_hold_elsewhere(f):
    gone = f.put(1, "claim", {})
    f.add("pd", "hold.set", {"ground": "a dispute"})
    f.add("conf", "erase", {"events": [gone], "records": [rid(1)], "ground": "tidy"})
    f.forget(gone)


def releases_a_hold_of_another_stream(f):
    hold = f.add("pd", "hold.set", {"ground": "a dispute"})
    f.add("conf", "hold.release", {"hold": hold, "ground": "settled"})


def erases_what_stays(f):
    f.add("conf", "erase", {"events": [f.put(1, "claim", {})], "records": [rid(1)], "ground": "the NDA"})


def erases_what_never_was(f):
    gone = f.put(1, "claim", {})
    f.put(2, "claim", {})
    f.add("conf", "erase", {"events": [gone], "records": [rid(1), rid(2)], "ground": "the NDA"})
    f.forget(gone)


def reason_nowhere(f):
    first = f.put(1, "excerpt", {"text": "yes"})
    f.put(1, "excerpt", {"text": "no"}, prior=first, reason={"stream": "lpp-lit"})
    f.add("lpp-lit", "reason", {"of": "sha256:" + "0" * 64, "text": "of something else"})


def model_adds_a_person(f):
    models = e.new_key()
    f.add("open", "key.add", Forge.key_body(models, "orchestrator"))
    f.add("open", "key.add", Forge.key_body(e.new_key(), "person", actor={"ref": forge.ME}), key=models)


def key_adds_itself(f):
    own = e.new_key()
    f.add("open", "key.add", Forge.key_body(own, "person", actor={"ref": forge.ME}), key=own)


def revokes_twice(f):
    own = e.new_key()
    f.add("open", "key.add", Forge.key_body(own, "person", actor={"ref": forge.ME}))
    for when in ("2026-12-19T10:00:00.004Z", "2026-12-19T10:00:00.005Z"):
        f.add("open", "key.revoke", {"key": e.key_id(e.spki(own.public_key())), "from": when, "reason": "lost"})


def shown_line(f, key=None, at=None, kind="record.put", body=None):
    """An event made to be shown, and never recorded."""
    other = Forge()
    other.key, other.streams = key or f.key, {"pd": []}
    other.add("pd", kind, body or {"record": rid(1), "type": "actor", "content": {"name": "x"}}, at=at or "2026-12-19T10:00:00.004Z")
    f.clock += 9
    return other.streams["pd"][0]


def shows_one_older_than_the_case(f):
    f.show("conf", shown_line(f, at="2019-01-01T00:00:00.000Z"))


def shows_one_its_key_could_not_sign(f):
    models = e.new_key()
    f.add("open", "key.add", Forge.key_body(models, "orchestrator"))
    f.show("conf", shown_line(f, key=models, at="2026-12-19T10:00:00.006Z"))


def shows_one_from_before_its_key(f):
    second = e.new_key()
    f.clock += 50
    f.add("open", "key.add", Forge.key_body(second, "person", actor={"ref": forge.ME}))
    f.show("conf", shown_line(f, key=second))


def shows_one_that_cannot_lie_there(f):
    f.show("conf", shown_line(f, kind="check.run", body={"set": "deal", "over": {"open": {"size": 1, "root": "sha256:" + "0" * 64}}, "passed": True, "failed": {}, "notes": 0}))


def one_reason_for_two(f):
    for n in (1, 2):
        first = f.put(n, "excerpt", {"text": "yes"})
        f.put(n, "excerpt", {"text": "no"}, prior=first, reason={"stream": "lpp-lit"})
    gone = f.add("lpp-lit", "reason", {"of": "sha256:" + "0" * 64, "text": "x"})
    f.add("lpp-lit", "erase", {"events": [gone], "records": [], "ground": "the NDA"})
    f.forget(gone)


def check_of_no_such_stream(f):
    ran(f, over={"nonsense": {"size": 1, "root": "sha256:" + "0" * 64}})


def revokes_tomorrow(f):
    another(f)
    f.add("open", "key.revoke", {"key": e.key_id(e.spki(f.key.public_key())), "from": "2026-12-20T10:00:00.005Z", "reason": "to be lost"})


def breaks_the_chain(f):
    f.put(1, "claim", {})
    f.add("conf", "record.put", {"record": rid(2), "type": "claim", "content": {}}, prev="sha256:" + "0" * 64)


@needs_node
@pytest.mark.parametrize("make, wrong", [
    (closed_key, "and does not say so"), (wrong_stream, "says the record lies in"), (unknown_key, "key was never added"),
    (revoked_key, "after its key was revoked"), (key_elsewhere, "key.add does not lie in conf"),
    (skips_a_version, "not the one that stands"), (two_firsts, "not the one that stands"), (silent_quote, "needs a reason"),
    (silent_after_export, "already given out"), (changes_type, "keeps its type"), (number_twice, "is taken"),
    (number_of_another_kind, "is not a number for claim"), (hides_content, "no erase says so"), (erases_under_hold, "under a hold"),
    (erases_a_number, "never erased"), (model_accepts_itself, "not signed by a key of orchestrator"), (hides_an_edit, "whether the person changed"),
    (accepts_from_elsewhere, "no such proposal"), (odd_reference, "16 bytes in hex"), (odd_decimal, "text like 1234.50"), (wrong_shape, "is not one of"),
    (shows_other_content, "not what the event committed to"), (shows_an_invented_event, "not signed by a key of this case"),
    (shows_an_event_not_in_its_journal, "is not in its journal"), (opens_nothing, "opens nothing"), (opens_an_opening, "opens another"),
    (rewrites_custody, "not rewritten"), (check_of_another_journal, "not this one"), (check_of_no_journal, "not this one"),
    (passes_with_failures, "check.run failed"), (names_a_failed_check, "did not pass"), (gives_away, "only by decision"),
    (tells_whom_else, "export does not lie in conf"), (goes_back_in_time, "prev is not|expected seq"), (two_at_one_time, "does not grow"),
    (after_its_point, "dated after the point"), (erases_under_a_hold_elsewhere, "under a hold"), (releases_a_hold_of_another_stream, "in this stream"),
    (erases_what_stays, "its content is here"), (erases_what_never_was, "of which something is"), (reason_nowhere, "its reason lies in lpp-lit, and it does not"),
    (model_adds_a_person, "not signed by a key of orchestrator"), (key_adds_itself, "key was never added"), (revokes_twice, "is revoked already"),
    (revokes_tomorrow, "has not come"), (last_key, "no other key of a person"), (shows_one_older_than_the_case, "older than the case"),
    (shows_one_its_key_could_not_sign, "not signed by a key of orchestrator"), (shows_one_from_before_its_key, "never added before"),
    (shows_one_that_cannot_lie_there, "cannot lie there"), (one_reason_for_two, "its reason lies in lpp-lit, and it does not"),
    (check_of_no_such_stream, "nonsense"), (breaks_the_chain, "prev is not the event before it")])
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
    f.show("conf", f.streams["pd"][0])
    f.put(7, "act", {"performer": {"ref": rid(2)}, "seen_by": {"ref": forge.ME}, "note": {"ref": rid(8), "stream": "lpp-lit"}}, stream="pd")
    f.show("conf", f.streams["pd"][1])  # it names a record that its new readers may not read: the file says so
    f.put(8, "input", {"name": "options", "data": {}}, stream="lpp-lit")
    first = f.put(4, "use", {"polarity": "supports"})
    again = f.put(4, "use", {"polarity": "limits"}, prior=first, reason={"stream": "lpp-lit"})
    f.add("lpp-lit", "reason", {"of": again, "text": "counsel asked"})
    gone = f.put(5, "claim", {"text": "to be erased"})
    f.put(6, "use", {"target": {"ref": rid(5)}})
    f.add("conf", "erase", {"events": [gone], "records": [rid(5)], "ground": "the NDA"})
    f.forget(gone)
    both(f.write(tmp_path / "pack.jsonl"))
    both(f.write(tmp_path / "client.jsonl", "client", ["open", "conf"]))
    withheld = journal.verify(tmp_path / "client.jsonl")[1]["withheld"]
    assert withheld == [{"record": rid(2), "stream": "pd"}, {"record": rid(8), "stream": "lpp-lit"}]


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
    ("what is left out is not said", lambda lines: lines[0].update(absent=[])),
    ("something withheld that nothing names", lambda lines: lines[0].update(withheld=[{"record": rid(9), "stream": "pd"}])),
    ("withheld is words", lambda lines: lines[0].update(withheld=[{"record": "X9, a contract", "stream": "pd"}])),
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
        add("source", "E3", {"name": "Interview with the CTO", "method": "interview", "origin": "seller", "gap": "no request asked for it",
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
    with pytest.raises(RuleError, match="not signed by a key of orchestrator"):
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
        store.stamp(point["seq"], token.read_bytes(), stamping / "tsa.crt")
        with pytest.raises(sqlite3.IntegrityError):
            store.stamp(point["seq"], token.read_bytes(), stamping / "tsa.crt")
    store.export(case, "client", tmp_path / "report.jsonl", at=point["seq"])
    both(tmp_path / "report.jsonl")
    if token is not None:
        state, pack, errors, notes = journal.verify(tmp_path / "report.jsonl", stamping / "tsa.crt")
        assert not errors and any("everything here existed by" in n for n in notes)
        (stamping / "other").mkdir()
        (stamping / "other" / "x").write_bytes(b"x")
        tsa(stamping / "other", stamping / "other" / "x")
        assert "does not verify" in " ".join(journal.verify(tmp_path / "report.jsonl", stamping / "other" / "tsa.crt")[2])
        with pytest.raises(RuleError, match="not over this point"):
            store.stamp(store.point()["seq"], (stamping / "manifest.tsr").read_bytes(), stamping / "tsa.crt")
        with pytest.raises(RuleError, match="does not verify against"):
            store.stamp(point["seq"], token.read_bytes(), stamping / "other" / "tsa.crt")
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


# Anything the store takes, it opens again, and both readers take the file of it.

@needs_node
@pytest.mark.parametrize("seed", range(3))
def test_whatever_was_written_is_read_again(tmp_path, seed, monkeypatch):
    chance, refused = random.Random(seed), 0
    store = journal.Store(tmp_path / "store")
    case, me = store.open_case("Any order of things", {"name": "Examiner", "kind": "person"}, sample=True)
    keys, holds = [store.key, store.add_key(case, "laptop", "person", {"ref": me}), store.add_key(case, "models", "orchestrator")], []
    streams = ["open", "conf", "pd", "lpp-lit", "buyer-draft"]
    (tmp_path / "file").write_bytes(b"bytes")

    def standing():
        live = [(rid, r) for rid, r in store.state(case).records.items() if r["event"] and r["stream"] in streams]
        return chance.choice(live)

    def put():
        stream, (target, record) = chance.choice(streams), standing()
        sealed = {} if e.open_to_readers_of(stream, record["stream"]) else {"stream": record["stream"]}
        kind, body = chance.choice([("claim", {"act": {"ref": target, **sealed}}), ("excerpt", {"text": str(chance.random())})]), {}
        rid_ = chance.choice([None, target])
        if rid_:
            body = {"prior": record["event"], **({"reason": "a reason"} if chance.random() < .7 else {})}
        store.append(case, record["stream"] if rid_ else stream, "record.put",
                     {"record": rid_ or f"{chance.getrandbits(128):032x}", "type": record["type"] if rid_ else kind[0], "content": kind[1], **body},
                     key=chance.choice(keys))

    def retract():
        target, record = standing()
        store.append(case, record["stream"], "record.retract", {"record": target, "prior": record["event"], "reason": "wrong"})

    def revoke():
        lost = chance.choice(keys[1:])
        back = chance.choice([h["recorded_at"] for h, _ in store.state(case).events.values()])
        store.append(case, "open", "key.revoke", {"key": e.key_id(e.spki(lost.public_key())), "from": back, "reason": "lost"})

    def declassify():
        header, signature, body, salt = chance.choice(store.db.execute(
            "SELECT header, signature, body, salt FROM events WHERE body IS NOT NULL").fetchall())
        store.append(case, chance.choice(streams), "declassify", {"event": e.parse(header), "signature": e.parse(signature),
                     "salt": e.b64(salt), "body": e.parse(body), "ground": "consent"})

    def step_back():
        real = journal.now()
        monkeypatch.setattr(journal, "now", lambda: chance.choice(["2020-01-01T00:00:00.000Z", real]))

    steps = [put] * 8 + [retract, revoke, declassify, declassify, step_back, lambda: store.point(),
                         lambda: store.receive(case, {"name": "file"}, path=tmp_path / "file", stream=chance.choice(streams)),
                         lambda: store.number(case, standing()[0], f"{chance.choice('PRCETXKFUV')}{chance.randint(1, 30)}"),
                         lambda: holds.append(store.append(case, chance.choice(streams), "hold.set", {"ground": "a dispute"})),
                         lambda: store.release(case, holds.pop(), "settled"),
                         lambda: store.explain(case, standing()[1]["event"], "a slip"), lambda: store.erase(case, [standing()[0]], "the NDA"),
                         lambda: store.export(case, "client", tmp_path / f"{chance.random()}.jsonl", at=chance.choice([None, 0, 1]))]
    for n in range(120):
        try:
            chance.choice(steps)()
        except (RuleError, IndexError):
            refused += 1
        if n % 6 == 0:
            store.close()
            store = journal.Store(tmp_path / "store")
            store.state(case)
    store.export(case, "team", tmp_path / "team.jsonl")
    both(tmp_path / "team.jsonl")
    for path in tmp_path.glob("0.*.jsonl"):
        both(path)
        assert journal.verify(tmp_path / "team.jsonl", earlier=path)[2] == [], path
    assert refused < 90


def test_a_signature_is_written_with_its_low_s():
    key = e.new_key()
    for n in range(64):
        digest = e.name(e.h("test", str(n).encode()))
        sig = e.unb64(e.sign(key, digest)["sig"])
        assert int.from_bytes(sig[32:], "big") <= e.P256_ORDER // 2
        assert e.signed(key.public_key(), digest, e.sign(key, digest))


# Time-stamps asked for over HTTP, and journals cut behind the program.

class Authority:
    """A throwaway time-stamping authority that answers over HTTP, as RFC 3161 section 3.4 says."""

    def __init__(self, folder):
        import http.server
        import threading
        self.folder, self.kind, self.stale = folder, "application/timestamp-reply", False
        folder.mkdir()
        (folder / "tsa.cnf").write_text(
            "[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=tabla test TSA over HTTP\n"
            "[ext]\nbasicConstraints=critical,CA:false\nextendedKeyUsage=critical,timeStamping\nkeyUsage=critical,digitalSignature\n"
            "[tsa]\ndefault_tsa=t\n[t]\nserial=./serial\nsigner_cert=./tsa.crt\nsigner_key=./tsa.key\nsigner_digest=sha256\n"
            "default_policy=1.2.3.4.1\ndigests=sha256\nordering=no\ntsa_name=no\ness_cert_id_chain=no\ness_cert_id_alg=sha256\n")
        (folder / "serial").write_text("01\n")
        made = subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "tsa.key", "-out", "tsa.crt",
                               "-days", "2", "-config", "tsa.cnf", "-extensions", "ext"], cwd=folder, capture_output=True)
        if shutil.which("openssl") is None or made.returncode:
            pytest.skip("openssl cannot act as a test time-stamping authority here")
        self.ca = folder / "tsa.crt"
        outer = self

        class Answer(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                query = self.rfile.read(int(self.headers["Content-Length"]))
                if not (outer.stale and (folder / "r.tsr").exists()):
                    (folder / "q.tsq").write_bytes(query)
                    subprocess.run(["openssl", "ts", "-reply", "-queryfile", "q.tsq", "-config", "tsa.cnf", "-section", "t",
                                    "-out", "r.tsr"], cwd=folder, capture_output=True, check=True)
                body = (folder / "r.tsr").read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", outer.kind)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.server = http.server.HTTPServer(("127.0.0.1", 0), Answer)
        self.url = f"http://127.0.0.1:{self.server.server_port}/"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


@pytest.fixture
def authority(tmp_path):
    a = Authority(tmp_path / "authority")
    yield a
    a.server.shutdown()


def test_a_point_is_stamped_by_asking_the_authority(store, case, authority, tmp_path):
    store.put(case, "request", {"area": "Code"}, record=rid(5))
    point = store.point()
    store.stamp_from(point["seq"], authority.url, authority.ca)
    store.export(case, "client", tmp_path / "1.jsonl", at=point["seq"])
    errors, notes = journal.verify(tmp_path / "1.jsonl", authority.ca)[2:]
    assert not errors and any("everything here existed by" in n for n in notes)


def test_an_export_goes_out_under_a_new_stamped_point(store, case, authority, tmp_path):
    store.put(case, "request", {"area": "Code"}, record=rid(5))
    store.export(case, "client", tmp_path / "1.jsonl", tsa=authority.url, ca=authority.ca)
    errors, notes = journal.verify(tmp_path / "1.jsonl", authority.ca)[2:]
    assert not errors and any("everything here existed by" in n for n in notes)


def test_an_authority_that_answers_something_else_stamps_nothing(store, case, authority, tmp_path):
    authority.kind = "text/html"
    store.put(case, "request", {"area": "Code"}, record=rid(5))
    points = store.db.execute("SELECT count(*) FROM points").fetchone()[0]
    with pytest.raises(RuleError, match="nothing is given, and no point is kept: .* not a time-stamp reply"):
        store.export(case, "client", tmp_path / "1.jsonl", tsa=authority.url, ca=authority.ca)
    assert not (tmp_path / "1.jsonl").exists()
    assert store.db.execute("SELECT count(*) FROM points").fetchone()[0] == points
    point = store.point()
    with pytest.raises(RuleError, match="is made and is not stamped"):
        store.stamp_from(point["seq"], authority.url, authority.ca)
    with pytest.raises(RuleError, match="http or https"):
        store.stamp_from(point["seq"], "file:///etc/passwd", authority.ca)


def test_a_journal_cut_behind_the_program_is_found(tmp_path):
    store = journal.Store(tmp_path / "store")
    case = store.open_case("A small deal", {"name": "Examiner", "kind": "person"}, sample=True)[0]
    store.put(case, "request", {"area": "Code"}, record=rid(5))
    store.point()
    store.close()
    db = sqlite3.connect(tmp_path / "store" / "journal.sqlite")
    db.execute("DROP TRIGGER events_stay")
    db.execute("DELETE FROM events WHERE seq = (SELECT max(seq) FROM events WHERE stream = 'conf') AND stream = 'conf'")
    db.commit()
    db.close()
    again = journal.Store(tmp_path / "store")
    assert any("fewer than" in line for line in again.held())
    with pytest.raises(RuleError, match="not what the last point holds"):
        again.export(case, "team", tmp_path / "1.jsonl")
    assert journal.main(["check", str(tmp_path / "store")]) == 1


def test_an_export_that_would_not_verify_is_not_given(store, case, tmp_path, monkeypatch):
    store.put(case, "request", {"area": "Code"}, record=rid(5))
    monkeypatch.setattr(journal, "verify", lambda path, ca=None, earlier=None: (None, None, ["made up for the test"], []))
    before = len(store.state(case).events)
    with pytest.raises(RuleError, match="does not verify, and is not given"):
        store.export(case, "client", tmp_path / "1.jsonl")
    monkeypatch.undo()
    assert not (tmp_path / "1.jsonl").exists() and len(store.state(case).events) == before


def test_an_answer_to_another_query_is_not_taken(store, case, authority, tmp_path):
    store.put(case, "request", {"area": "Code"}, record=rid(5))
    first = store.point()
    store.stamp_from(first["seq"], authority.url, authority.ca)
    authority.stale = True
    store.put(case, "request", {"area": "Code review"}, record=rid(5))
    second = store.point()
    with pytest.raises(RuleError, match="nonce of the query"):
        store.stamp_from(second["seq"], authority.url, authority.ca)


def test_no_point_is_made_over_a_journal_cut_behind_the_program(tmp_path):
    store = journal.Store(tmp_path / "store")
    case = store.open_case("A small deal", {"name": "Examiner", "kind": "person"}, sample=True)[0]
    store.put(case, "request", {"area": "Code"}, record=rid(5))
    store.point()
    store.put(case, "request", {"area": "Data"}, record=rid(6))
    store.point()
    store.close()
    db = sqlite3.connect(tmp_path / "store" / "journal.sqlite")
    db.execute("DROP TRIGGER points_stay")
    db.execute("DELETE FROM heads WHERE point = 0")
    db.execute("DELETE FROM points WHERE seq = 0")
    db.commit()
    db.close()
    again = journal.Store(tmp_path / "store")
    assert any("points were removed" in line for line in again.held())
    with pytest.raises(RuleError, match="no point is made"):
        again.point()


def test_privileged_and_without_prejudice_go_out_only_by_decision(store, case, tmp_path):
    store.put(case, "request", {"area": "Code"}, record=rid(5))
    store.put(case, "input", {"name": "advice on the indemnity", "data": {}}, record=rid(6), stream="lpp-advice")
    with pytest.raises(RuleError, match="lpp-advice: privileged or without prejudice"):
        store.export(case, "client", tmp_path / "1.jsonl")
    with pytest.raises(RuleError, match="privileged or without prejudice"):
        store.export(case, "client", tmp_path / "1.jsonl", opened={"lpp-advice": " "})
    given = store.export(case, "client", tmp_path / "1.jsonl", opened={"lpp-advice": "the client's own advice, at its request"})
    assert "lpp-advice" in given
    assert "lpp-advice" in store.export(case, "team", tmp_path / "2.jsonl")
    both(tmp_path / "1.jsonl")


def test_a_seal_in_its_high_s_form_is_said(store, case, tmp_path):
    store.put(case, "request", {"area": "Code"}, record=rid(5))
    store.export(case, "client", tmp_path / "1.jsonl")
    lines = (tmp_path / "1.jsonl").read_bytes().split(b"\n")[:-1]
    seal = json.loads(lines[-1])
    sig = e.unb64(seal["seal"]["sig"])
    s = int.from_bytes(sig[32:], "big")
    seal["seal"]["sig"] = e.b64(sig[:32] + (e.P256_ORDER - s).to_bytes(32, "big"))
    (tmp_path / "2.jsonl").write_bytes(b"\n".join(lines[:-1] + [e.canonical(seal)]) + b"\n")
    errors, notes = journal.verify(tmp_path / "2.jsonl")[2:]
    assert not errors and any("high-S form" in n for n in notes)
    if shutil.which("node"):
        out = subprocess.run(["node", str(ROOT / "verify" / "verify.mjs"), str(tmp_path / "2.jsonl")], capture_output=True, text=True).stdout
        assert "0 wrong" in out and "high-S form" in out


def test_an_openssl_that_cannot_check_as_at_a_time_is_refused(store, case, authority, tmp_path, monkeypatch):
    store.put(case, "request", {"area": "Code"}, record=rid(5))
    store.export(case, "client", tmp_path / "1.jsonl", tsa=authority.url, ca=authority.ca)
    shim = tmp_path / "bin"
    shim.mkdir()
    real = shutil.which("openssl")
    (shim / "openssl").write_text(f'#!/bin/sh\nfor a in "$@"; do [ "$a" = -attime ] && {{ echo "ts: Unknown option -attime" >&2; exit 1; }}; done\nexec {real} "$@"\n')
    (shim / "openssl").chmod(0o755)
    monkeypatch.setenv("PATH", f"{shim}:{__import__('os').environ['PATH']}")
    errors = journal.verify(tmp_path / "1.jsonl", authority.ca)[2]
    assert any("-attime" in line for line in errors)


def test_an_export_the_second_reader_refuses_is_not_given(store, case, tmp_path, monkeypatch):
    store.put(case, "request", {"area": "Code"}, record=rid(5))
    monkeypatch.setattr(journal, "_second_reader", lambda path: ["the second reader: made up for the test"])
    with pytest.raises(RuleError, match="the second reader: made up"):
        store.export(case, "client", tmp_path / "1.jsonl")
    monkeypatch.undo()
    assert journal._second_reader(tmp_path / "missing.jsonl") != [] if shutil.which("node") else True


def test_a_hold_is_set_and_released_from_the_command_line(tmp_path, capsys):
    store = journal.Store(tmp_path / "store")
    case = store.open_case("A small deal", {"name": "Examiner", "kind": "person"}, sample=True)[0]
    store.put(case, "request", {"area": "Code"}, record=rid(5))
    store.close()
    assert journal.main(["hold", str(tmp_path / "store"), "--ground", "a claim is in contemplation"]) == 0
    held = capsys.readouterr().out.split("(")[1].rstrip(")\n")
    again = journal.Store(tmp_path / "store")
    with pytest.raises(RuleError):
        again.erase(case, [rid(5)], "the NDA")
    again.close()
    assert journal.main(["release", str(tmp_path / "store"), held[7:19], "--ground", "settled"]) == 0
    journal.Store(tmp_path / "store").erase(case, [rid(5)], "the NDA")
