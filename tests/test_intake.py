"""Intake of a dispute: files in, hashes again, a person over a model's proposals, the seal."""

import hashlib
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import evidence as ev  # noqa: E402
import intake  # noqa: E402
import journal  # noqa: E402
import records  # noqa: E402

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl is not installed")


def run(case):
    """The check as a reader runs it: the trial authority's certificate is given from outside the case, as --ca asks."""
    command = [sys.executable, str(ROOT / "tools" / "check.py"), str(case)]
    if (case / "authority.crt").exists():
        trusted = case.parent / "trusted-authority.crt"
        shutil.copyfile(case / "authority.crt", trusted)
        command += ["--ca", str(trusted)]
    result = subprocess.run(command, capture_output=True, text=True)
    return result.returncode, result.stdout


def put(case, name, value):
    (case / f"{name}.yaml").write_text(yaml.safe_dump(value, allow_unicode=True, sort_keys=False), encoding="utf-8")


def carrier(cid, path, **more):
    return {"id": cid, "name": path.name, "kind": "file", "media_type": "text/plain", "origin": "original", "access": "confidential",
            "held_by": "P1", "obtain": "from the claimant's counsel", "file": str(path),
            "obtained": {"from": "P2", "via": "e-mail", "at": "2026-12-01", "by": "P1", "before_intake": "saved from the mailbox"}, **more}


@pytest.fixture
def case(tmp_path):
    """Two letters taken in and sealed, and two claims with what a model proposes for them."""
    folder = tmp_path / "case"
    folder.mkdir()
    letter, reply = tmp_path / "letter.txt", tmp_path / "reply.txt"
    letter.write_text("Dear Sir,\nthe second tranche is held back\nuntil the audit – “as agreed in clause 7”.\n", encoding="utf-8")
    reply.write_text("The tranche was due on 3 March.\n", encoding="utf-8")
    put(folder, "case", {"id": "trial", "title": "An invented dispute", "profile": "dispute", "sample": False, "public": False,
                         "examiner": "P1", "issues": {"A": "Was the tranche due before the audit"},
                         "timestamp": {"manifest": "manifest-sha256.txt", "token": "manifest.tsr"}})
    put(folder, "evidence", {
        "requests": [],
        "actors": [{"id": "P1", "name": "Examiner", "kind": "person"},
                   {"id": "P2", "name": "Respondent", "kind": "company", "side": "respondent"},
                   {"id": "P3", "name": "A model", "kind": "model"},
                   {"id": "P4", "name": "Claimant", "kind": "company", "side": "claimant"}],
        "carriers": [],
        "sources": [{"id": "E1", "name": "Letter", "method": "examine", "origin": "respondent", "printed_as": [], "as_of": "2026-12-01", "carried_by": ["C1"]},
                    {"id": "E2", "name": "Reply", "method": "examine", "origin": "claimant", "printed_as": [], "as_of": "2026-12-01", "carried_by": ["C2"]}]})
    sha = hashlib.sha256(letter.read_bytes()).hexdigest()
    intake.take(folder, [carrier("C1", letter, expect=sha), carrier("C2", reply, access="privileged")], "P1")
    put(folder, "acts", [{"id": "T1", "kind": "wrote", "performer": "P4", "at": "2026-12-01", "status": "established", "recorded_in": "C2"}])
    put(folder, "excerpts", [{"id": "X1", "carrier": "C1", "source": "E1", "at": {"quote": "the second tranche is held back"}, "text": "the second tranche is held back until the audit - \"as agreed in clause 7\"."},
                             {"id": "X2", "carrier": "C2", "source": "E2", "at": {"quote": "The tranche was due on 3 March."}, "text": "The tranche was due on 3 March."}])
    claim = {"kind": "state", "act": "T1", "excerpt": "X2", "findings": []}
    put(folder, "claims", [
        {"id": "K1", "text": "The seller held back the second tranche", **claim, "known_as": "R-1",
         "dispute": {"material": "yes", "contested_by": [], "favours": "neutral", "issues": ["A"]}},
        {"id": "K2", "text": "The tranche was due on 3 March", **claim, "known_as": "R-2",
         "dispute": {"material": "yes", "contested_by": ["P2"], "favours": "claimant", "issues": ["A"], "assessed_by": "P1"}}])
    assert intake.rehash(folder, "P1") == []
    offer = {"polarity": "supports", "by": "P3", "at": intake.now(), "disposition": "assurance-needed"}
    put(folder, "uses", [{"id": "U1", "excerpt": "X1", "target": "K1", "shows": "the letter says it is held back", **offer},
                         {"id": "U2", "excerpt": "X2", "target": "K2", "shows": "the claimant says so", **offer}])
    intake.seal(folder)
    return folder


def test_what_a_model_proposes_passes_and_counts_for_nothing(case):
    code, out = run(case)
    assert code == 0, out
    assert "2 uses are proposed by a model and count for nothing until a person takes them over: U1, U2" in out
    assert "K1 (R-1) is material and has nothing that counts: it waits for a person" in out
    assert "K2 (R-2) rests only on privileged carriers (C2): not for an open paper" in out, "seen before the decision"
    assert "made for a trial: it says nothing about when" in out


def test_a_trial_stamp_is_named_without_its_flag(case):
    settings = yaml.safe_load((case / "case.yaml").read_text(encoding="utf-8"))
    del settings["timestamp"]["test"]
    put(case, "case", settings)
    assert "made for a trial: it says nothing about when" in run(case)[1], "the authority's own name gives it away"


def test_only_the_trial_authority_is_taken_for_one(tmp_path):
    """A certificate of any other name, or no certificate at all, is not a trial."""
    for name, trial in ((ev.TRIAL_AUTHORITY, True), ("Some Time-Stamping Authority", False)):
        made = tmp_path / f"{trial}.crt"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(tmp_path / "k.pem"), "-out", str(made),
                        "-days", "1", "-subj", f"/CN={name}"], check=True, capture_output=True)
        assert ev._trial(str(made)) is trial, name
    assert ev._trial(None) is False and ev._trial(str(tmp_path / "none.crt")) is False and ev._trial(str(tmp_path / "k.pem")) is False


def test_a_proposal_that_claims_to_count_fails(case):
    uses = yaml.safe_load((case / "uses.yaml").read_text(encoding="utf-8"))
    uses[0]["disposition"] = "pass"
    put(case, "uses", uses)
    code, out = run(case)
    assert code == 1 and "INVALID  H7 U1 is recorded by a model" in out


def test_a_person_takes_a_proposal_over(case):
    intake.confirm(case, ["U1", "U2"], "P1", "pass")
    code, out = run(case)
    assert code == 0, out
    use = yaml.safe_load((case / "uses.yaml").read_text(encoding="utf-8"))[0]
    assert (use["by"], use["drafted_by"], use["disposition"]) == ("P1", "P3", "pass")
    assert "K2 (R-2) rests only on privileged carriers (C2): not for an open paper" in out
    assert "K2 (R-2) rests only on what the claimant, who makes it, has said" in out
    assert "K1 (R-1) rests" not in out and "count for nothing" not in out
    with pytest.raises(intake.Refused, match="already taken over"):
        intake.confirm(case, ["U1"], "P1", "pass")


def test_a_part_that_only_a_privileged_carrier_shows_is_named(case):
    uses = yaml.safe_load((case / "uses.yaml").read_text(encoding="utf-8"))
    uses[0]["scope"] = "the letter"
    uses[1].update(target="K1", scope="the day")
    put(case, "uses", uses)
    out = run(case)[1]
    assert "K1 (R-1) rests for one part (the day) only on privileged carriers (C2): that part is not for an open paper" in out
    assert "(the letter)" not in out


def test_a_model_takes_nothing_over(case):
    with pytest.raises(intake.Refused, match="not a person"):
        intake.confirm(case, ["U1"], "P3", "pass")


def test_nothing_is_confirmed_on_a_changed_file(case):
    path = case / "data" / "C1.txt"
    path.chmod(0o600)
    path.write_text("another letter\n")
    with pytest.raises(intake.Refused, match="C1: the file is not the one taken in"):
        intake.confirm(case, ["U1"], "P1", "pass")
    assert yaml.safe_load((case / "uses.yaml").read_text(encoding="utf-8"))[0]["by"] == "P3"
    code, out = run(case)
    assert code == 1 and "the fixity check of C1 failed" in out
    with pytest.raises(intake.Refused, match="nothing is sealed"):
        intake.seal(case)


def test_the_same_bytes_and_other_bytes_are_refused(case, tmp_path):
    again = tmp_path / "again.txt"
    shutil.copyfile(tmp_path / "letter.txt", again)
    with pytest.raises(intake.Refused, match="already in the case as C1, byte for byte"):
        intake.take(case, [carrier("C3", again)], "P1")
    with pytest.raises(intake.Refused, match="when it was hashed before"):
        again.write_text("other\n")
        intake.take(case, [carrier("C3", again, expect="0" * 64)], "P1")
    assert sorted(p.name for p in (case / "data").iterdir()) == ["C1.txt", "C2.txt"]


def test_quotations_are_looked_up(case):
    assert intake.quotes(case) == {"X1": "found", "X2": "found"}
    excerpts = yaml.safe_load((case / "excerpts.yaml").read_text(encoding="utf-8"))
    excerpts[0]["text"] = "the second tranche is held back […] “as agreed in clause 7”"
    excerpts[1]["text"] = "The tranche was due on 4 March."
    put(case, "excerpts", excerpts)
    assert intake.quotes(case) == {"X1": "found", "X2": "missing"}
    excerpts[0]["text"] = "thesecond tranche is held back"
    put(case, "excerpts", excerpts)
    assert intake.quotes(case)["X1"] == "found"


def test_an_issue_must_exist(case):
    claims = yaml.safe_load((case / "claims.yaml").read_text(encoding="utf-8"))
    claims[0]["dispute"]["issues"] = ["B"]
    put(case, "claims", claims)
    code, out = run(case)
    assert code == 1 and "K1 dispute: issue B does not exist" in out


def test_two_claims_on_the_same_words_are_named(case):
    uses = yaml.safe_load((case / "uses.yaml").read_text(encoding="utf-8"))
    uses.append({**uses[0], "id": "U3", "target": "K2"})
    put(case, "uses", [uses[0], uses[2]])
    assert "K1 (R-1), K2 (R-2) stand on the same words of the same carriers" in run(case)[1]


def test_the_same_words_in_two_carriers_are_named(case):
    words = "The same long sentence of a letter that two claims of the register both go by."
    excerpts = yaml.safe_load((case / "excerpts.yaml").read_text(encoding="utf-8"))
    for excerpt in excerpts:
        excerpt["text"] = words
    put(case, "excerpts", excerpts)
    out = run(case)[1]
    assert "K1 (R-1), K2 (R-2) rest on the same words in different carriers (C1, C2): one event may be counted twice" in out


@pytest.mark.skipif(sys.platform == "win32", reason="a store needs a POSIX system")
def test_the_assessment_survives_the_journal(case, tmp_path):
    store = journal.Store(tmp_path / "store")
    records.write(store.state(records.read(store, case)), tmp_path / "back", store)
    back = yaml.safe_load((tmp_path / "back" / "claims.yaml").read_text(encoding="utf-8"))
    assert back == yaml.safe_load((case / "claims.yaml").read_text(encoding="utf-8"))
