"""Each hard check fails on a record broken for it, and a small dispute case passes the stricter set.

    python -m pytest tests
"""

import hashlib
import shutil
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
CHECK = ROOT / "tools" / "check.py"
BLETCHLEY = ROOT / "deals" / "bletchley"


def run(case, *options):
    result = subprocess.run([sys.executable, str(CHECK), str(case), *options], capture_output=True, text=True)
    return result.returncode, result.stdout


def edit(case, name, change):
    path = case / f"{name}.yaml"
    records = yaml.safe_load(path.read_text(encoding="utf-8"))
    change(records)
    path.write_text(yaml.safe_dump(records, allow_unicode=True, sort_keys=False), encoding="utf-8")


def find(records, rid):
    return next(r for r in records if r["id"] == rid)


@pytest.fixture
def deal(tmp_path):
    case = tmp_path / "bletchley"
    shutil.copytree(BLETCHLEY, case)
    return case


def test_bletchley_passes():
    code, out = run(BLETCHLEY)
    assert code == 0, out
    assert "0 differ, 0 hard checks fail" in out


def test_whole_carrier_only_when_the_use_is_about_it(deal):
    edit(deal, "excerpts", lambda r: find(r, "X15").update(at={"whole": True}))
    code, out = run(deal)
    assert code == 1 and "INVALID  H1 U9" in out


def test_files_need_hashes_outside_a_sample(deal):
    edit(deal, "case", lambda r: r.update(sample=False))
    code, out = run(deal)
    assert code == 1 and "INVALID  H3 C6 Data room, 142 documents has no sha256" in out


def test_nothing_after_the_conclusions(deal):
    edit(deal, "case", lambda r: r.update(concluded_at="2026-11-05"))
    code, out = run(deal)
    assert code == 1 and "INVALID  H5 U6 is dated 2026-11-06T12:00+01:00, after the conclusions" in out
    assert "INVALID  H5 U3" not in out


def test_rivals_come_before_the_probe(deal):
    edit(deal, "acts", lambda r: find(r, "T7").update(rivals_declared_at="2026-11-06T13:00+01:00"))
    code, out = run(deal)
    assert code == 1 and "INVALID  H5 T7: the rivals were declared" in out


def test_without_a_zone_dates_a_day_apart_do_not_conflict(deal):
    edit(deal, "case", lambda r: r.pop("zone"))
    edit(deal, "uses", lambda r: find(r, "U3").update(at="2026-11-01"))
    code, out = run(deal)
    assert code == 0, out


def test_a_use_is_not_older_than_its_carrier(deal):
    edit(deal, "uses", lambda r: find(r, "U3").update(at="2026-11-01"))
    code, out = run(deal)
    assert code == 1 and "INVALID  H5 U3 is dated 2026-11-01, before C6 was obtained" in out


def test_a_claim_use_needs_a_disposition(deal):
    edit(deal, "uses", lambda r: find(r, "U6").pop("disposition"))
    code, out = run(deal)
    assert code == 1 and "INVALID  H2 U6 supports or refutes a claim and has no disposition" in out


def test_only_pass_and_degrade_count_towards_a_verdict(deal):
    def hold(records):
        for uid in ("U6", "U7", "U8"):
            find(records, uid)["disposition"] = "evidence-needed"
    edit(deal, "uses", hold)
    code, out = run(deal)
    assert code == 1 and "DIFFERS  claim K4 verdict: rebuilt not_checked, memo states refuted, narrowed" in out


def test_a_degraded_use_names_the_narrower_claim_it_carries(deal):
    """FPF A.10: degrade supports only a named narrower use."""
    edit(deal, "uses", lambda r: find(r, "U6").pop("narrows"))
    code, out = run(deal)
    assert code == 1 and "INVALID  H2 U6 is degraded and does not name the narrower claim it carries (narrows)" in out


def test_a_verdict_on_degraded_uses_only_holds_for_the_narrower_claim(deal):
    edit(deal, "claims", lambda r: find(r, "K4").pop("narrowed"))
    assert "DIFFERS  claim K4 verdict: rebuilt refuted, narrowed, memo states refuted" in run(deal)[1]


def test_a_use_that_passed_carries_the_claim_as_stated(deal):
    """K2 is refuted by a use that passed beside two degraded ones; K4 becomes so when one of its uses passes."""
    edit(deal, "claims", lambda r: find(r, "K2").update(narrowed="for the test"))
    assert "DIFFERS  claim K2 verdict: rebuilt refuted, memo states refuted, narrowed" in run(deal)[1]
    edit(deal, "claims", lambda r: find(r, "K2").pop("narrowed"))
    edit(deal, "uses", lambda r: find(r, "U8").update(disposition="pass", rival="for the test"))
    assert "DIFFERS  claim K4 verdict: rebuilt refuted, memo states refuted, narrowed" in run(deal)[1]


def test_a_confirmation_needs_a_pass_in_every_scope(deal):
    """K5 is confirmed by two uses that passed. A degraded support of another part of it narrows it."""
    edit(deal, "uses", lambda r: r.append({"id": "U99", "excerpt": "X16", "target": "K5", "polarity": "supports",
                                           "scope": "every hour of a public holiday", "by": "P9", "at": "2026-11-07",
                                           "disposition": "degrade", "shows": "for the test",
                                           "narrows": "on the holidays in the sample the chatbot replied"}))
    assert "DIFFERS  claim K5 verdict: rebuilt confirmed, narrowed, memo states confirmed" in run(deal)[1]


def test_without_a_verdict_the_reason_is_told(deal):
    """Nobody could say what would refute it; it was not handed over; or it was not looked at yet."""
    def claim(**change):
        def apply(records):
            find(records, "K6").pop("not_testable", None)
            find(records, "K6").update(change)
        edit(deal, "claims", apply)
        return run(deal)[1]
    assert "claim K6 verdict" not in run(deal)[1]
    assert "DIFFERS  claim K6 verdict: rebuilt not_checked, memo states not_testable" in claim(refuted_if="No control is named")
    assert "claim K6 verdict" not in claim(verdict="access_refused", awaits=["R3"])
    assert "DIFFERS  claim K6 verdict: rebuilt not_checked, memo states access_refused" in claim(awaits=["R4"])
    assert "K6 awaits: request R99 does not exist" in claim(awaits=["R99"])
    claim(not_testable="It names no control", awaits=[])
    assert run(deal)[0] == 1, "a claim either says what would refute it or says why nobody can"


def test_the_screening_claim_rests_on_a_system_record(deal):
    """Two documents would read the same if a model did run. The list of services that call one would not."""
    uses = yaml.safe_load((deal / "uses.yaml").read_text(encoding="utf-8"))
    assert "X7" in {u["excerpt"] for u in uses if u["target"] == "K2" and u["polarity"] == "refutes"}


def test_supports_and_refutes_in_one_scope_give_no_verdict(deal):
    edit(deal, "uses", lambda r: r.append({"id": "U99", "excerpt": "X15", "target": "K4", "polarity": "supports",
                                           "by": "P9", "at": "2026-11-07", "disposition": "pass",
                                           "shows": "for the test", "rival": "for the test"}))
    code, out = run(deal)
    assert "DIFFERS  claim K4 verdict: rebuilt inconclusive" in out


def test_a_model_summary_is_not_evidence(deal):
    edit(deal, "evidence", lambda r: (r["actors"].append({"id": "P8", "name": "Summariser", "kind": "model"}),
                                      find(r["carriers"], "C25").update(made_by="P8")))
    code, out = run(deal)
    assert code == 1 and "INVALID  H7 U4 refutes K3 with an excerpt of C25, which a model wrote" in out


def test_a_closed_file_stays_out_of_a_public_case(deal):
    (deal / "data").mkdir()
    (deal / "data" / "support.csv").write_text("x\n")
    edit(deal, "evidence", lambda r: find(r["carriers"], "C24").update(path="support.csv"))
    code, out = run(deal)
    assert code == 1 and "INVALID  H8 C24 is personal and its file is kept in a public case" in out


def test_absence_says_why_there_would_be_a_trace(deal):
    edit(deal, "uses", lambda r: find(r, "U8").pop("absence"))
    code, out = run(deal)
    assert code == 1 and "INVALID  H9 U8 rests on a search that found nothing" in out


def test_an_excerpt_sits_in_a_carrier_of_its_source(deal):
    edit(deal, "excerpts", lambda r: find(r, "X12").update(carrier="C2"))
    code, out = run(deal)
    assert code == 1 and "INVALID  X12: E1 is not carried by C2" in out


def test_a_dispute_is_never_a_sample(deal):
    edit(deal, "case", lambda r: r.update(profile="dispute"))
    code, out = run(deal)
    assert code == 1 and "the records do not fit the schema" in out


# A dispute: two files, a custody chain, a BagIt manifest and an RFC 3161 token from a test authority.

def sha(data):
    return hashlib.sha256(data).hexdigest()


def tsa(folder, manifest):
    """Stamp the manifest with a throwaway time-stamping authority; None when openssl cannot."""
    config = folder / "tsa.cnf"
    config.write_text(
        "[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=tabla test TSA\n"
        "[ext]\nbasicConstraints=critical,CA:false\nextendedKeyUsage=critical,timeStamping\n"
        "keyUsage=critical,digitalSignature\n"
        "[tsa]\ndefault_tsa=t\n[t]\nserial=./serial\nsigner_cert=./tsa.crt\nsigner_key=./tsa.key\n"
        "signer_digest=sha256\ndefault_policy=1.2.3.4.1\ndigests=sha256\nordering=no\ntsa_name=no\n"
        "ess_cert_id_chain=no\ness_cert_id_alg=sha256\n")
    (folder / "serial").write_text("01\n")
    steps = [
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "tsa.key", "-out", "tsa.crt",
         "-days", "2", "-config", "tsa.cnf", "-extensions", "ext"],
        ["openssl", "ts", "-query", "-data", manifest.name, "-sha256", "-cert", "-out", "q.tsq"],
        ["openssl", "ts", "-reply", "-queryfile", "q.tsq", "-config", "tsa.cnf", "-section", "t", "-out", "manifest.tsr"],
    ]
    for step in steps:
        if shutil.which("openssl") is None or subprocess.run(step, cwd=folder, capture_output=True).returncode:
            return None
    for name in ("tsa.cnf", "serial", "tsa.key", "q.tsq"):
        (folder / name).unlink()
    return folder / "manifest.tsr"


def trusted(case):
    """The option that names the test authority's certificate, kept outside the case."""
    return "--ca", str(case.parent / "authority.pem")


@pytest.fixture
def dispute(tmp_path):
    case = tmp_path / "case"
    (case / "data").mkdir(parents=True)
    letter, note = b"Dear Sir,\nThe meeting is on Monday.\n", b"Notes of the call.\n"
    (case / "data" / "letter.eml").write_bytes(letter)
    (case / "data" / "notes.md").write_bytes(note)
    manifest = case / "manifest-sha256.txt"
    manifest.write_text(f"{sha(letter)}  data/letter.eml\n{sha(note)}  data/notes.md\n")
    if tsa(case, manifest) is None:
        pytest.skip("openssl cannot act as a test time-stamping authority here")
    (case / "tsa.crt").rename(tmp_path / "authority.pem")  # the reader's own, outside the case
    case_record = {"id": "test", "title": "A test dispute", "profile": "dispute", "sample": False, "public": False,
                   "examiner": "P1", "concluded_at": (datetime.now(timezone.utc) + timedelta(days=1)).date().isoformat(),
                   "timestamp": {"manifest": "manifest-sha256.txt", "token": "manifest.tsr"}}
    evidence = {
        "requests": [],
        "actors": [{"id": "P1", "name": "Examiner", "kind": "person"},
                   {"id": "P2", "name": "Respondent", "kind": "company", "side": "respondent"}],
        "carriers": [
            {"id": "C1", "name": "Letter", "kind": "file", "media_type": "message/rfc822", "sha256": sha(letter),
             "path": "letter.eml", "origin": "original", "access": "privileged", "held_by": "P1",
             "obtain": "from the claimant's counsel",
             "obtained": {"from": "P2", "via": "e-mail", "at": "2026-12-01T10:00Z", "by": "P1",
                          "before_intake": "received by e-mail and exported from the mailbox as .eml"}},
            {"id": "C2", "name": "Call notes", "kind": "record", "media_type": "text/markdown", "sha256": sha(note),
             "path": "notes.md", "origin": "derived", "derived_from": {"act": "T1"}, "made_by": "P1",
             "access": "privileged", "held_by": "P1", "obtain": "from the claimant's counsel",
             "obtained": {"from": "P1", "via": "written after the call", "at": "2026-12-02T18:00Z", "by": "P1",
                          "before_intake": "written by the examiner after the call"}},
        ],
        "sources": [
            {"id": "E1", "name": "Letter of 1 December", "method": "examine", "origin": "respondent", "printed_as": [],
             "as_of": "2026-12-01", "carried_by": ["C1"]},
            {"id": "E2", "name": "Call of 2 December", "method": "interview", "origin": "respondent", "printed_as": [],
             "as_of": "2026-12-02", "carried_by": ["C2"]},
        ],
        "events": [
            {"id": "V1", "carrier": "C1", "type": "ingestion", "at": "2026-12-01T11:00Z", "by": "P1",
             "outcome": "success", "sha256": sha(letter), "tool": "shasum 6.02"},
            {"id": "V2", "carrier": "C2", "type": "ingestion", "at": "2026-12-02T18:05Z", "by": "P1",
             "outcome": "success", "sha256": sha(note), "tool": "shasum 6.02"},
            {"id": "V3", "carrier": "C1", "type": "fixity check", "at": "2026-12-10T09:00Z", "by": "P1",
             "outcome": "success", "sha256": sha(letter), "tool": "shasum 6.02"},
        ],
    }
    acts = [{"id": "T1", "kind": "said", "performer": "P2", "at": "2026-12-02T15:00Z", "status": "candidate",
             "recorded_in": "C2"}]
    excerpts = [{"id": "X1", "carrier": "C1", "source": "E1", "at": {"quote": "The meeting is on Monday."},
                 "text": "The meeting is on Monday."}]
    claims = [{"id": "K1", "text": "The meeting is on Monday", "kind": "state", "act": "T1", "excerpt": "X1",
               "findings": []}]
    uses = [{"id": "U1", "excerpt": "X1", "target": "K1", "polarity": "supports", "by": "P1",
             "at": "2026-12-10T10:00Z", "disposition": "pass", "shows": "the letter names Monday"}]
    for name, records in (("case", case_record), ("evidence", evidence), ("acts", acts), ("excerpts", excerpts),
                          ("claims", claims), ("uses", uses)):
        (case / f"{name}.yaml").write_text(yaml.safe_dump(records, sort_keys=False))
    return case


def test_dispute_passes(dispute):
    code, out = run(dispute, *trusted(dispute))
    assert code == 0, out


def test_dispute_detects_a_changed_file(dispute):
    (dispute / "data" / "letter.eml").write_text("Dear Sir,\nThe meeting is on Tuesday.\n")
    code, out = run(dispute, *trusted(dispute))
    assert code == 1 and "INVALID  H3 C1: letter.eml no longer hashes to its sha256" in out


def test_dispute_needs_a_hash_check_before_each_use(dispute):
    edit(dispute, "evidence", lambda r: r.update(events=[e for e in r["events"] if e["id"] != "V3"]))
    code, out = run(dispute, *trusted(dispute))
    assert code == 1 and "INVALID  D3 U1: C1 is not checked against its hash after intake and before the use" in out


def test_dispute_custody_starts_at_intake(dispute):
    edit(dispute, "evidence", lambda r: r.update(events=[e for e in r["events"] if e["carrier"] != "C1"]))
    code, out = run(dispute, *trusted(dispute))
    assert code == 1 and "INVALID  D2 C1: its events do not start with intake" in out


def test_dispute_custody_has_no_gaps(dispute):
    edit(dispute, "evidence", lambda r: find(r["events"], "V3").update(by="P2"))
    code, out = run(dispute, *trusted(dispute))
    assert code == 1 and "INVALID  D2 V3 on C1 is by P2, while P1 holds it" in out


def test_dispute_registers_every_file(dispute):
    (dispute / "data" / "stray.txt").write_text("stray\n")
    code, out = run(dispute, *trusted(dispute))
    assert code == 1 and "INVALID  D1 data/stray.txt is in the case and no carrier names it" in out


def test_dispute_token_covers_the_manifest(dispute):
    with open(dispute / "manifest-sha256.txt", "a") as manifest:
        manifest.write("0" * 64 + "  data/other.txt\n")
    code, out = run(dispute, *trusted(dispute))
    assert code == 1 and "INVALID  D4 the time-stamp token is not over this manifest" in out


def test_dispute_needs_an_authority_named_from_outside(dispute):
    code, out = run(dispute)
    assert code == 1 and "D4 the time-stamp token is not verified" in out


def test_dispute_refuses_a_certificate_kept_in_the_case(dispute):
    inside = dispute / "tsa.crt"
    inside.write_bytes((dispute.parent / "authority.pem").read_bytes())
    code, out = run(dispute, "--ca", str(inside))
    assert code == 1 and "lies in the case folder" in out


def test_dispute_refuses_a_stamp_from_another_authority(dispute, tmp_path):
    other = tmp_path / "elsewhere" / "other"
    other.mkdir(parents=True)
    (other / "m").write_text("another manifest\n")
    if tsa(other, other / "m") is None:
        pytest.skip("openssl cannot act as a test time-stamping authority here")
    code, out = run(dispute, "--ca", str(other / "tsa.crt"))
    assert code == 1 and "does not verify against that authority" in out


def test_dispute_stamp_must_come_before_the_conclusions(dispute):
    edit(dispute, "case", lambda r: r.update(concluded_at="2026-12-03"))
    code, out = run(dispute, *trusted(dispute))
    assert code == 1 and "after the conclusions" in out


def test_dispute_stays_out_of_a_repository_with_a_remote(dispute):
    subprocess.run(["git", "init", "-q", str(dispute)], check=True)
    subprocess.run(["git", "-C", str(dispute), "remote", "add", "origin", "https://example.invalid/x.git"], check=True)
    code, out = run(dispute, *trusted(dispute))
    assert code == 1 and "INVALID  D7 the case sits in a git repository with a remote (origin)" in out


@pytest.mark.parametrize("tool, good", [("shasum 6.02", True), ("git a1b2c3d", True), ("sha256sum v9.4", True),
                                        ("skopeo @sha256:" + "a" * 64, True), ("shasum", False), ("shasum 6", False),
                                        ("6.02", False), ("shasum version 2026", False)])
def test_dispute_a_tool_names_its_build(dispute, tool, good):
    edit(dispute, "evidence", lambda r: find(r["events"], "V3").update(tool=tool))
    code, out = run(dispute, *trusted(dispute))
    assert ("D5 V3 names no tool and version" in out) is not good


def test_dispute_a_date_without_a_zone_is_read_where_it_ends_first(dispute):
    yesterday = (datetime.now(timezone.utc) - timedelta(days=1)).date().isoformat()
    edit(dispute, "case", lambda r: r.update(concluded_at=yesterday))
    code, out = run(dispute, *trusted(dispute))
    assert code == 1 and "read in the earliest zone, since the case names none" in out
