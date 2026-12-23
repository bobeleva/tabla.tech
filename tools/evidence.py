"""Checks on the evidence records of a case, after docs/evidence-model.md.

Hard checks fail the run: without them a reference to evidence cannot be reopened or disputed. Soft
checks are notes: missing information leaves a question open and proves nothing by itself. A case runs
under one of two sets over the same records: deal, or dispute, which adds the rules a court asks of
exhibits.
"""

import hashlib
import re
import shutil
import subprocess
from calendar import monthrange
from datetime import datetime, timedelta, timezone
from pathlib import Path

import event as e

CLOSED = {"confidential", "privileged", "personal"}
VERSION = r"(?<![\w.])v?\d+(?:\.\d+)+(?:[-+][\w.]+)?(?![\w.])|\b[0-9a-f]{7,40}\b|sha256:[0-9a-f]{64}"
COUNTING = {"pass", "degrade"}
HASHED = {"file", "folder", "record"}
PARTIES = {"seller", "claimant", "respondent"}
SEARCH_RESULT = re.compile(r"^0 (matches|rows|results|hits)\b")
TIME = re.compile(r"^(\d{4})(?:-(\d{2})(?:-(\d{2})(?:T(\d{2}):(\d{2})(?::(\d{2}))?(Z|[+-]\d{2}:\d{2}))?)?)?$")

TRIAL_AUTHORITY = "tabla trial authority"  # the name intake.py gives the throwaway authorities it makes


def _trial(ca):
    """Whether the certificate given with --ca is one of the throwaway authorities intake.py makes for a trial."""
    if not ca:
        return False
    try:
        from cryptography import x509
        return any(f"CN={TRIAL_AUTHORITY}" in cert.subject.rfc4514_string()
                   for cert in x509.load_pem_x509_certificates(Path(ca).read_bytes()))
    except (ValueError, OSError):
        return False


# Times. A time is as precise as it is written; two times conflict only when one is wholly before the other.

def zone_of(text):
    offset = timedelta(0) if text == "Z" else timedelta(hours=int(text[1:3]), minutes=int(text[4:6]))
    return timezone(-offset if text.startswith("-") else offset)


ZONE = {"case": None}


def span(value):
    """The interval [start, end) a written time covers, in UTC. A date is read in the case's zone; when the
    case names none, it may be in any zone."""
    year, month, day, hour, minute, second, zone = TIME.match(value).groups()
    if hour is not None:
        tz = zone_of(zone)
        start = datetime(int(year), int(month), int(day), int(hour), int(minute), int(second or 0), tzinfo=tz)
        return start, start + timedelta(seconds=1 if second else 60)
    year = int(year)
    if day is not None:
        start = datetime(year, int(month), int(day))
        end = start + timedelta(days=1)
    elif month is not None:
        start = datetime(year, int(month), 1)
        end = start + timedelta(days=monthrange(year, int(month))[1])
    else:
        start, end = datetime(year, 1, 1), datetime(year + 1, 1, 1)
    if ZONE["case"]:
        tz = zone_of(ZONE["case"])
        return start.replace(tzinfo=tz), end.replace(tzinfo=tz)
    return start.replace(tzinfo=timezone.utc) - timedelta(hours=14), end.replace(tzinfo=timezone.utc) + timedelta(hours=12)


def _duration(delta):
    """A gap in words: days and hours, or hours and minutes."""
    hours, rest = divmod(int(delta.total_seconds()), 3600)
    if hours >= 48:
        return f"{hours // 24} days {hours % 24} h"
    return f"{hours} h {rest // 60} min"


def before(a, b):
    """a is wholly before b."""
    return span(a)[1] <= span(b)[0]


# Hashes.

def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def folder_manifest(path):
    """A BagIt-style manifest of a folder: one line per file, its sha256 and its path, sorted by path."""
    lines = [f"{sha256_file(p)}  {p.relative_to(path).as_posix()}" for p in sorted(path.rglob("*")) if p.is_file()]
    return "".join(line + "\n" for line in lines)


def sha256_of(path):
    path = Path(path)
    return hashlib.sha256(folder_manifest(path).encode()).hexdigest() if path.is_dir() else sha256_file(path)


# Records.

def by_id(records):
    return {r["id"]: r for r in records or []}


class Case:
    def __init__(self, folder, case, evidence, acts=(), excerpts=(), claims=(), uses=(), findings=(), ca=None):
        self.folder, self.case, self.ca = Path(folder), case, ca
        self.evidence = evidence
        self.actors = by_id(evidence["actors"])
        self.carriers = by_id(evidence["carriers"])
        self.sources = by_id(evidence["sources"])
        self.requests = by_id(evidence.get("requests"))
        self.events = list(evidence.get("events", []))
        self.acts, self.excerpts = by_id(acts), by_id(excerpts)
        self.claims, self.uses, self.findings = by_id(claims), by_id(uses), by_id(findings)
        self.dispute = case["profile"] == "dispute"
        ZONE["case"] = case.get("zone")

    def received(self, carrier_id):
        return self.carriers[carrier_id]["obtained"].get("at")

    def uses_of(self, target):
        return [u for u in self.uses.values() if u["target"] == target]

    def moves_price(self, target):
        """A use bears on the price when its target is a priced finding, or a claim of one."""
        finding_ids = self.claims[target]["findings"] if target in self.claims else [target]
        return any("price" in self.findings.get(f, {}).get("routes", []) for f in finding_ids)

    def path(self, carrier):
        return self.folder / "data" / carrier["path"] if "path" in carrier else None


def verdict(claim, uses, requests):
    """The verdict on a claim, from the uses aimed at it that may count (pass or degrade), or why it has none.

    Supports and refutes are first told apart by scope. A refuted scope makes the claim refuted, and a
    supported one confirmed. The other values say why there is no verdict: within one scope the evidence goes
    both ways (inconclusive); nobody could say what would refute the claim (not_testable); what it waits for
    was not handed over (access_refused); or nothing that counts has been found yet (not_checked).
    """
    scopes = {}
    for u in uses:
        if u["polarity"] in ("supports", "refutes") and u.get("disposition") in COUNTING:
            scopes.setdefault(u.get("scope", ""), set()).add(u["polarity"])
    if any(len(polarities) == 2 for polarities in scopes.values()):
        return "inconclusive"
    if any("refutes" in polarities for polarities in scopes.values()):
        return "refuted"
    if scopes:
        return "confirmed"
    if "not_testable" in claim:
        return "not_testable"
    if any(requests[r].get("not_received") for r in claim.get("awaits", [])):
        return "access_refused"
    return "not_checked"


def narrowed(claim, uses, requests):
    """The degraded uses a verdict rests on, where no use that passed carries it; empty when one does, or when
    there is no verdict. Such a verdict holds only for the narrower claim they name: in FPF A.10 a degraded use
    supports a named narrower use and no more, and degrade narrows the claim rather than adding a verdict
    (C.37). A refutation needs one refuted scope carried by a use that passed; a confirmation needs it in every
    scope."""
    value = verdict(claim, uses, requests)
    if value not in ("confirmed", "refuted"):
        return []
    polarity = "refutes" if value == "refuted" else "supports"
    scopes = {}
    for u in uses:
        if u["polarity"] == polarity and u.get("disposition") in COUNTING:
            scopes.setdefault(u.get("scope", ""), []).append(u)
    carried = [any(u["disposition"] == "pass" for u in group) for group in scopes.values()]
    if any(carried) if value == "refuted" else all(carried):
        return []
    return [u["id"] for group, held in zip(scopes.values(), carried) if not held for u in group
            if u["disposition"] == "degrade"]


def references(c):
    """Every id a record names must exist, and ids are unique within their kind."""
    errors = []
    kinds = {
        "actor": c.evidence["actors"], "carrier": c.evidence["carriers"], "source": c.evidence["sources"],
        "request": c.evidence.get("requests", []), "event": c.events, "act": list(c.acts.values()),
        "excerpt": list(c.excerpts.values()), "claim": list(c.claims.values()), "use": list(c.uses.values()),
    }
    for kind, records in kinds.items():
        seen = [r["id"] for r in records]
        errors += [f"{kind} {x} appears twice" for x in sorted({x for x in seen if seen.count(x) > 1})]

    def need(where, value, table, kind):
        if value is not None and value not in table:
            errors.append(f"{where}: {kind} {value} does not exist")

    need("case examiner", c.case["examiner"], c.actors, "actor")
    for cid, carrier in c.carriers.items():
        obtained = carrier["obtained"]
        need(f"{cid} obtained from", obtained["from"], c.actors, "actor")
        need(f"{cid} obtained by", obtained["by"], c.actors, "actor")
        for key in ("made_by", "held_by"):
            need(f"{cid} {key}", carrier.get(key), c.actors, "actor")
        need(f"{cid} part_of", carrier.get("part_of"), c.carriers, "carrier")
        seen = carrier.get("seen", {})
        for actor in [seen.get("held_by")] + seen.get("by", []) + seen.get("present", []):
            need(f"{cid} seen", actor, c.actors, "actor")
        derived = carrier.get("derived_from", {})
        need(f"{cid} derived_from", derived.get("carrier"), c.carriers, "carrier")
        need(f"{cid} derived_from", derived.get("act"), c.acts, "act")
        for key in ("exported_by", "by"):
            need(f"{cid} derived_from {key}", derived.get(key), c.actors, "actor")
        if derived.get("carrier") == cid:
            errors.append(f"{cid} is derived from itself")
    for sid, source in c.sources.items():
        need(f"{sid}", source.get("request"), c.requests, "request")
        for carrier in source["carried_by"]:
            need(f"{sid} carried_by", carrier, c.carriers, "carrier")
    for tid, act in c.acts.items():
        for key in ("performer", "requested_by"):
            need(f"{tid} {key}", act.get(key), c.actors, "actor")
        for actor in act.get("with", []):
            need(f"{tid} with", actor, c.actors, "actor")
        need(f"{tid} recorded_in", act["recorded_in"], c.carriers, "carrier")
        if "tests" in act and act["tests"] not in c.claims and act["tests"] not in c.findings:
            errors.append(f"{tid} tests {act['tests']}, which is neither a claim nor a finding")
        for xid in act.get("result", []):
            need(f"{tid} result", xid, c.excerpts, "excerpt")
        if set(act.get("rivals", {})) != set(act.get("predicts", {})):
            errors.append(f"{tid}: rivals and predicts name different rivals")
    for xid, excerpt in c.excerpts.items():
        need(f"{xid}", excerpt["carrier"], c.carriers, "carrier")
        need(f"{xid}", excerpt["source"], c.sources, "source")
        for key in ("by", "transcribed_by"):
            need(f"{xid} {key}", excerpt.get(key), c.actors, "actor")
        if excerpt["carrier"] in c.carriers and excerpt["source"] in c.sources:
            carried = set(c.sources[excerpt["source"]]["carried_by"])
            chain, carrier = [], excerpt["carrier"]
            while carrier and carrier not in chain:
                chain.append(carrier)
                carrier = c.carriers.get(carrier, {}).get("part_of")
            if not carried & set(chain):
                errors.append(f"{xid}: {excerpt['source']} is not carried by {excerpt['carrier']}")
    for kid, claim in c.claims.items():
        need(f"{kid}", claim.get("act"), c.acts, "act")
        need(f"{kid}", claim.get("excerpt"), c.excerpts, "excerpt")
        for key in ("stated", "confirmed", "withdrawn"):
            need(f"{kid} {key}", claim.get(key, {}).get("by"), c.actors, "actor")
        for cite in claim.get("cites", []):
            need(f"{kid} {cite['id']}", cite.get("carrier"), c.carriers, "carrier")
        for fid in claim["findings"]:
            need(f"{kid} findings", fid, c.findings, "finding")
        for rid in claim.get("awaits", []):
            need(f"{kid} awaits", rid, c.requests, "request")
        assessed = claim.get("dispute", {})
        for actor in assessed.get("contested_by", []) + [assessed.get("assessed_by")]:
            need(f"{kid} dispute", actor, c.actors, "actor")
        for issue in assessed.get("issues", []):
            need(f"{kid} dispute", issue, c.case.get("issues", {}), "issue")
    for uid, use in c.uses.items():
        need(f"{uid}", use["excerpt"], c.excerpts, "excerpt")
        if use["target"] not in c.claims and use["target"] not in c.findings:
            errors.append(f"{uid}: target {use['target']} is neither a claim nor a finding")
        for key in ("by", "drafted_by"):
            need(f"{uid} {key}", use.get(key), c.actors, "actor")
    for fid, finding in c.findings.items():
        for key in ("author", "drafted_by"):
            need(f"{fid} {key}", finding.get(key), c.actors, "actor")
    for event in c.events:
        need(f"{event['id']}", event["carrier"], c.carriers, "carrier")
        for key in ("by", "to"):
            need(f"{event['id']} {key}", event.get(key), c.actors, "actor")
    return errors


def hard(c):
    """Hard checks 1-9 of docs/evidence-model.md, for both sets."""
    errors, notes = [], []

    # 1. An excerpt has an address and its text (the schema); the whole carrier only when the use is about it.
    for uid, use in c.uses.items():
        excerpt = c.excerpts[use["excerpt"]]
        if excerpt["at"].get("whole") and not use.get("about_carrier"):
            errors.append(f"H1 {uid}: {excerpt['id']} addresses the whole of {excerpt['carrier']}, and the use is not about the carrier")

    # 2. Polarity and what exactly the use shows: the schema. A claim or a priced finding needs a disposition.
    for uid, use in c.uses.items():
        to_claim = use["target"] in c.claims and use["polarity"] in ("supports", "refutes")
        to_priced = use["target"] in c.findings and c.moves_price(use["target"])
        if (to_claim or to_priced) and "disposition" not in use:
            what = "supports or refutes a claim" if to_claim else "bears on a finding that goes into the price"
            errors.append(f"H2 {uid} {what} and has no disposition")
        if to_claim and use.get("disposition") == "degrade" and "narrows" not in use:
            errors.append(f"H2 {uid} is degraded and does not name the narrower claim it carries (narrows)")

    # 3. Every file has its sha256, and a file kept in the case hashes to it.
    # A carrier we looked at and hold no copy of has no hash of ours: it says who holds it instead.
    unhashed = [cid for cid, carrier in c.carriers.items()
                if carrier["kind"] in HASHED and not carrier.get("sha256") and "seen" not in carrier]
    if c.case["sample"]:
        if unhashed:
            notes.append(f"sample: {len(unhashed)} carriers have no sha256, so hashes are not checked")
    else:
        errors += [f"H3 {cid} {c.carriers[cid]['name']} has no sha256" for cid in unhashed]
    for cid, carrier in c.carriers.items():
        path = c.path(carrier)
        if path is None:
            continue
        if not path.exists():
            errors.append(f"H3 {cid}: {carrier['path']} is not in the case")
        elif carrier.get("sha256") and sha256_of(path) != carrier["sha256"]:
            errors.append(f"H3 {cid}: {carrier['path']} no longer hashes to its sha256")

    # 4. A derived carrier names what it was made from (the schema); a record a person made names its maker.
    for cid, carrier in c.carriers.items():
        if carrier["kind"] == "record" and carrier["origin"] == "derived" and "made_by" not in carrier:
            errors.append(f"H4 {cid}: a record made from something else names who made it")

    # 5. Known times do not contradict each other.
    for cid, carrier in c.carriers.items():
        obtained = carrier["obtained"]
        if "at" not in obtained and "at" not in obtained.get("unknowns", []):
            errors.append(f"H5 {cid}: when it was obtained is neither given nor named as unknown")
        derived = carrier.get("derived_from", {})
        made = derived.get("at") or obtained.get("at")
        source_time = c.received(derived["carrier"]) if derived.get("carrier") in c.carriers else None
        if made and source_time and before(made, source_time):
            errors.append(f"H5 {cid} is dated {made}, before {derived['carrier']} it was made from ({source_time})")
        act = c.acts.get(derived.get("act"))
        if made and act and act.get("at") and before(made, act["at"]):
            errors.append(f"H5 {cid} is dated {made}, before the act {act['id']} it records ({act['at']})")
    for tid, act in c.acts.items():
        recorded = c.received(act["recorded_in"]) if act["recorded_in"] in c.carriers else None
        if act.get("at") and recorded and before(recorded, act["at"]):
            errors.append(f"H5 {tid} is dated {act['at']}, after {act['recorded_in']} that records it ({recorded})")
        if "rivals_declared_at" in act and act.get("at"):
            if before(act["at"], act["rivals_declared_at"]):
                errors.append(f"H5 {tid}: the rivals were declared at {act['rivals_declared_at']}, after the probe ({act['at']})")
            elif not before(act["rivals_declared_at"], act["at"]):
                notes.append(f"{tid}: at this precision it cannot be told whether the rivals were declared before the probe")
        for xid in act.get("result", []):
            for use in c.uses.values():
                if use["excerpt"] == xid and act.get("at") and before(use["at"], act["at"]):
                    errors.append(f"H5 {use['id']} is dated {use['at']}, before the probe {tid} that produced {xid}")
    concluded = c.case.get("concluded_at")
    for uid, use in c.uses.items():
        excerpt = c.excerpts[use["excerpt"]]
        received = c.received(excerpt["carrier"])
        if received and before(use["at"], received):
            errors.append(f"H5 {uid} is dated {use['at']}, before {excerpt['carrier']} was obtained ({received})")
        if concluded:
            for what, when in ((uid, use["at"]), (excerpt["carrier"], received)):
                if when and before(concluded, when):
                    errors.append(f"H5 {what} is dated {when}, after the conclusions it serves ({concluded})")
        window, source = use.get("window", {}), c.sources[excerpt["source"]]
        when = source.get("as_of")
        if when and "from" in window and before(when, window["from"]):
            errors.append(f"H5 {uid}: {source['id']} describes {when}, before the use's window opens ({window['from']})")
        if when and "to" in window and before(window["to"], when):
            errors.append(f"H5 {uid}: {source['id']} describes {when}, after the use's window closes ({window['to']})")
    for event in c.events:
        received = c.received(event["carrier"]) if event["carrier"] in c.carriers else None
        if received and before(event["at"], received):
            errors.append(f"H5 {event['id']} is dated {event['at']}, before {event['carrier']} was obtained ({received})")

    # 6. The verdict on a claim comes from its uses; several excerpts of one source are not independent.
    for kid in c.claims:
        for polarity in ("supports", "refutes"):
            counted = [u for u in c.uses_of(kid) if u["polarity"] == polarity and u.get("disposition") in COUNTING]
            per_source = {}
            for u in counted:
                per_source.setdefault(c.excerpts[u["excerpt"]]["source"], []).append(u["id"])
            for source, ids in sorted(per_source.items()):
                if len(ids) > 1:
                    notes.append(f"{kid}: {', '.join(ids)} {polarity[:-1]} it from one source, {source}, and count as one (FPF C.2.2:4.3)")

    # 7. A summary a model wrote points where to look; it is not evidence for or against.
    models = {aid for aid, actor in c.actors.items() if actor["kind"] == "model"}
    for uid, use in c.uses.items():
        carrier = c.carriers[c.excerpts[use["excerpt"]]["carrier"]]
        if carrier.get("made_by") in models and use["polarity"] in ("supports", "refutes"):
            errors.append(f"H7 {uid} {use['polarity']} {use['target']} with an excerpt of {carrier['id']}, which a model wrote")
        if use["by"] in models and use.get("disposition") != "assurance-needed":
            errors.append(f"H7 {uid} is recorded by a model; by names the person who checked it, drafted_by the model")
    waiting = [uid for uid, use in c.uses.items() if use["by"] in models and use.get("disposition") == "assurance-needed"]
    if waiting:
        notes.append(f"{len(waiting)} uses are proposed by a model and count for nothing until a person takes them over: {', '.join(waiting)}")
    for fid, finding in c.findings.items():
        if finding.get("author") in models:
            errors.append(f"H7 {fid}: a model cannot be the author; author names the person, drafted_by the model")

    # 8. A closed carrier keeps no file in a public case unless it is redacted (who holds it: the schema).
    if c.case["public"]:
        for cid, carrier in c.carriers.items():
            if carrier["access"] in CLOSED and carrier.get("path") and not carrier.get("redacted"):
                errors.append(f"H8 {cid} is {carrier['access']} and its file is kept in a public case")

    # 9. A conclusion from absence rests on a search, and says why the thing would have left a trace there.
    for uid, use in c.uses.items():
        excerpt = c.excerpts[use["excerpt"]]
        at = excerpt["at"]
        is_search = "tool" in at and "scope" in at and ("patterns" in at or "query" in at)
        if "absence" in use and not is_search and "query" not in at:
            errors.append(f"H9 {uid} concludes from absence, and {excerpt['id']} is not a search with its tool and scope")
        if SEARCH_RESULT.match(excerpt["text"]) and use["polarity"] in ("supports", "refutes") and "absence" not in use:
            errors.append(f"H9 {uid} rests on a search that found nothing and does not say why the thing would have left a trace")
    return errors, notes


def soft(c):
    """Soft checks: notes for the next version of the report."""
    notes = []
    seen = [cid for cid, carrier in c.carriers.items() if "seen" in carrier]
    if seen:
        notes.append(f"{len(seen)} carriers were seen and not kept: what rests on them is reopened only at their holder")
    max_age = c.case.get("live_snapshot_max_age_days", 30)
    concluded = c.case.get("concluded_at")
    for cid, carrier in c.carriers.items():
        if carrier["kind"] != "live_system":
            continue
        if "as_of" not in carrier:
            notes.append(f"{cid} {carrier['name']} is a live system with no moment it was looked at (FPF G.11)")
        elif concluded and span(concluded)[0] - span(carrier["as_of"])[1] > timedelta(days=max_age):
            notes.append(f"{cid} {carrier['name']} was looked at {carrier['as_of']}, more than {max_age} days before the conclusions")
    for uid, use in c.uses.items():
        if use.get("disposition") == "pass" and c.moves_price(use["target"]) and "rival" not in use:
            notes.append(f"{uid} passes evidence that moves the price and names no live alternative")
    for sid, source in c.sources.items():
        if source.get("conversations", 1) > 1 and not source.get("joint"):
            notes.append(f"{sid} {source['name']} records {source['conversations']} conversations as one source")
    for fid, finding in c.findings.items():
        if finding["kind"] == "version" and "price" in finding["routes"] and "propositions" not in finding:
            notes.append(f"{fid} is a version and goes into the price without two propositions weighed")
        reliance = finding.get("reliance")
        if reliance and "price" in finding["routes"] and reliance["price"] not in COUNTING:
            notes.append(f"{fid} goes into the price while it awaits {reliance['awaiting']} ({reliance['price']} to price it)")
    for tid, act in c.acts.items():
        performer = c.actors.get(act["performer"], {})
        if act["kind"] == "probed" and performer.get("side") in PARTIES:
            notes.append(f"{tid} was run by {performer['name']}, a party: work with a performer, not our own observation (FPF C.26.1)")
    return notes


def dispute(c):
    """The dispute set: integrity from intake on, the custody chain, a time-stamp, tool versions, privilege."""
    errors, notes = [], []
    payload = c.folder / "data"

    # D1. Every file is in the case, hashed, and in the manifest; nothing in the case goes unregistered.
    registered = set()
    for cid, carrier in c.carriers.items():
        if carrier["kind"] in HASHED:
            if "path" not in carrier:
                errors.append(f"D1 {cid} has no file in the case")
            else:
                registered.add(carrier["path"])
    if payload.is_dir():
        for path in sorted(p for p in payload.rglob("*") if p.is_file()):
            relative = path.relative_to(payload).as_posix()
            if relative not in registered and not any(relative.startswith(r.rstrip("/") + "/") for r in registered):
                errors.append(f"D1 data/{relative} is in the case and no carrier names it")
    stamp = c.case.get("timestamp", {})
    manifest = c.folder / stamp.get("manifest", "manifest-sha256.txt")
    if manifest.exists():
        listed = {}
        for line in manifest.read_text(encoding="utf-8").splitlines():
            digest, _, name = line.partition("  ")
            listed[name.removeprefix("data/")] = digest
        for carrier in c.carriers.values():
            path = carrier.get("path")
            if path and carrier["kind"] in ("file", "record") and listed.get(path) != carrier.get("sha256"):
                errors.append(f"D1 {carrier['id']}: the manifest does not list data/{path} with its sha256")
    else:
        errors.append(f"D1 the manifest {manifest.name} is not in the case")

    # D2. The chain of custody: intake first, then no event by anyone who did not hold the carrier.
    events = {}
    for event in c.events:
        events.setdefault(event["carrier"], []).append(event)
    for cid, carrier in c.carriers.items():
        if "before_intake" not in carrier["obtained"]:
            errors.append(f"D2 {cid}: how it came to be what was taken in (before_intake) is not said")
        chain = sorted(events.get(cid, []), key=lambda e: span(e["at"])[0])
        if not chain or chain[0]["type"] not in ("ingestion", "capture"):
            errors.append(f"D2 {cid}: its events do not start with intake")
            continue
        holder = chain[0]["by"]
        for event in chain[1:]:
            if event["by"] != holder:
                errors.append(f"D2 {event['id']} on {cid} is by {event['by']}, while {holder} holds it")
            if event["type"] == "transfer":
                holder = event["to"]

    # D3. The hash is taken at intake and checked again before each use.
    for cid, chain in events.items():
        for event in chain:
            if event["type"] == "ingestion" and c.carriers[cid]["kind"] in HASHED and "sha256" not in event:
                errors.append(f"D3 {event['id']}: the intake of {cid} records no sha256")
            if "sha256" in event and event["outcome"] == "success" and event["sha256"] != c.carriers[cid].get("sha256"):
                errors.append(f"D3 {event['id']} records a sha256 for {cid} that is not the carrier's")
            if event["type"] == "fixity check" and event["outcome"] == "failure":
                errors.append(f"D3 {event['id']}: the fixity check of {cid} failed")
    for uid, use in c.uses.items():
        cid = c.excerpts[use["excerpt"]]["carrier"]
        while c.carriers[cid].get("part_of"):
            cid = c.carriers[cid]["part_of"]
        if c.carriers[cid]["kind"] not in HASHED:
            continue
        checks = [e for e in events.get(cid, []) if e["type"] in ("fixity check", "message digest calculation")
                  and "sha256" in e and not before(use["at"], e["at"])]
        if not checks:
            errors.append(f"D3 {uid}: {cid} is not checked against its hash after intake and before the use")
        elif max(checks, key=lambda e: span(e["at"])[0])["outcome"] != "success":
            errors.append(f"D3 {uid}: the last hash check of {cid} before the use failed")

    # D4. An RFC 3161 time-stamp token over the manifest, verified against an authority the reader trusts for a
    # reason outside the case, as at the time in the token; and no later than the conclusions it is to support.
    token = c.folder / stamp.get("token", "manifest.tsr")
    if not token.exists():
        errors.append(f"D4 the time-stamp token {token.name} is not in the case")
    elif manifest.exists():
        try:
            over, when = e.stamped(token.read_bytes())
        except e.FormatError as error:
            errors.append(f"D4 the time-stamp token cannot be read: {error}")
        else:
            if over.hex() != sha256_file(manifest):
                errors.append("D4 the time-stamp token is not over this manifest")
            if c.ca is None:
                errors.append("D4 the time-stamp token is not verified: name the certificate of an authority you trust "
                              "with --ca; a certificate kept in the case proves nothing")
            elif Path(c.ca).resolve().is_relative_to(c.folder.resolve()):
                errors.append("D4 the authority's certificate lies in the case folder, and a certificate that comes with "
                              "the case proves nothing: give one from outside it with --ca")
            elif shutil.which("openssl") is None:
                errors.append("D4 the time-stamp token cannot be verified here: openssl is not installed")
            else:
                try:
                    if not e.vouched(manifest.read_bytes(), token.read_bytes(), c.ca, when):
                        errors.append("D4 the time-stamp token does not verify against that authority as at its own time")
                except e.NoAttime as error:
                    errors.append(f"D4 the time-stamp token is not checked: {error}")
            stamped_at = datetime.fromisoformat(when.replace("Z", "+00:00"))
            concluded = c.case.get("concluded_at")
            # Without a zone a date may end anywhere from 14 hours before UTC midnight to 12 after: take the earliest.
            deadline = span(concluded)[1] - (timedelta(0) if c.case.get("zone") else timedelta(hours=26)) if concluded else None
            if deadline and stamped_at >= deadline:
                errors.append(f"D4 the manifest was stamped at {when}, after the conclusions of {concluded}"
                              + ("" if c.case.get("zone") else ", read in the earliest zone, since the case names none")
                              + ": the hashes they rest on were the examiner's word until then")
            intakes = [ev_ for ev_ in c.events if ev_["type"] == "ingestion"]
            if intakes:
                last = max(intakes, key=lambda ev_: span(ev_["at"])[0])
                gap = stamped_at - span(last["at"])[0]
                if gap > timedelta(0):
                    notes.append(f"D4 the manifest was stamped {_duration(gap)} after the last intake, {last['id']} of "
                                 f"{last['carrier']}: until then its hashes rested on the examiner's word")
            if stamp.get("test") or _trial(c.ca):
                notes.append("D4 the time-stamp is from an authority made for a trial: it says nothing about when")

    # D5. Every tool names its version.
    def versioned(tool):
        """A name and a version that says which build: 1.2 or 1.2.3, a commit, or a digest; not any digit."""
        name = re.sub(VERSION, "", tool or "").strip(" @:-,;()")
        return bool(name) and bool(re.search(VERSION, tool or ""))
    for cid, carrier in c.carriers.items():
        derived = carrier.get("derived_from", {})
        if "carrier" in derived and not versioned(derived.get("tool")):
            errors.append(f"D5 {cid} is made from {derived['carrier']} by no named tool and version")
    for tid, act in c.acts.items():
        if act["kind"] == "probed" and not versioned(act.get("tool")):
            errors.append(f"D5 {tid}: the probe names no tool and version")
    for xid, excerpt in c.excerpts.items():
        if "tool" in excerpt["at"] and not versioned(excerpt["at"]["tool"]):
            errors.append(f"D5 {xid}: the search names no tool version")
    for event in c.events:
        if event["type"] in ("message digest calculation", "fixity check", "replication", "redaction") and not versioned(event.get("tool")):
            errors.append(f"D5 {event['id']} names no tool and version")

    # D6. Every evaluation weighs two propositions: the schema.

    # D7. Privileged material stays local: the case is not in a repository that has a remote.
    inside = subprocess.run(["git", "-C", str(c.folder), "rev-parse", "--is-inside-work-tree"],
                            capture_output=True, text=True) if shutil.which("git") else None
    if inside and inside.returncode == 0 and inside.stdout.strip() == "true":
        remotes = subprocess.run(["git", "-C", str(c.folder), "remote"], capture_output=True, text=True).stdout.split()
        if remotes:
            errors.append(f"D7 the case sits in a git repository with a remote ({', '.join(remotes)}); a dispute stays local")
    for cid, carrier in c.carriers.items():
        derived = carrier.get("derived_from", {})
        if derived.get("carrier") in c.carriers and c.carriers[derived["carrier"]]["access"] == "privileged" \
                and carrier["access"] != "privileged":
            errors.append(f"D7 {cid} is made from privileged {derived['carrier']} and is not marked privileged")

    return errors, notes + weak_points(c)


def weak_points(c):
    """Where a claim will be pressed: notes on the claims of a dispute, nothing that fails the run.

    What a model has proposed is read here as if a person had taken it over, so the weak point is seen before
    the decision and not after it.
    """
    notes, places, said = [], {}, {}
    models = {aid for aid, actor in c.actors.items() if actor["kind"] == "model"}
    name = {kid: f"{kid} ({claim['known_as']})" if claim.get("known_as") else kid for kid, claim in c.claims.items()}
    for kid, claim in c.claims.items():
        if "withdrawn" in claim:
            continue
        aimed = [u for u in c.uses_of(kid) if u["polarity"] in ("supports", "refutes")]
        counted = [u for u in aimed if u.get("disposition") in COUNTING]
        live = counted + [u for u in aimed if u["by"] in models and u.get("disposition") == "assurance-needed"]
        if claim.get("dispute", {}).get("material") == "yes" and not counted:
            notes.append(f"{name[kid]} is material and has nothing that counts" + (": it waits for a person" if live else ", and nothing is proposed"))
        parts = {}
        for u in live:
            parts.setdefault(u.get("scope", ""), set()).add(c.excerpts[u["excerpt"]]["carrier"])
        closed = {part: carriers for part, carriers in parts.items() if all(c.carriers[cid]["access"] == "privileged" for cid in carriers)}
        if closed and len(closed) == len(parts):
            notes.append(f"{name[kid]} rests only on privileged carriers ({', '.join(sorted(set().union(*closed.values())))}): not for an open paper")
        else:
            for part, carriers in closed.items():
                notes.append(f"{name[kid]} rests for one part ({part or 'the whole'}) only on privileged carriers ({', '.join(sorted(carriers))}): that part is not for an open paper")
        maker = c.acts[claim["act"]]["performer"] if "act" in claim else claim["stated"]["by"]
        side = c.actors.get(maker, {}).get("side")
        if side and live and all(c.sources[c.excerpts[u["excerpt"]]["source"]]["origin"] == side for u in live):
            notes.append(f"{name[kid]} rests only on what the {side}, who makes it, has said")
        shown = frozenset((c.excerpts[u["excerpt"]]["carrier"], " ".join(c.excerpts[u["excerpt"]]["text"].split()), u["polarity"]) for u in live)
        if shown:
            places.setdefault(shown, []).append(name[kid])
        for u in live:
            text = " ".join(c.excerpts[u["excerpt"]]["text"].split())
            if len(text) >= 60:
                said.setdefault(text, {}).setdefault(name[kid], set()).add(c.excerpts[u["excerpt"]]["carrier"])
    for same in places.values():
        if len(same) > 1:
            notes.append(f"{', '.join(same)} stand on the same words of the same carriers: one claim written twice, or a place that shows more than one thing")
    told = {frozenset(same) for same in places.values()}
    for claims in said.values():
        if len(claims) > 1 and frozenset(claims) not in told:
            told.add(frozenset(claims))
            notes.append(f"{', '.join(claims)} rest on the same words in different carriers ({', '.join(sorted(set().union(*claims.values())))}): one event may be counted twice")
    return notes


def check(c):
    """Every hard error and every note for a case, under its set."""
    errors = references(c)
    if errors:
        return errors, []
    errors, notes = hard(c)
    notes += soft(c)
    if c.dispute:
        more, more_notes = dispute(c)
        errors += more
        notes += more_notes
    return errors, notes
