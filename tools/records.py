"""The records of the evidence model, into the journal and out of it.

In YAML a record is called by the number people print (X18, K7). In the journal it is called by an id that
never changes, and a place that names another record holds {"ref": id}; the number is given by an event of
its own. A number with a fraction is {"decimal": text}, because the journal keeps no fractions. Both are
objects, so a quotation that happens to look like one is never taken for it.
"""

import re
import secrets
import shutil
import tempfile
import unicodedata
from collections import Counter
from pathlib import Path, PurePosixPath

import yaml

import check as case_check
import event as e
import evidence as ev

RULE = "tabla-yaml/1"
ACCESS = {"confidential": "conf", "privileged": "lpp-lit", "personal": "pd"}
INPUTS = ("parameters", "financials", "levers", "memo_lists", "options", "questions")

# Where each record names another: the path to it, "*" standing for every item of a list or of a mapping.
NAMES = {
    "actor": (), "request": (),
    "carrier": ("obtained.from", "obtained.by", "made_by", "held_by", "part_of", "derived_from.carrier",
                "derived_from.exported_by", "derived_from.act", "derived_from.by"),
    "source": ("request", "carried_by.*"),
    "custody": ("carrier", "by", "to"),
    "act": ("performer", "with.*", "requested_by", "recorded_in", "tests", "result.*"),
    "excerpt": ("carrier", "source", "by", "transcribed_by"),
    "claim": ("act", "excerpt", "findings.*", "awaits.*", "dispute.contested_by.*", "dispute.assessed_by"),
    "finding": ("author", "drafted_by", "evidence.*"),
    "use": ("excerpt", "target", "by", "drafted_by"),
    "input": ("data.normalisation.*", "data.*.finding", "data.*.findings.*"),
    "memo_lists": ("data.*.*",),
    "report": (),
}


def _swap(value, path, change):
    """A copy of value with change() applied at every place the path leads to."""
    if not path:
        return change(value)
    step, rest = path[0], path[1:]
    if step == "*":
        if isinstance(value, list):
            return [_swap(v, rest, change) for v in value]
        if isinstance(value, dict):
            return {k: _swap(v, rest, change) for k, v in value.items()}
        return value
    if isinstance(value, dict) and step in value:
        return {**value, step: _swap(value[step], rest, change)}
    return value


def _plain(value, changed=None):
    """YAML values as the journal holds them: no nulls, decimals as text, strings in NFC. What NFC changed
    goes into `changed`, so that it can be said."""
    if isinstance(value, dict):
        return {_plain(k, changed): _plain(v, changed) for k, v in value.items() if v is not None}
    if isinstance(value, list):
        return [_plain(v, changed) for v in value]
    if isinstance(value, str) and not unicodedata.is_normalized("NFC", value):
        if changed is not None:
            changed.append(value)
        return unicodedata.normalize("NFC", value)
    if isinstance(value, float):
        text = format(value, ".15g")
        return {"decimal": text if "." in text else text + ".0"}
    return value


def _back(value, numbers):
    if isinstance(value, dict):
        if "ref" in value and set(value) <= {"ref", "stream"}:
            return numbers[value["ref"]]
        if set(value) == {"decimal"}:
            return float(value["decimal"])
        return {k: _back(v, numbers) for k, v in value.items()}
    if isinstance(value, list):
        return [_back(v, numbers) for v in value]
    return value


def read(store, folder, changed=None):
    """The records of a case kept in YAML, into a new case of the store, as one command.

    The streams follow the access of the carriers: a carrier and its excerpts go where its access puts them,
    everything else into the stream of the case. In a deal that holds for public sources too: anyone may read
    them, but that we looked there is ours to tell. A record that names a closed one says so, and shows its
    readers that something was there, not what. Times and authors in the records are what the YAML
    claims; the journal's own time is the time of the import."""
    errors, data = case_check.structure_errors(folder)
    if errors:
        raise e.FormatError("the records do not fit the schema: " + "; ".join(errors[:3]))
    case, evidence = data["case"], data["evidence"]
    home = "conf" if case["profile"] == "deal" else "lpp-lit"
    found = {"actor": evidence["actors"], "request": evidence["requests"], "carrier": evidence["carriers"],
             "source": evidence["sources"], "act": data.get("acts", []), "excerpt": data.get("excerpts", []),
             "claim": data.get("claims", []), "finding": data.get("findings", []), "use": data.get("uses", []),
             "custody": evidence.get("events", [])}
    ids = {r["id"]: secrets.token_hex(16) for records in found.values() for r in records}
    carriers = {c["id"]: c for c in evidence["carriers"]}
    streams = {r["id"]: home for records in found.values() for r in records}
    streams[case["examiner"]] = "open"
    for c in carriers.values():
        streams[c["id"]] = ACCESS.get(c["access"], home if case["profile"] == "deal" else "open")
    for kind in ("excerpt", "custody"):
        for r in found[kind]:
            streams[r["id"]] = streams[r["carrier"]]

    def body(kind, record, stream, extra=None):
        content = _plain({k: v for k, v in record.items() if k != "id"}, changed)

        def name(value):
            if value not in ids:
                raise e.FormatError(f"{record.get('id', kind)} names {value}, which is not in the case")
            target = streams[value]
            sealed = {} if e.open_to_readers_of(stream, target) else {"stream": target}
            return {"ref": ids[value], **sealed}
        for path in NAMES[extra or kind]:
            content = _swap(content, path.split("."), name)
        return content

    methods = {}
    for source in evidence["sources"]:
        for cid in source["carried_by"]:
            methods.setdefault(cid, set()).add(source["method"])

    with store.command():  # stream by stream, so that the times of one journal do not show where another was written
        opening = {k: _plain(case[k], changed) for k in ("target", "zone", "live_snapshot_max_age_days") if k in case}
        examiner = next(a for a in evidence["actors"] if a["id"] == case["examiner"])
        cid, person = store.open_case(_plain(case["title"], changed), body("actor", examiner, "open"), profile=case["profile"],
                                      sample=case["sample"], public=case["public"], stream=home, name=case["id"], **opening)
        ids[case["examiner"]] = person
        store.number(cid, person, case["examiner"])
        for here in e.AUDIENCE:
            for kind, records in found.items():
                for r in records:
                    if streams[r["id"]] != here or r["id"] == case["examiner"]:
                        continue
                    stream, content = streams[r["id"]], body(kind, r, streams[r["id"]])
                    if kind == "carrier":
                        path = folder / "data" / r["path"] if "path" in r else None
                        content.pop("sha256", None)
                        content.pop("seen", None)
                        if path is not None and path.is_file():
                            store.receive(cid, content, path=path, record=ids[r["id"]], stream=stream)
                            if store.state(cid).records[ids[r["id"]]]["body"]["file"]["sha256"] != r.get("sha256"):
                                raise e.FormatError(f"{r['id']}: the file no longer hashes to its sha256")
                        elif r.get("sha256"):
                            raise e.FormatError(f"{r['id']}: has a sha256, and its file is not in the case")
                        else:
                            store.receive(cid, content, seen=_seen(r, methods.get(r["id"], set()), ids, streams, stream),
                                          record=ids[r["id"]], stream=stream)
                    elif kind == "custody":
                        store.append(cid, stream, "custody.event", {"record": ids[r["id"]], "content": content})
                    else:
                        item = content.pop("method_item", None)
                        store.put(cid, kind, content, record=ids[r["id"]], stream=stream, method_item=item)
                    store.number(cid, ids[r["id"]], r["id"])
            if here != home:
                continue
            for name in INPUTS:
                if name in data:
                    shape = "memo_lists" if name == "memo_lists" else "input"
                    store.put(cid, "input", body("input", {"name": name, "data": data[name]}, home, shape))
            words = {k: evidence[k] for k in ("vague", "references") if k in evidence}
            if words:
                store.put(cid, "input", {"name": "printed_terms", "data": _plain(words, changed)})
            if "report" in case or "concluded_at" in case:
                store.put(cid, "report", {k: _plain(case[k], changed) for k in ("report", "concluded_at") if k in case})
        store.append(cid, "log", "import", {"rule": RULE, "from": {
            p.name: ev.sha256_file(p) for p in sorted(folder.glob("*.yaml"))}})
    return cid


def _seen(carrier, how, ids, streams, stream):
    """How a carrier we hold no copy of was looked at, from what its record says; what it does not say is
    named as unknown, never guessed."""
    if "seen" in carrier:
        seen = dict(carrier["seen"])
    else:
        obtained = carrier["obtained"]
        seen = {"held_by": carrier.get("held_by", obtained["from"]), "by": [obtained["by"]]}
        if "at" in obtained:
            seen["at"] = carrier.get("as_of", obtained["at"])
        if len(how) == 1:
            seen["how"] = next(iter(how))
        else:
            seen["unknowns"] = ["how"]

    def name(value):
        target = streams[value]
        return {"ref": ids[value], **({} if e.open_to_readers_of(stream, target) else {"stream": target})}
    for path in ("held_by", "by.*", "present.*"):
        seen = _swap(seen, path.split("."), name)
    return seen


class _Numbers(dict):
    """The printed number of each record; of one that was erased unnumbered or is withheld, the start of its id."""

    def __missing__(self, rid):
        return f"?{rid[:8]}"


def project(state):
    """The records of a case as the files of the evidence model, under the numbers people print. A record the
    reader was not given, or that was erased, is named all the same, and the set then says what is missing."""
    live = {rid: r for rid, r in state.records.items() if not r["gone"]}
    numbers = _Numbers({rid: r["number"] for rid, r in state.records.items() if r["number"]})
    unnamed = [r["type"] for r in live.values() if not r["number"] and r["type"] not in ("input", "report")]
    if unnamed:
        raise e.FormatError(f"{len(unnamed)} records have no number yet: {', '.join(sorted(set(unnamed)))}")
    files = {name: [] for name in ("acts", "excerpts", "claims", "findings", "uses")}
    evidence = {"requests": [], "actors": [], "carriers": [], "sources": [], "events": []}
    place = {"request": evidence["requests"], "actor": evidence["actors"], "carrier": evidence["carriers"],
             "source": evidence["sources"], "custody": evidence["events"], "act": files["acts"],
             "excerpt": files["excerpts"], "claim": files["claims"], "finding": files["findings"], "use": files["uses"]}
    opening = state.case
    case = {"id": opening.get("name", state.id), **{k: opening[k] for k in (
        "title", "target", "profile", "sample", "public", "zone", "live_snapshot_max_age_days") if k in opening},
        "examiner": numbers[opening["examiner"]["ref"]]}
    for rid, record in sorted(live.items(), key=lambda item: _printed(item[1])):
        content = _back(record["content"], numbers)
        if record["type"] == "report":
            case.update(content)
        elif record["type"] == "input":
            name = content.get("name")
            if name == "printed_terms" and isinstance(content.get("data"), dict) and set(content["data"]) <= {"vague", "references"}:
                evidence.update(content["data"])
            elif name in INPUTS:  # the name becomes the name of a file
                files[name] = content.get("data")
            else:
                raise e.FormatError(f"an input of an unknown name: {name!r}")
        else:
            if "file" in record["body"]:
                content["sha256"] = record["body"]["file"]["sha256"]
            if "seen" in record["body"]:
                content["seen"] = _back(record["body"]["seen"], numbers)
            if "method_item" in record["body"]:
                content["method_item"] = record["body"]["method_item"]
            if record["type"] == "custody" and state.records.get(record["content"]["carrier"]["ref"], {"gone": True})["gone"]:
                continue  # what happened to a carrier that is gone or withheld has nothing to stand on
            place[record["type"]].append({**content, "id": record["number"]})
    if not evidence["events"]:
        del evidence["events"]
    return {"case": case, "evidence": evidence, **{k: v for k, v in files.items() if v}}


def _printed(record):
    """The order of print: by number, and what has none as it came."""
    letter, digits = (record["number"] or "")[:1], (record["number"] or "")[1:]
    return (letter, int(digits) if digits.isdigit() else 0, record["order"])


def write(state, folder, store=None):
    """Project the records into an empty folder, with the files of the carriers when the store is at hand.
    Everything is looked at before anything is written: a file from elsewhere names what we write."""
    files = project(state)
    copies = []
    for record in state.records.values():
        if store and not record["gone"] and "file" in record["body"] and "path" in record["content"]:
            path = PurePosixPath(record["content"]["path"])
            if path.is_absolute() or ".." in path.parts or not path.parts:
                raise e.FormatError(f"a carrier's path leaves the case: {path}")
            copies.append((record["body"]["file"]["object"], folder / "data" / path))
    if folder.exists() and any(folder.iterdir()):
        raise e.FormatError(f"{folder} is not empty")
    folder.mkdir(parents=True, exist_ok=True)
    for name, records in files.items():
        (folder / f"{name}.yaml").write_text(yaml.safe_dump(records, allow_unicode=True, sort_keys=False, width=110),
                                             encoding="utf-8")
    for place, target in copies:
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(store.folder / "objects" / place[:2] / place, target)


def check(store, case):
    """Project the case, run the set its profile names, and record the run over the journals as they stood:
    how many times each rule failed, and not the words, which quote what they are about. Returns the words."""
    state = store.state(case)
    if state.case["profile"] != "deal":
        raise e.FormatError("the dispute set reads its manifest and its token from the folder of the case: run tools/check.py there")
    over = {s: {"size": len(ids), "root": e.name(e.root([e.leaf(e.raw(i)) for i in ids]))} for s, ids in state.heads.items()}
    with tempfile.TemporaryDirectory(dir=store.folder, prefix="check-") as folder:  # the records in clear: they stay in the store
        write(state, Path(folder) / "case", store)
        errors, _, hard, report, notes = case_check.evaluate(Path(folder) / "case")
    failed = Counter(["schema"] * len(errors) + [m[0] if (m := re.match(r"[HD][0-9]+", line)) else "reference" for line in hard] + ["rebuilt"] * len(report.failed))
    store.append(case, "log", "check.run", {"set": state.case["profile"], "over": over, "passed": not failed,
                                            "failed": dict(failed), "notes": len(notes)})
    return not failed, errors + hard + [f"differs: {line}" for line in report.failed], notes
