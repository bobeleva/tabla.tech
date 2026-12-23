"""Take files into a dispute kept as a folder, check them, seal them, and take over what a model proposed.

    python tools/intake.py take CASE LIST.yaml --by P1     copy the files in, hash them, start their custody chain
    python tools/intake.py hash CASE --by P1               hash every file again and record it
    python tools/intake.py quotes CASE                     look every excerpt up in the text of its file
    python tools/intake.py confirm CASE U1 U2 --by P1 --as pass
                                                           a person takes over uses a model proposed
    python tools/intake.py seal CASE --test                the manifest and a time-stamp over it
    python tools/intake.py seal CASE --tsa URL --ca FILE

LIST.yaml is a list of carriers as evidence.yaml holds them, without sha256 and path, each with `file`, where
the file lies now, and, when it was hashed before, `expect`, the sha256 it had then. The original is only read.
Only the manifest goes to the authority of --tsa, as a hash; nothing else here uses the network.
"""

import argparse
import hashlib
import platform
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from datetime import datetime
from pathlib import Path

import yaml

import evidence as ev
import texts
from say import LANGUAGES, say

LOADER, DUMPER = getattr(yaml, "CSafeLoader", yaml.SafeLoader), getattr(yaml, "CSafeDumper", yaml.SafeDumper)
TOOL = f"tabla intake 1 (hashlib, Python {platform.python_version()})"
AFTER_CHECK = ("pass", "degrade", "abstain", "reopen", "evidence-needed", "blocked-current-use")


class Refused(Exception):
    pass


def now():
    return datetime.now().astimezone().isoformat(timespec="seconds")


def load(case, name, default=None):
    path = case / f"{name}.yaml"
    return yaml.load(path.read_text(encoding="utf-8"), Loader=LOADER) if path.exists() else default


def save(case, name, records):
    """Write through a file beside it, so that a crash leaves the old one whole."""
    path = case / f"{name}.yaml"
    beside = path.with_suffix(".yaml.new")
    beside.write_text(yaml.dump(records, Dumper=DUMPER, allow_unicode=True, sort_keys=False, width=110), encoding="utf-8")
    beside.replace(path)


def person(evidence, pid):
    """The id, if it is a person's: a model records nothing as its own word."""
    actor = next((a for a in evidence["actors"] if a["id"] == pid), None)
    if actor is None or actor["kind"] != "person":
        raise Refused(f"{pid} is not a person of this case")
    return pid


def following(records, letter):
    return max((int(r["id"][1:]) for r in records if r["id"][0] == letter), default=0) + 1


def event(evidence, carrier, kind, by, **more):
    events = evidence.setdefault("events", [])
    events.append({"id": f"V{following(events, 'V')}", "carrier": carrier, "type": kind, "at": now(), "by": by,
                   "tool": TOOL, "outcome": "success", **more})
    return events[-1]


def take(case, listed, by):
    evidence = load(case, "evidence")
    person(evidence, by)
    settings = load(case, "case")
    if settings["profile"] != "dispute":
        raise Refused("intake is for a dispute; a deal names what it has seen")
    never = {n["sha256"]: n["why"] for n in settings.get("never_take", [])}
    held = {c["sha256"]: c["id"] for c in evidence["carriers"] if c.get("sha256")}
    known = {c["id"] for c in evidence["carriers"]}
    (case / "data").mkdir(exist_ok=True)
    plan = []
    for item in listed:
        item = dict(item)
        source, expect = Path(item.pop("file")).expanduser(), item.pop("expect", None)
        if not source.is_file():
            raise Refused(f"{item['id']}: {source} is not a file")
        digest = ev.sha256_file(source)
        if expect and digest != expect:
            raise Refused(f"{item['id']}: {source.name} hashes to {digest}, and was {expect} when it was hashed before")
        if digest in never:
            raise Refused(f"{item['id']}: {source.name} is excluded from this case: {never[digest]}")
        if digest in held:
            raise Refused(f"{item['id']}: {source.name} is already in the case as {held[digest]}, byte for byte")
        if item["id"] in known:
            raise Refused(f"{item['id']} is taken")
        held[digest] = item["id"]
        known.add(item["id"])
        plan.append((item, source, digest))
    for item, source, digest in plan:  # nothing is copied until the whole list is found good
        name = f"{item['id']}{source.suffix.lower()}"
        shutil.copyfile(source, case / "data" / name)
        if ev.sha256_file(case / "data" / name) != digest:
            raise Refused(f"{item['id']}: the copy does not hash as the original")
        (case / "data" / name).chmod(0o400)
        evidence["carriers"].append({**item, "sha256": digest, "path": name})
        event(evidence, item["id"], "ingestion", by, sha256=digest, detail=f"copied from {source.name}")
    save(case, "evidence", evidence)
    return [item["id"] for item, _, _ in plan]


def fixity(case, evidence, by, only=None):
    failed = []
    for carrier in evidence["carriers"]:
        if "path" not in carrier or (only is not None and carrier["id"] not in only):
            continue
        path = case / "data" / carrier["path"]
        digest = ev.sha256_of(path) if path.exists() else None
        if digest == carrier["sha256"]:
            event(evidence, carrier["id"], "fixity check", by, sha256=digest)
        else:
            event(evidence, carrier["id"], "fixity check", by, detail="the file is gone" if digest is None else f"hashes to {digest}")
            evidence["events"][-1]["outcome"] = "failure"
            failed.append(carrier["id"])
    return failed


def rehash(case, by):
    evidence = load(case, "evidence")
    failed = fixity(case, evidence, person(evidence, by))
    save(case, "evidence", evidence)
    return failed


def confirm(case, uses, by, disposition):
    """A person takes over proposed uses: the files are hashed first, then by is the person, drafted_by the model."""
    evidence, records = load(case, "evidence"), load(case, "uses", [])
    person(evidence, by)
    models = {a["id"] for a in evidence["actors"] if a["kind"] == "model"}
    carrier_of = {x["id"]: x["carrier"] for x in load(case, "excerpts", [])}
    chosen = [u for u in records if u["id"] in uses]
    missing = sorted(set(uses) - {u["id"] for u in chosen})
    if missing:
        raise Refused(f"{', '.join(missing)}: no such use")
    taken = [u["id"] for u in chosen if u["by"] not in models]
    if taken:
        raise Refused(f"{', '.join(taken)}: already taken over by a person")
    failed = fixity(case, evidence, by, {carrier_of[u["excerpt"]] for u in chosen})
    save(case, "evidence", evidence)
    if failed:
        raise Refused(say("other_file", ids=", ".join(failed)))
    moment = now()
    for use in chosen:
        use.update(drafted_by=use["by"], by=by, at=moment, disposition=disposition)
    save(case, "uses", records)


# Quotations.

def language_of(settings):
    """The language the case names, or None."""
    named = settings.get("language")
    if named is not None and named not in tuple(LANGUAGES):
        raise Refused(f"case.yaml: language is {named!r}, and not one of {', '.join(LANGUAGES)}")
    return named


def languages_of(settings):
    """The languages the files of a case are read in: those it names, or its own and English."""
    named = settings.get("file_languages") or list(dict.fromkeys((language_of(settings) or "en", "en")))
    if not isinstance(named, list) or not all(n in tuple(LANGUAGES) for n in named):
        raise Refused(f"case.yaml: file_languages is a list out of {', '.join(LANGUAGES)}")
    return tuple(named)


def quotes(case, languages=None):
    """For each excerpt of a file: found, found by OCR, missing, or no text to look in (then a person reads the page)."""
    languages = languages or languages_of(load(case, "case"))
    carriers = {c["id"]: c for c in load(case, "evidence")["carriers"]}
    result, read = {}, {}
    for excerpt in load(case, "excerpts", []):
        carrier = carriers[excerpt["carrier"]]
        if "path" not in carrier or not (case / "data" / carrier["path"]).is_file():
            continue
        if carrier["id"] not in read:
            read[carrier["id"]] = texts.kept(case, carrier, languages)
        pieces = texts.addressed(read[carrier["id"]], excerpt["at"])
        if not pieces:
            result[excerpt["id"]] = "no text"
        elif texts.stands(excerpt["text"], [p for p in pieces if p["how"] != "ocr"]):
            result[excerpt["id"]] = "found"
        elif texts.stands(excerpt["text"], pieces):
            result[excerpt["id"]] = "found by OCR"
        elif any(p["how"] == "unread" for p in pieces):
            result[excerpt["id"]] = "no text"
        else:
            result[excerpt["id"]] = "missing"
    return result


# The seal.

def trial_token(folder, manifest):
    """A token from an authority made here and thrown away. It shows how a seal works, not when it was made."""
    with tempfile.TemporaryDirectory() as made:
        made = Path(made)
        (made / "tsa.cnf").write_text(
            f"[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN={ev.TRIAL_AUTHORITY}\n"
            "[ext]\nbasicConstraints=critical,CA:false\nextendedKeyUsage=critical,timeStamping\nkeyUsage=critical,digitalSignature\n"
            "[tsa]\ndefault_tsa=t\n[t]\nserial=./serial\nsigner_cert=./tsa.crt\nsigner_key=./tsa.key\nsigner_digest=sha256\n"
            "default_policy=1.2.3.4.1\ndigests=sha256\nordering=no\ntsa_name=no\ness_cert_id_chain=no\ness_cert_id_alg=sha256\n")
        (made / "serial").write_text("01\n")
        for step in (["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "tsa.key", "-out", "tsa.crt", "-days", "30",
                      "-config", "tsa.cnf", "-extensions", "ext"],
                     ["ts", "-query", "-data", str(manifest.resolve()), "-sha256", "-cert", "-out", "q.tsq"],
                     ["ts", "-reply", "-queryfile", "q.tsq", "-config", "tsa.cnf", "-section", "t", "-out", "token.tsr"]):
            subprocess.run(["openssl", *step], cwd=made, check=True, capture_output=True)
        shutil.copyfile(made / "token.tsr", folder / "manifest.tsr")
        shutil.copyfile(made / "tsa.crt", folder / "authority.crt")


def seal(case, tsa=None, ca=None):
    evidence = load(case, "evidence")
    lines = []
    for carrier in sorted(evidence["carriers"], key=lambda c: c.get("path", "")):
        if "path" in carrier:
            if ev.sha256_of(case / "data" / carrier["path"]) != carrier["sha256"]:
                raise Refused(f"{carrier['id']}: the file is not the one taken in; nothing is sealed")
            lines.append(f"{carrier['sha256']}  data/{carrier['path']}\n")
    manifest = case / "manifest-sha256.txt"
    manifest.write_text("".join(lines), encoding="utf-8")
    stamp = {"manifest": manifest.name, "token": "manifest.tsr", "ca": "authority.crt"}
    if tsa:
        query = subprocess.run(["openssl", "ts", "-query", "-data", str(manifest), "-sha256", "-cert"], check=True, capture_output=True).stdout
        request = urllib.request.Request(tsa, query, {"Content-Type": "application/timestamp-query"})
        with urllib.request.urlopen(request, timeout=30) as answer:
            (case / "manifest.tsr").write_bytes(answer.read())
        shutil.copyfile(ca, case / "authority.crt")
    else:
        trial_token(case, manifest)
        stamp["test"] = True
    save(case, "case", {**load(case, "case"), "timestamp": stamp})
    return hashlib.sha256(manifest.read_bytes()).hexdigest()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="word", required=True)
    for word in ("take", "hash", "quotes", "confirm", "seal"):
        command = sub.add_parser(word)
        command.add_argument("case", type=Path)
        if word == "take":
            command.add_argument("list", type=Path)
        if word == "confirm":
            command.add_argument("uses", nargs="+")
            command.add_argument("--as", dest="disposition", choices=AFTER_CHECK, required=True)
        if word == "quotes":
            command.add_argument("--languages", nargs="+", choices=LANGUAGES, help="for reading pictures; without it, as case.yaml says")
        if word in ("take", "hash", "confirm"):
            command.add_argument("--by", required=True)
        if word == "seal":
            how = command.add_mutually_exclusive_group(required=True)
            how.add_argument("--test", action="store_true")
            how.add_argument("--tsa")
            command.add_argument("--ca", type=Path, help="the authority's certificates, from a source you trust")
    a = parser.parse_args(argv)
    try:
        if a.word == "take":
            print("taken in: " + ", ".join(take(a.case, yaml.safe_load(a.list.read_text(encoding="utf-8")), a.by)))
        elif a.word == "hash":
            failed = rehash(a.case, a.by)
            print(f"changed or gone: {', '.join(failed)}" if failed else "every file hashes as it did at intake")
            return 1 if failed else 0
        elif a.word == "quotes":
            result = quotes(a.case, a.languages)
            for state in ("missing", "no text", "found by OCR", "found"):
                ids = [x for x, s in result.items() if s == state]
                if ids:
                    print(f"{state}: {', '.join(ids)}")
            return 1 if "missing" in result.values() else 0
        elif a.word == "confirm":
            confirm(a.case, a.uses, a.by, a.disposition)
            print(f"{', '.join(a.uses)}: {a.disposition}, by {a.by}")
        else:
            if a.tsa and not a.ca:
                raise Refused("--tsa needs --ca, the authority's certificates")
            print(f"sealed: the manifest hashes to {seal(a.case, a.tsa, a.ca)}")
    except (Refused, RuntimeError, OSError, subprocess.CalledProcessError) as error:  # OSError: the network of --tsa too
        print(f"refused: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
