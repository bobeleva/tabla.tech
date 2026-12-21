# tabla

The evidence of a case kept as a journal. Every record, every file taken in, every copy given out and every
check run is an event in the journal of its case: events are only ever added, and each is hashed, signed and
chained to the one before, so nothing can be changed in place without it showing. Tables, the checks, the
figures a memo derives and every export are built from the journal and can be built again. The journal is one
SQLite file in the folder of the case; the files of the case lie beside it, each under a name derived from its
hash.

A case is a technology due diligence or a dispute. Its records run under one of two sets of checks: **deal**,
for due diligence, and **dispute**, which adds what a court asks of exhibits: hashes at intake and before each
use, a custody chain without gaps, an RFC 3161 time-stamp, tool versions, and privileged material that stays
local.

What a reader of a case can rely on:

- **One root over everything written.** A point brings every journal of a deployment under one root, and a
  time-stamping authority stamps the point by RFC 3161. Until then, when something was written is the writer's
  word; once it is stamped, the token proves that it existed by then, to a reader who trusts the authority for a
  reason outside the file.
- **Each recipient gets their part and is told what is held back.** Events lie in streams by the ground on
  which they are closed: legal privilege, without prejudice, confidential, third parties' personal data, a
  clean team, the buyer's drafts. An export for one recipient is one file with the streams they may read; the
  records it names and does not hold are listed as withheld, by id and stream only. Which recipient reads which
  stream is a proposal until a lawyer has checked it.
- **The file is checked without this code.** `verify/verify.mjs` is a second reader, in JavaScript, that shares no code with the first and needs no packages. Both give the same bytes, hashes and verdicts on
  `vectors/format-1.json`.
- **An erasure leaves a mark.** Content can be destroyed, with the files only it held; the headers stay, so the
  chain still holds and a reader sees that something was there and was erased. Under a hold nothing is erased.

The format is in [docs/event-format.md](docs/event-format.md); the eight kinds of record and the rules of both
sets are in [docs/evidence-model.md](docs/evidence-model.md).

## Where it stands

Built and run on every push:

- the journal: events, streams, points and their time-stamps, exports, erasure, and the second reader, by
  edition 1.2 of the format;
- the records (actors, carriers, sources, acts, excerpts, claims, findings, uses) and both sets of checks;
- section 4 of the method, sampling: how many items to look at, what may be said afterwards, when to stop.

Next:

- Records go into a journal by import from YAML, and `project` writes them back out. A window for working on a
  case that writes straight into the journal, and the intake of files and mail, come next; YAML then stays
  only as a format of exchange.
- A dispute is still checked in its folder, where its manifest and token lie: `journal.py check` refuses one.
- Encryption of content in the store, with the case key recovered by two holders of three. Until then, keep
  the folder on an encrypted disk.
- Keys in hardware rather than in files; branches, a second copy of a case and merges; PostgreSQL for a store
  shared by a firm; evidence records by RFC 4998.
- Exports to OSCAL, CASE/UCO and PROV-O, the claims outside the AI register, and the generator that writes
  the memo from the records.

## The sample: Project Bletchley

The one deal here, Project Bletchley, is the sample red-flag memo published at
[rotormachine.com](https://rotormachine.com). Rotormachine, the company in it, is fictional; the method is not.
Its records are kept in YAML under `deals/bletchley/`, and on every push they are checked against the memo,
carried into a journal, checked there again, and exported for the team, the client, counsel and the other
side, each file read by both readers.

## What is here

- `tools/event.py`, `state.py`, `journal.py`: the bytes of an event, the rules of a case, and the store in
  SQLite with its points and exports. `tools/records.py`: the way of the records into a journal and out of it.
- `verify/verify.mjs`: the second reader. `vectors/format-1.json`: the bytes and hashes both must give.
- `tools/check.py` and `tools/evidence.py`: validate the records, run the hard and soft checks of the case's
  set, rebuild what the memo derives, and report what differs.
- `tools/sampling.py`: section 4 of the method, in exact arithmetic and without packages, with the order in
  which a sample is drawn so that anybody can repeat it; `python tools/sampling.py tables` prints the tables
  of the method.
- `schema/`: a JSON Schema for each file of records.
- `deals/bletchley/`:
  - `case.yaml`: the case, its set of checks (deal), the zone of its dates and the date of its conclusions.
  - `evidence.yaml`: what was requested and received (page 9); the actors; the carriers that hold the evidence,
    each with how, when and from whom it was obtained and who holds a closed original; and the sources, one
    for every source a finding names, with the carriers that carry it.
  - `acts.yaml`, `excerpts.yaml`, `uses.yaml`: who issued or probed what and when, the excerpts the claims
    stand in and rest on, and what each excerpt shows about a claim or a finding.
  - `claims.yaml`: the AI claims register the memo prints. Each claim names the act it is made in and the
    excerpt where it stands; the verdict on it is rebuilt from the uses aimed at it.
  - `findings.yaml`: the findings register. Each finding has a kind (observation, analysis, version,
    evaluation, categorical), an author, a severity, a likelihood, a confidence, a cost as engineers × months
    plus external spend, its routes into the deal, and, while it awaits the legal DD, what may be done with
    it now.
  - `financials.yaml`, `levers.yaml`, `parameters.yaml`: revenue by line, the price bridge inputs, the value
    creation levers, the rate per engineer-month, the contingency, the entry multiple and the rating matrix.
  - `memo_lists.yaml`, `options.yaml`, `questions.yaml`: the lists the memo prints outside the register, the
    options it compares for a finding, and the open questions for management.
- `tests/`: each hard check fails on a record broken for it; the journal and both readers agree on sound files
  and refuse broken ones; a small dispute case, with real files, a custody chain and a token from a throwaway
  time-stamping authority, passes the stricter set.

## Running it

```
pip install -r requirements.txt
python -m pytest tests
```

The sample into a journal, checked there, and the client's copy read by both readers:

```
python tools/journal.py import deals/bletchley /tmp/bletchley
python tools/journal.py check /tmp/bletchley
python tools/journal.py export /tmp/bletchley client /tmp/client.jsonl
python tools/journal.py verify /tmp/client.jsonl
node verify/verify.mjs /tmp/client.jsonl
python tools/journal.py project /tmp/bletchley /tmp/bletchley-records
```

The records checked against the memo directly:

```
python tools/check.py deals/bletchley
```

Each check exits with 1 when a record does not fit its schema, a hard check fails, a rebuilt value differs or a
file does not verify. Notes never fail it.

## What the check rebuilds

| From the records | Compared with |
| --- | --- |
| severity × likelihood through the rating matrix | the rating of each finding |
| engineers × months × rate, plus external spend | the one-off cost of each finding |
| hires, managers and direct costs | the run-rate cost and saving of each finding |
| the rounded one-offs, plus the contingency on the named findings | the one-off total and its share of EBITDA |
| revenue by line, contributions and shared costs | core revenue, the share outside the licence, the price bridge |
| the levers | the savings total and the model line |
| the routes of each finding | the lists before signing, conditions to close, seller's covenants, specific indemnities |
| the findings marked for the first 100 days | the engineers those days take |
| engineers × months × rate of each option | the one-off cost of each option, and the finding's own cost for the recommended one |
| the sources each finding rests on | the sources the memo prints in brackets for it |
| the findings found by the second channel, or awaiting the legal DD | the two lists on page 9 |
| the uses aimed at each claim that may count (pass or degrade) | the verdict on it, confirmed or refuted, or the reason why there is none |

It also requires every finding named in a list, an option, a claim or a question to be in the register.

## State

Checked against the red-flag memo v0.9: 68 values rebuild to what the memo states, the evidence of all 20
findings matches the sources printed for them, the two lists on page 9 rebuild, and so does the verdict on
each of the five tested claims on page 7. No hard check fails.

The first run found one difference. The list of specific indemnities on page 7 of v0.9 names F7 and F17,
and their rows in the register carried no SPA route. The register here has the route on both rows; the
memo's own register gets the same correction in its next version.

The memo prints no pages, revisions, times or quoted lines. The excerpts, acts and uses here are written
for the sample, to agree with what the memo states, and the times of fieldwork are dated in November 2026
to fit "as reviewed, December 2026". The sample has no files, so its carriers have no hashes; the check
says so in a note.

The notes are for the memo's next version:

- The claim "An AI autopilot invests for you" is refuted by the auction-engine code (bidding/autopilot.py
  at 7c2d91e, and a search of the whole revision for any model library or inference call), not by the bid
  logs: the 41 self-outbids fit a bad rule and a bad model alike. F14, its finding, does not name the code.
- The claim "AI-written, human-verified KIIS" rests on prompt logs, and F11 names them only as "logs";
  F1, F2 and F11 print "logs" as a source, which names no single log.
- Five sources that findings name are in no row of the request table on page 9: CI data (F4), an on-call
  log (F3), product analytics (F11), status history (F9) and the feature-flag service (S1). The flag
  service was read live, and no moment is recorded.
- Six interviews are recorded as one source, and the replay of March's peak was run by the seller's own
  engineers: work with a performer, not the examiner's own observation.
- F8 goes into the price while it awaits the legal DD.
- The excerpts against three claims come from one source each (the data room, the prompt logs, the code)
  and count as one.

## Licences

- **The schemas, the checks and the tests** (`schema/`, `tools/`, `tests/`) are under the
  [Apache License 2.0](LICENSE): use them for your own deals and disputes.
- **The records of Project Bletchley** (`deals/bletchley/`) are the sample memo as data, © 2026 Anastasia
  Bobeleva, under [CC BY-NC-ND 4.0](LICENSES/CC-BY-NC-ND-4.0.txt), the same licence as the memo itself.

`REUSE.toml` says which licence covers which file.
