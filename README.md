# tabla

A technology due diligence memo kept as data, and the evidence under it kept so that it can be reopened by
someone else and disputed by the other side. The findings, their costs, their routes into the deal, the
claims the seller makes and the evidence for and against each are records in YAML. The figures and lists
the memo derives are rebuilt from those records and compared with what the memo states, so a number that
no longer follows from its inputs fails the build. Every use of evidence points at an excerpt: a place
inside a carrier, with its text word for word, and says which way it points and what exactly it shows.

The same records run under two sets of checks: **deal**, for due diligence, and **dispute**, which adds
what a court asks of exhibits: hashes at intake and before each use, a custody chain without gaps, an
RFC 3161 time-stamp, tool versions, and privileged material that stays local. The model and the rules are
in [docs/evidence-model.md](docs/evidence-model.md).

A case can also be kept as a journal: events that are only ever added, each hashed, signed and chained, with
one root over all of them that a time-stamping authority can stamp. What a recipient gets is one file, which
shows what was there, holds back what is not theirs and says so, and can be checked without this code. When it
was there is the sender's word until the root is time-stamped. The format is in
[docs/event-format.md](docs/event-format.md).

The one deal here, Project Bletchley, is the sample red-flag memo published at
[rotormachine.com](https://rotormachine.com). Rotormachine, the company in it, is fictional; the method is not.

## What is here

- `deals/bletchley/case.yaml`: the case, the set of checks it runs under (deal), the zone of its dates and
  the date of its conclusions.
- `deals/bletchley/evidence.yaml`: what was requested and received (page 9); the actors; the carriers that
  hold the evidence, each with how, when and from whom it was obtained and who holds a closed original;
  and the sources, one for every source a finding names, with the carriers that carry it.
- `deals/bletchley/acts.yaml`, `excerpts.yaml`, `uses.yaml`: who issued or probed what and when, the
  excerpts the claims stand in and rest on, and what each excerpt shows about a claim or a finding.
- `deals/bletchley/claims.yaml`: the AI claims register the memo prints. Each claim names the act it is
  made in and the excerpt where it stands; the verdict on it is rebuilt from the uses aimed at it.
- `deals/bletchley/findings.yaml`: the findings register. Each finding has a kind (observation, analysis,
  version, evaluation, categorical), an author, a severity, a likelihood, a confidence, a cost as
  engineers × months plus external spend, its routes into the deal, and, while it awaits the legal DD,
  what may be done with it now.
- `deals/bletchley/financials.yaml`, `levers.yaml`, `parameters.yaml`: revenue by line, the price bridge
  inputs, the value creation levers, the rate per engineer-month, the contingency, the entry multiple and
  the rating matrix.
- `deals/bletchley/memo_lists.yaml`, `options.yaml`, `questions.yaml`: the lists the memo prints outside
  the register, the options it compares for a finding, and the open questions for management.
- `schema/`: a JSON Schema for each file.
- `tools/check.py` and `tools/evidence.py`: validate the records, run the hard and soft checks of the
  case's set, rebuild what the memo derives, and report what differs.
- `tools/event.py`, `state.py`, `journal.py`, `records.py`: the bytes of an event, the rules of a case, the
  store in SQLite with its points and exports, and the way of the records into the journal and out of it.
- `tools/sampling.py`: section 4 of the method: how many items to look at, what may be said afterwards, when
  to stop, and the order in which a sample is drawn so that anybody can repeat it. Exact arithmetic, no
  packages; `python tools/sampling.py tables` prints the tables of the method.
- `verify/verify.mjs`: a second reader of exports, in JavaScript, that shares no code with the first and needs no
  packages. `vectors/format-1.json`: the bytes and hashes both must give.
- `tests/`: each hard check fails on a record broken for it, and a small dispute case, with real files, a
  custody chain and a token from a throwaway time-stamping authority, passes the stricter set.

```
pip install -r requirements.txt
python tools/check.py deals/bletchley
python -m pytest tests
```

The same deal as a journal, and the buyer's copy of it checked by both readers:

```
python tools/journal.py import deals/bletchley /tmp/bletchley
python tools/journal.py check /tmp/bletchley
python tools/journal.py export /tmp/bletchley client /tmp/buyer.jsonl
python tools/journal.py verify /tmp/buyer.jsonl
node verify/verify.mjs /tmp/buyer.jsonl
```

The check exits with 1 when a record does not fit its schema, a hard check fails or a rebuilt value
differs, and runs on every push. Notes never fail it.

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

The journal is its first stage: one copy of a case, one branch, SQLite, keys in files, content not yet
encrypted in the store. docs/event-format.md lists what is left.

Not here yet: the claims outside the AI register, an export to OSCAL,
CASE/UCO or PROV-O, and the generator that writes the memo from the records.

## Licences

- **The schemas, the checks and the tests** (`schema/`, `tools/`, `tests/`) are under the
  [Apache License 2.0](LICENSE): use them for your own deals and disputes.
- **The records of Project Bletchley** (`deals/bletchley/`) are the sample memo as data, © 2026 Anastasia
  Bobeleva, under [CC BY-NC-ND 4.0](LICENSES/CC-BY-NC-ND-4.0.txt), the same licence as the memo itself.

`REUSE.toml` says which licence covers which file.
