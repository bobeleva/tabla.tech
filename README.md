# tabla

The evidence of a case kept as a journal, designed so that the handling of evidence can be shown to be
forensically sound. Every record, every file taken in, every copy given out and every check run is an event in the
journal of its case: events are only ever added by this program, and each is hashed, signed and chained to the one
before. Tables, the checks, the figures a memo derives and every export are built from the journal and can be
built again. The journal is one SQLite file in the folder of the case; the files of the case lie beside it, each
under a name derived from its hash.

A case is a technology due diligence or a dispute. Its records run under one of two sets of checks: **deal**,
for due diligence, and **dispute**, which checks that the records of each exhibit show the controls forensic
practice expects (ISO/IEC 27037, the ACPO principles), so that their integrity and continuity can be shown if
they are challenged: a hash recorded at intake and before each use, a custody record without gaps, an RFC 3161
time-stamp, tool versions, and a case folder kept out of any git repository with a remote. Files kept in the
case are hashed again; the rest is the examiner's record. The time-stamp is verified against the certificate of
an authority the reader obtains and trusts independently of whoever prepared the case, and the gap from the
last intake to it is reported; the check cannot tell a public authority from one the examiner made. These
checks go to authenticity and weight; whether an exhibit is admitted, and what weight it carries, is for the
court. A US court takes a witness for it, or the certification of a qualified person under FRE 902(13) or
(14), with notice under 902(11); tabla does not write that certification.

What a reader of a case can rely on:

- **A change shows against anything fixed outside the store.** A change to a written event is refused by the
  store and detected by both readers. A journal cut short below a point, or a point taken out of the middle,
  stops `check`, `point` and `export`. A cut past the last point, or one made together with the points that
  saw it, takes no key and leaves nothing to find inside the store; and whoever holds the folder also holds the
  keys, and can write a history again, points included. Either shows only against something that has left the
  store: a file given out earlier (`journal.py verify --earlier`), a time-stamp token someone else keeps, or a
  point anchored in a public log, where anyone can count the points of a deployment. Two such files show that
  there are two histories; their stamps show by when each existed, not which was written first.
- **Time can come from an authority.** A point brings every journal of a deployment under one root, and with
  `point --tsa` or `export --tsa` the program asks an authority for an RFC 3161 token over it; without them
  nothing is stamped, and a file says so. The token is evidence that the point, and through its hash tree every
  event under it, existed no later than the time in the token. It is checked as at that time, so it still
  verifies after the authority's certificate expires; revocation is not checked yet, so a token made with a key
  reported compromised since verifies as well. Times written by the program may run up to five minutes past
  the token; the token's time is the one that counts, and a point dated more than five minutes after its token
  is refused. In the EU
  a qualified electronic time stamp carries a presumption that its date and time are accurate and that the
  data bound to them are intact (eIDAS, Article 41(2)); any other stamp may not be refused as evidence solely
  because it is electronic or not qualified (Article 41(1)), and its weight is for the court. Elsewhere the
  local rules of evidence apply. tabla does not yet check whether a stamp is qualified.
- **Time can also come from Bitcoin.** With `--anchor`, a point is anchored in OpenTimestamps, which sees only a
  blinded hash and within hours puts it into a Bitcoin block, and in Sigstore's public log, which keeps the
  deployment's signature of the point for good. Once the block is there, the point existed before it, and no
  authority's word is taken for that; the log shows every anchored point of a deployment, with when it went in,
  to anyone who looks. Neither is a qualified time stamp, and the weight of each is for the court.
- **Each recipient gets the streams they may read.** Events lie in streams by the ground on which they are
  closed: legal privilege, without prejudice, confidential, third parties' personal data, a clean team, the
  buyer's drafts. Where a record in the file names one the recipient may not read, the file lists it as
  withheld, by id and stream only; records nothing in the file names are not listed. The record that names a
  withheld one is given whole and may say what the withheld one shows: read what you send. This is not a
  privilege log, and which recipient reads which stream is a default no lawyer has reviewed. tabla cannot yet
  record an access policy signed by a case's lawyer; until it can, an export to anyone but the team carries
  no privileged or without prejudice stream unless it is opened with its ground (`--open`), and no export is fit
  for disclosure.
- **A second reader.** `verify/verify.mjs` is a second implementation of the format, in JavaScript and without
  packages. It shares the specification and `schema/` with the first, and the vectors in
  `vectors/format-1.json` are generated by the first, so a fault in those would be shared by both. It does not
  check who issued a time-stamp, which log holds a point or which Bitcoin block has which merkle root, nor
  compare two files: for those, use `journal.py verify --ca`, `--rekor-key`, a Bitcoin node and `--earlier`.
  Each export is read back by the first reader before it is recorded as given; this catches a fault in
  writing, not one the writer and the reader share.
- **An erasure leaves a mark.** Erasing a record deletes from the store the body and salt of every event that
  carried it, in every stream, and the files no other record holds. The headers stay, so the chain still
  verifies, and so do the points and time-stamps made before; a reader sees that something was there and was
  erased. Copies the store cannot reach (exports already given, the YAML a case was imported from, backups and,
  until content is encrypted, the disk) are not erased; their recipients have to be told. While a hold is in
  force nothing is erased. Whether this meets Article 17 GDPR in a given case is for counsel.

The format is in [docs/event-format.md](docs/event-format.md); the eight kinds of record and the rules of both
sets are in [docs/evidence-model.md](docs/evidence-model.md).

## Where it stands

Built and run on every push:

- the journal: events, streams, points with their time-stamps asked for over HTTP and their anchors in
  OpenTimestamps and a Rekor log, exports that are read back before they are given, erasure, and the second
  reader, by edition 1.3 of the format;
- the records (actors, carriers, sources, acts, excerpts, claims, findings, uses) and both sets of checks;
- section 4 of the method, sampling: how many items to look at, what may be said afterwards, when to stop;
- the intake of a dispute kept as a folder: files copied in and hashed, their custody begun, quotations looked
  up in the text of each file (OCR for pictures where tesseract or a Mac's own Vision is there; neither is run
  on a push), what a model
  proposed counting for nothing until a person takes it over, and the manifest sealed with a time-stamp;
- the desk and its window, a page on this machine only, where a person adds files, corrects and enters claims
  and confirms them, each change a chained line of `history.jsonl`.

Next:

- Records go into a journal by import from YAML, and `project` writes them back out. The intake and the window
  work on a case folder: they write its YAML and a history of each change, which is chained but not signed or
  stamped, so whoever holds the folder can write it anew. A window that writes straight into the journal comes
  next; YAML then stays only as a format of exchange.
- A dispute is still checked in its folder, from YAML the examiner wrote, where its manifest and token lie:
  `journal.py check` refuses one, and the checks see that a fixity check is recorded, not that it was run.
- Encryption of content in the store, with the case key recovered by two holders of three. Until then, keep
  the folder on an encrypted disk.
- Keys are files beside the journal. One key, the examiner's, signs every event of a case, the program's
  checks and exports included; the deployment's key, also a file, signs every point and seals every export.
  Keys held in hardware, and a key of the program's own, come next.
- Points made, stamped and anchored every day without being asked, as well as at every export; stamped by two
  authorities in different countries, at least one of them qualified and checked against the EU trusted list,
  with the chain and its revocation status kept with the point; and witnesses that refuse a second history
  outright, where the log only shows it.
- An access policy for each case, signed by its lawyer, that the exporter and both readers follow in place of
  the default table: a privileged stream left out of a file on purpose, and said to be; without prejudice
  material given to a court by decision, as on costs; exports for disclosure, with native files, a load file
  (DAT/OPT) and a privilege log.
- A dispute is not put under a hold when it is opened: until it is, set one first (`journal.py hold STORE
  --ground …`) and erase nothing in a case that may come to court, where, in England and Wales, the duty to
  preserve begins once proceedings are in contemplation (PD 57AD, paragraphs 3.1 and 4).
- A stream is a label, not a decision on privilege: each closed record will carry its ground, its lawyer and a
  review status, and a record that relies on a closed excerpt will lie in that excerpt's stream.
- Some fields that are never erased (the case's title, a device's name, the ground of a hold or an erasure)
  can hold personal data; they will take codes or references instead.
- Branches, a second copy of a case and merges; PostgreSQL for a store shared by a firm; evidence records by
  RFC 4998.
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
- `tools/intake.py`: files into a dispute, with their hashes and custody; quotations looked up in the files; a
  person taking over what a model proposed; the manifest and its time-stamp. Only `seal --tsa` uses the
  network: it sends the manifest's hash, and nothing else, to that authority.
- `tools/desk.py`, `tools/window.py`: what a person does to the register of a dispute, and the window it is done in, a
  page on this machine only: add a file, correct a claim, enter a new one, confirm it, take it out. Each change to a
  claim is a line of `history.jsonl`, with what was there before and why it was changed; `desk.py verify CASE` says
  whether `claims.yaml` was changed past it. It also finishes a change the machine stopped in the middle of, and
  cannot tell that from a hand change to the claim of the last change, which it writes over without a word. The
  other records are not in the history: the sources, excerpts and proposed uses the window adds when it reads a
  file, the seal it makes again, and whatever `intake.py` or a hand changes. The history is not signed or stamped
  yet.
- `tools/say.py`, `tools/words/`: what a person reads in the window, in Arabic (from right to left), Chinese,
  English, French, Greek, Russian and Spanish. The reader chooses one in the page; until then it is the language
  of the case (`language` in `case.yaml`), else the one the browser asks for. What the desk itself writes into
  the records is written in the language of the case and stays as written; `window.py` prints in it too, and the
  other commands speak English. The translations were made by a language model and no lawyer has read them yet:
  corrections are welcome. One more language is one more file in `words/`, a line in `say.py` and one in
  `schema/case.schema.json`.
- `tools/texts.py`, `tools/mac_read.swift`: the text of each file, piece by piece (messages, mailboxes, slides,
  calendar entries), with OCR for pictures, so that quotations can be looked up in it. The text of a PDF comes
  from poppler (`pdftotext`, `pdftoppm`) and pictures are read by tesseract, on Linux, macOS and Windows alike.
  A Mac reads with its own Vision as well, through `mac_read.swift`, compiled once into the user's cache folder
  with `swiftc` (Xcode's command-line tools): where both are there both read, since each finds words the other
  misses, and where neither poppler nor tesseract is, the system's PDFKit and Vision do it alone. Pictures are
  read in the languages the case names in `file_languages`, or in its own and English; a picture in a language
  nothing here reads is said to be unread. In pictures Chinese is read in simplified characters; a picture of
  traditional ones is for a person to read. Vision does not read Greek, so with Greek among the languages a Mac
  needs tesseract (`brew install tesseract tesseract-lang poppler`). Quotations are compared without the marks
  of direction, vowel signs, stretched letters and letter forms of Arabic, and a Chinese quotation of three
  characters is long enough to look up. In a picture an accent on a Latin or Greek letter does not count either,
  and a letter may be read as its twin of another alphabet, a Greek capital A as the Latin one.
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
  time-stamping authority, passes the stricter set. Its token comes from an authority whose certificate the test
  gives from outside the case: the test shows how D4 works, not a time anyone else should trust. The intake, the
  desk and its window, and the reading of texts are tried on the same kind of case, with an invented story.

## Running it

```
pip install -r requirements.txt
python -m pytest tests
```

The window of a dispute. The case folder must already hold `case.yaml` (profile `dispute`, a title, an examiner who
is a person) and `evidence.yaml` with its actors, carriers and sources, the last two empty lists at first; a model
among the actors, or quotations it finds are not offered. `intake.py` takes files into it, but does not make it.

```
python tools/window.py CASE
```

It listens on 127.0.0.1:8377 and writes into the case folder its key (`.window-key`), `inbox/`, `texts/` with the
text of every file it read, `checks.json` and `history.jsonl`. None of these is in the manifest, and `texts/` is as
closed as the files themselves. The window holds the records in memory and writes them back whole: while it is
open, change the folder through it only, not by hand or with `intake.py`. With `--no-browser` it prints the
address with its key.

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

A dispute is checked in its folder, with the certificate of a time-stamping authority you trust, kept outside
the case:

```
python tools/check.py CASE --ca authority.pem
```

`intake.py seal --tsa URL --ca FILE` keeps a copy of that certificate in the case, for the record; the check does
not trust it. `seal --test` stamps with an authority made on the spot and thrown away, whose certificate exists
only in the case; the window, after each file it takes in, seals the case again the same way, if its stamp is such
a trial one. The check notes a trial stamp, by the flag or by the authority's name: it says nothing about when.
The window does not write over a real stamp, so a file taken in after one fails D1 until the case is sealed again.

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
| the uses aimed at each claim that may count (pass or degrade) | the verdict on it, confirmed or refuted, or the reason why there is none; and whether it holds only for a narrower claim. A use that passed carries the claim as stated. Where only degraded uses carry it, the verdict holds for the narrower claim they name, and the register prints that claim beside it (FPF A.10). A verdict is a rule applied to the records, not an expert's opinion |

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
