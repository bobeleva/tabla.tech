# The event format

Edition 1.3, 21 December 2026. It adds anchors to the point of an export (section 7): a file without them is
what it was in edition 1.2, which replaced the drafts 1.0 and 1.1; no data was ever kept in those.

An event is the only thing written into the journal of a case. Tables, search, reports and exports are built
from events and can be built again. This document fixes the bytes of an event and its hash, what is open to
every reader of it and what is closed by a commitment, how events are chained and brought under one root, how
they are signed, and what makes a sequence of them a case. What the records themselves mean is in
[evidence-model.md](evidence-model.md); an event only carries them.

It does not fix the tables built from a journal, the interface, how two copies of a case exchange events, or
which authority gives the time-stamps.

**The test of the format.** One event gives the same bytes and the same hash wherever it is kept, in two
implementations that share no code, and one file gets the same verdict in both. They are `tools/event.py` with
`tools/state.py`, and `verify/verify.mjs`. The vectors are in `vectors/format-1.json`: bytes, hashes, trees, and
whole files, sound and not.

## 1. An event

| Part | What it is |
| --- | --- |
| Header | A JSON object. Open to every reader of the journal it lies in. Its hash is the id of the event |
| Body | A JSON object: what is recorded. The header holds only a commitment to it |
| Salt | 32 random bytes, kept and given out only together with the body |
| Signature | The author's, over the id. Not part of the id |

The header has exactly these fields; `prev` is there from `seq` 1 on, and only then.

| Field | What | Example |
| --- | --- | --- |
| `v` | the version of the format | `"tabla-event/1"` |
| `case` | the case: 16 random bytes in hex | `"9f2c…"` |
| `branch` | `main`; there are no others in this stage | `"main"` |
| `stream` | the ground on which the event is closed, section 5 | `"conf"` |
| `seq` | its number in the journal, from 0, without gaps | `41` |
| `prev` | the id of the event before it in the same journal | `"sha256:…"` |
| `kind` | section 6 | `"record.put"` |
| `author` | the id of the key that signs | `"sha256:…"` |
| `recorded_at` | when it was written: UTC, milliseconds; later than any event of the case before it | `"2026-12-19T10:58:03.605Z"` |
| `clock` | where the time of the command came from; `held`, when the clock stood far behind the last event and the time was carried on from that | `"device"` |
| `core` | the hash of the build that wrote it | `"sha256:…"` |
| `schema` | the version of the body's schema for this kind | `1` |
| `body` | the commitment to the body | `"sha256:…"` |

Why something was changed, and every judgement, lives in a body and never in a header.

**A case has one order**, whatever journals its events lie in: that of `recorded_at`, which grows with every
event. Each event is allowed by the ones before it in that order: a hold in one journal forbids an erasure in
another. A reader who was given some of the journals puts them together in the same order.

The events of one command follow its first by steps of one to nine milliseconds, drawn at random, and an import
writes journal by journal. Otherwise the gaps in one journal would count the events of another. A command that
goes back and forth between streams can still leave a gap wider than nine, and whoever reads one of them then
knows that something was written in between, not what or where.

## 2. Bytes

A value becomes bytes by RFC 8785 (JCS): keys in the order of their UTF-16 code units, no spaces, UTF-8. The
values allowed are fewer than JSON has:

- Text is in Unicode NFC. Text that is not is refused, not repaired: a hash must not depend on who repaired
  it. Text from people and documents is brought to NFC when it is entered, and an import says what it
  changed. The bytes of files never are.
- Every character is one that Unicode 15.1 assigns. NFC is settled only for assigned characters, and two
  readers with different versions would disagree about the others. `schema/unicode.json` lists what later
  versions added.
- Numbers are integers, at most 2^53 − 1 either way. There are no fractions, no exponents and no −0.
- There is no `null`: a field that has no value is not there.
- Nesting is at most 64 deep.

**Bytes are accepted only when they are the canonical form of what they say.** A reader parses them, writes
the value again and compares. That one rule refuses a repeated key, another order of keys, spaces, `1e3`,
`-0` and needless escapes, without a parser of its own.

Two shapes of object are reserved. An object of such a shape is that thing and nothing else, and one that
almost fits is refused:

- `{"ref": "<32 hex>"}` names a record by its id; `{"ref": …, "stream": "pd"}` names one that is closed to a
  reader of this event (section 5).
- `{"decimal": "1234.50"}` is a number with a fraction, kept as it was written. The currency is a field of
  its own.

A quotation that looks like either stays a quotation, because it is text and they are objects.

Digests and ids are lower-case hex; a digest is written `sha256:` and 64 digits, so that a later version can
name another function. Salts, keys and signatures are base64url without padding.

## 3. Hashes

H(label, data) = SHA-256( UTF-8("tabla/v1/" + label) ‖ 0x00 ‖ data )

| Label | Over | Gives |
| --- | --- | --- |
| `event` | JCS(header) | the id of the event |
| `body` | salt ‖ JCS(body) | the commitment in the header |
| `key` | the public key: SubjectPublicKeyInfo, DER | the id of the key |
| `journal` | JCS({case, branch, stream}) | the id of the journal, 32 bytes |
| `head` | salt ‖ journal id ‖ root ‖ size (8 bytes, big-endian) | a leaf of the deployment's tree, 32 bytes |
| `point` | JCS(point) | the id of the point |
| `pack` | every byte of an export before its seal | what the seal signs |
| `core` | a manifest of the code and the schemas, `sha256  path` a line | the build |

Trees follow RFC 9162, section 2.1, to the letter: a leaf is SHA-256(0x00 ‖ data), a node SHA-256(0x01 ‖ left ‖
right). The data of a leaf are the 32 bytes of an event's id, or the 32 bytes of a head.

A file in the store is named HMAC-SHA-256(the case's file key, sha256 of the file). Its plain sha256 stands
only in bodies: of the event that took it in, and of those that checked it since. They are erased with it.

## 4. Keys and signatures

ES256 over the 32 bytes of the id; the signature is kept as 64 bytes R ‖ S (RFC 7518, section 3.4):
`{"alg": "ES256", "key": "sha256:…", "sig": "…"}`. Only P-256, and only the one DER form of a key.

- The first event of a case is `case.create`, in the open stream. The key that signed it is declared by the
  first `key.add`, which it signs too. Every other event is signed by a key added before it.
- `key.revoke` names the moment the key was lost. The last key of a person is never revoked, because nobody could
  write to the case again: first add the new key, then revoke the old one. From the revocation on, the key
  signs nothing. What it signed
  between the loss and the revocation stays, since nobody can say whose hand it was, and a reader is told:
  take its word only where a later event of another key repeats it.
- A key is held by a person, by the orchestrator or by the core. The orchestrator signs what a model proposes,
  and what was sent to a model. The core signs what the program does by itself: checks, exports, imports,
  numbers, access. Everything else is signed by a person, who signs anything but a model's proposal. Nobody
  writes "who" by hand: it is read from the signatures.

A signature made with a person's key is an electronic signature in the sense of eIDAS Article 3(10). The keys
of the program, of the orchestrator and of the deployment belong to no natural person (Article 3(9)): what they
sign is not a signature, and, where a legal person runs the deployment, at most an electronic seal (Article
3(24), (25)). Neither may be refused as evidence solely because it is electronic or not qualified (Articles
25(1), 35(1)), and neither carries a presumption of who made it: they are not qualified signatures or seals
(Articles 3(12), 3(27), 25(2), 35(2)). A signature is written with the low S of the two that hold; see "Not
done in this stage".

## 5. Streams

The ground on which an event is closed decides the journal it lies in: a journal is one (case, branch,
stream). An export is made for one recipient and takes only the streams that recipient may read.

| Stream | Ground | Team | Client | Counsel | Expert | Other side | Court |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `open` | none | yes | yes | yes | yes | yes | yes |
| `lpp-advice` | privilege: advice | yes | yes | yes | no | no | no |
| `lpp-lit` | privilege: preparing for a dispute | yes | yes | yes | no | no | no |
| `wp` | without prejudice | yes | yes | yes | no | yes | no |
| `conf` | confidential: an NDA, a trade secret | yes | yes | yes | decision | decision | decision |
| `pd` | personal data of third parties | yes | decision | yes | decision | decision | decision |
| `expert-draft` | an expert's draft | yes | yes | yes | yes | no | no |
| `court` | an order of the court | decision | decision | decision | decision | decision | yes |
| `view-only` | may be read and not copied | yes | decision | decision | decision | yes | decision |
| `clean-team` | only for named people | decision | no | yes | decision | yes | decision |
| `buyer-draft` | work for the buyer before the report is delivered | yes | no | decision | no | no | no |
| `log` | who was given what, what was checked, what was imported | yes | no | no | no | no | decision |

In a deal the client is the buyer and the other side is the seller. "Decision" means: never by default, and
when it is given, the `export` says on what ground. `view-only`, `clean-team` and `buyer-draft` are for deals.
**No lawyer has
checked this table yet**; until one has, every cell is a proposal.

**The rule of references.** A record may name another that every reader of its own stream can read. When it
must name one that is closed to some of them, it says so: `{"ref": …, "stream": "pd"}`. Its readers then know
that something is there and on what ground it is closed, and nothing else; the export lists it as withheld.
A closed record named without saying so is refused, so nobody gives its existence away by accident.

**The opening of a case is open**, and so is the record of its examiner: every recipient gets them. Nothing
else goes there by itself. In a deal that holds for public sources too: anyone may read a public register,
but that we looked there is ours to tell.

**What was done with a case is not told to those it was done for.** `export`, `check.run` and `import` lie in `log` and
nowhere else. Were they among the records, the seller would read who else was given a file and on what ground,
how many events the closed journals hold, and the hashes of files it could guess at.

**Opening an event.** `declassify`, in a stream with more readers, carries the header, the signature, the salt
and the body of the closed event. What its reader can check: the content is what the header committed to, the
shape is right, it could lie where it says it lies, and a key of this case signed it that was there at that time
and may sign such events. A record it names is seen as from its own stream, and the
export lists it as withheld. What its reader cannot check without the closed journal: that the event lies in
it, and when it was written. A sender who holds the keys could sign one today and date it back. Where that
matters, someone who may read that journal has to look: a reader who has it refuses an event it does not hold.

What a recipient learns of a journal they may not read: in this stage, nothing. It is one opaque leaf among
the others under the point. The levels above that (how many events and when, then their headers) are left to
a later stage.

## 6. Kinds of event

The shape of each body is in `schema/journal.schema.json`, and a reader checks it. An event lies in the stream
of the record it is about.

| Kind | What it says |
| --- | --- |
| `case.create` | title, target, the set of checks (deal or dispute), sample, public, examiner, zone, the method and its version, the home deployment, the default stream |
| `key.add`, `key.revoke` | the register of keys |
| `custody.receive` | a carrier. With `file`: sha256, size, the name in the store, other hashes. Or with `seen`, when the original stays where it is: who holds it, how it was looked at (examine, interview, test), when, by whom, who was present. One of the two, never both |
| `custody.event` | what happened to a carrier since: one kind, with the PREMIS type inside |
| `record.put` | a record or its next version, whole: actor, request, source, act, excerpt, claim, finding, use, input, report. A finding may name the item of the method it answers |
| `record.retract` | a record withdrawn |
| `reason` | why an event was written, when not every reader of it may know |
| `number.assign` | the number people print: X18, K7 |
| `check.run` | the set that was run, the size and the root of each journal it ran over, whether it passed, how many times each rule failed. Numbers and no words: what a check says about a record may quote it |
| `export` | to whom, which streams, under which point, the sha256 of the file, the last check if it passed over exactly what the file is made from, what was withheld. Written when the file is whole on the disk, and before it gets its name |
| `case.conclude` | how it ended, and what is owed from then on: return, destroy, keep or hold, each with its ground and term |
| `hold.set`, `hold.release` | a legal hold |
| `erase` | section 9 |
| `declassify` | section 5 |
| `access` | closed material read, or sent to an AI provider, and the agreement that allows it |
| `ai.propose`, `ai.accept` | what a model offered, and a person accepting one record of it, changed or not |
| `import` | records brought in from elsewhere: the files, their hashes, the rule and its version |

`branch.create`, `merge`, `conflict`, `conflict.resolve` and `import.propose` belong to the stage in which a
case has more than one copy. They are not written yet, and a reader refuses them.

### Records

- The id of a record is 16 random bytes. It never changes. The number is given by an event of its own, once,
  and is never given to another record.
- A record stays in the stream and of the type it was made in.
- A new version names the version it replaces (`prior`). If that is no longer the one that stands, the event
  is refused: two people cannot overwrite each other without noticing.
- **A reason** is required when a new version changes a quotation, the date of an act, or the polarity or
  the disposition of a use; when a record is withdrawn; and when the version it replaces has already been
  given out in an export. Elsewhere it is welcome and not asked for. `reason` is text when every reader of the
  record may read it, otherwise `{"stream": "lpp-lit"}`, and the text lies in a `reason` event there, which
  names this event. A `reason` may also be given later, in the stream of the event it explains. Once a reason
  in a stream was erased, a reader of it can no longer tell which event it belonged to, and lets one claim of
  a reason there pass for each. That an export came before can be seen only by someone who reads `log`; a recipient sees
  it by comparing two files (section 7).
- What happened to a carrier is not rewritten; another event is added.

`input` and `report` are not in the drafts. The figures of a report follow from things that are neither
evidence nor findings: a rate per engineer-month, revenue by line, the options compared. An `input` holds
one such table. A `report` holds its name and the date its conclusions speak for; a case may have several.

## 7. Points and exports

**A point** brings every journal of a deployment under one root:
`{"v": "tabla-point/1", "deployment", "seq", "prev", "at", "root", "size"}`, signed by the deployment's key.
Its leaves are the heads of the journals, each under salt that is new at every point, in the order of
HMAC-SHA-256(a key of the deployment, journal id). So a point shows neither whose cases there are nor how
many events they hold, nor whether anything was written since the last one; it does show how many journals.

**The time-stamp** is an RFC 3161 token over SHA-256 of the canonical bytes of the point:

```
python tools/journal.py point STORE > point.json
openssl ts -query -data point.json -sha256 -cert -out point.tsq
python tools/journal.py point STORE --token answer.tsr --ca authority.pem --at 12
```

The point goes to the authority and its answer comes back later, when there may be newer points: `--at` is the
`seq` of the one that was sent. The store keeps a token only once openssl has verified it, because a point takes
one, and for good. `export --at` then makes a file at that point, with its token.

Or the program asks the authority itself, over HTTP as RFC 3161 says, and keeps the token once openssl has
verified it:

```
python tools/journal.py point STORE --tsa https://tsa.example --ca authority.pem
python tools/journal.py export STORE client report.jsonl --tsa https://tsa.example --ca authority.pem
```

`export --tsa` makes a new point, has it stamped and sends the file at that point; if the authority gives no
token that verifies, nothing is given and no point is kept. The program asks only over http or https, and
takes an answer only if it carries the nonce of its own query.

Before a point is made or a file is written, the store checks that every journal still holds what each point
saw of it, and that the points run without a gap: a journal cut short, or a point taken out of the middle,
stops both. Points taken out from the end together with the events they saw leave no gap; that shows only
against a file given out earlier. Each export is read back by the first reader before it is recorded; this
catches a fault in writing, not one the writer and the reader share.

A token is read as strict DER: granted, signed by somebody, a TSTInfo over SHA-256 with its time in UTC. It is
verified against the authority's certificate as at the token's own time, so it still verifies after that
certificate has expired. Revocation is not checked yet, so a token made with a key reported compromised since
verifies as well. An openssl that cannot check as at a time (`-attime`) is refused, never asked about the
present instead. A point dated more than five minutes after its own token is refused: its clock was wrong.

`recorded_at` is what the writer's clock said. Only the token proves that an event existed by a certain time,
and only if the authority is one the reader trusts for a reason outside the file. A certificate that comes
with the file proves nothing.

**Anchors** put a point where the deployment cannot take it back, and where nobody's word is taken for when it
existed:

```
python tools/journal.py point STORE --tsa https://tsa.example --ca authority.pem --anchor
python tools/journal.py anchor STORE --upgrade
python tools/journal.py verify report.jsonl --ca authority.pem --rekor-key rekor.pub
```

- *OpenTimestamps.* The SHA-256 of the canonical bytes of the point, the hash the token is over, goes to the
  calendars only after a random nonce is added to it, so a calendar learns nothing of the point. A calendar
  puts what it is given into a Bitcoin transaction within hours; `anchor --upgrade` fetches the path from the
  point to that block's merkle root, and asks only calendars of OpenTimestamps and of the operators its client
  knows, over https. The proof is kept as OpenTimestamps writes it (a detached timestamp file, major version 1),
  so `ots verify` reads it as it is. Once it reaches a block, the point existed before that block was mined,
  and nobody has to be trusted for that: a reader checks that the proof is over this point, follows it to a
  merkle root, and looks the block up in a Bitcoin node or explorer of its own.
- *A transparency log.* The deployment's signature of a point is over its 32-byte id, and Rekor's
  `hashedrekord` holds a signature over the SHA-256 of what was signed: the same signature goes in as it is,
  with the deployment's public key, and nothing is signed again. The log keeps it for good, in a tree anyone
  can check (RFC 6962), and answers with an inclusion proof, a checkpoint it signs (a C2SP signed note) and a
  signed promise of the time it took the entry in. A reader checks that the entry is of this point and under
  the deployment's key, and lies under the root its proof names; with the log's public key, from a source of
  its own (`--rekor-key`), it checks the checkpoint, the promise and the time. A point dated more than five
  minutes after the log took it in is wrong.

A new point and its anchors are kept together, or not at all, and the log is asked last: it keeps for good
whatever it takes in, so it takes in only what the store keeps. `export --anchor` keeps its point and its
anchors before it makes the file, and if the file then cannot be given, the point stays.

What the log shows, and to whom. Every anchored point stands in a public log under the deployment's key, with
the time it went in, and anyone can list them (`rekor-cli search --public-key`). A second history whose points
were anchored too stands beside the first, under the same key: whoever counts more entries of a deployment
than its points has found it. The log does not refuse a second history; it shows one to whoever counts, and
points that were never anchored show nothing there. What anyone learns from it is that the deployment made a
point, and when; not whose case, nor what is in it.

**An export** is one file of lines, each canonical JSON and ended by a line feed:

1. `{"pack": "tabla-pack/1", "case", "recipient", "streams", "absent", "deployment": {"id", "spki"}, "withheld"}`.
   `absent` names the streams this recipient reads by default and this file does not hold: the sender's word
   that there is nothing there for them. Until a case carries an access policy signed by its lawyer, the
   program gives `lpp-advice`, `lpp-lit` and `wp` to nobody but the team without a decision and its ground in
   `opened`, whatever the table of section 5 allows; it refuses the export rather than leave them out, so
   `absent` stays true. `withheld` is the records that events in the file name and the file
   does not hold, each by its id and its stream; not by number or type, which would tell what they are
2. `{"point", "signature", "token", "anchors"}`, the token and the anchors when there are any; `anchors` is
   `{"ots", "rekor"}`: the OpenTimestamps proof in base64url, and the log's entry with the fields a reader needs
3. for each stream, `{"journal": {"branch", "stream"}, "head": {"salt", "root", "size", "place"}, "proof"}`,
   where the proof shows the head under the point, and then its events, `{"event", "signature", "salt",
   "body"}`; an erased event has no salt and no body
4. `{"seal": signature}` over everything before it

A reader checks that each line is canonical and of its shape, down to the last field; the seal, the point, and
that the token is over it; the shape, the id, the commitment, the chain and the signature of each event; that
no event is dated after the point, the events make the root of their journal, and the journal lies under the
point; the rules of sections 1 and 4 to 6, event by event in the order of the case; every reference; `absent`
and `withheld`; that the deployment is the one the case names as its home. Words from the file are printed so
that they cannot pass for the reader's own.

Three things no reader can tell from the file, and the notes of both say so:

- **Whose key it is.** Compare the key of the deployment with what the sender said by another way. Somebody else
  can cut a file short and seal it with a key of their own, and then only the home of the case is wrong.
- **Who gave the time-stamp, and which log holds the point.** `journal.py verify --ca` asks openssl, with a
  certificate you trust for a reason of your own, and `--rekor-key` checks the log's signatures with its key.
  Which Bitcoin block has which merkle root, a Bitcoin node of your own says. The second reader only sees that
  the token and each anchor are of this point.
- **Whether it is the only history.** The leaves under a point are opaque, so a sender could keep two journals of
  one case and show each to somebody else, under one point and one token. A file cannot show that. Two files
  can: `journal.py verify NEW --earlier OLD` finds the journals of the old file in the new one, in place, with a
  reason for every version replaced, sees that the two points follow each other, and names the journals it
  had nothing to compare with. Two recipients who suspect it compare the roots of the journals they share.
  Where the points are anchored in a log, anyone can count them there, as above.

Nothing says that a file is the latest. It says its point, and the sender says whether there is a later one.
The number of a point does show how many the deployment has made, and every export makes one.

An old point cannot be exported once something under it was erased: the file would give out what is gone. Nor
once something under it was replaced without a reason; a `reason` given since will do. So a correction made
while a point is away for its time-stamp is explained, and an erasure takes a new point and a new time-stamp.

## 8. Time inside a record

Times in bodies are data, and follow the evidence model: as precise as they are known, a time of day with its
zone. Intervals, "about", "on one of these days" and the Hijri calendar, drafted in 1.1 as their own shape,
wait for the next version of the model.

A time an import brings is what the source claims. The journal's own time is that of the import.

## 9. Erasure

`erase` names events of its own journal, the records of which nothing is left, the ground, and who is told. The
body and the salt of those events are destroyed, with the files only they held. The headers stay, so the
chain, the roots and the points still hold, and a reader sees that something was there and that it was erased.
Without its salt a commitment cannot be tested against a guess.

Content is rarely in one place. To erase a record the store takes every version of it, what happened to it as
a carrier, the reasons of its changes wherever they lie, what models proposed for it, accepted or not, the
events in which it was opened to others, and, if an import brought it, the hashes of the files it came from. An
`erase` is written in each journal that held any of it, `log` among them. Other events that name it may
quote it: the store lists them, proposals and `access` too, and a person looks.

Then the copies of the erased files are removed and the log of the database is folded away. What is to go is
written down with the `erase`, so an erasure that was cut short is finished when the store is next opened.
Nothing else is ever removed. A file no event names may be the trace of a crash, and may be evidence whose
journal was put back from an older copy: the store names it and leaves it to a person, and it does not open
at all when the files of a case are there and the journal is empty or gone.

- An event whose body is missing and that no `erase` names is a fault.
- An event an `erase` names, with its body still in the file, is a fault as well.
- Under a hold, in whatever stream, nothing is erased.
- What makes the journal whole is never erased: the opening, the keys, the numbers, the exports, the checks,
  the holds, the erasures, the conclusion.
- Copies already given out are out of reach; their recipients can only be told.

Whether this is erasure in the sense of the GDPR in a given case is a question for a lawyer (EDPB guidelines
02/2025 name the conditions).

## 10. Versions

`v` changes only when bytes or hashes do. Old events are never rewritten. A body may gain an optional field or
a kind without a new `v`; `schema` says which version of the shape an event was written to.

## What edition 1.3 changes

Decided by Anastasia Bobeleva on 21 December 2026: each point is anchored by a time-stamping authority,
OpenTimestamps and a transparency log. A token says when a point existed on an authority's word; a
second party has to keep each point, so that a history written again shows.

| It was | Now |
| --- | --- |
| a point carries at most a token | a point may carry anchors: an OpenTimestamps proof and an entry of a Rekor log |
| a history written again with the deployment's keys showed only against an earlier file | it also shows to whoever counts the deployment's points in the log |
| a reader of 1.2 | refuses a file with anchors, as a reader refuses any field it does not know |

## What edition 1.2 changes

Decided by Anastasia Bobeleva on 19 December 2026: the architecture is accepted; a request is a record with versions;
events of a carrier are one kind with the type inside; a deal has three streams of its own.

Found by carrying Project Bletchley through the journal, and by setting two readers against each other:

| The draft said | What happened | Now |
| --- | --- | --- |
| taking in a carrier needs its hash | in a deal the original can almost never be taken out | `seen` instead of `file` |
| a reference into a closed stream is forbidden | eight records under personal data made the whole memo unexportable to the buyer it is for | a reference may name the closed stream |
| public carriers are open | the seller would see where we looked | in a deal, only the opening of the case is open |
| decimals are text | text and number could not be told apart on the way back | `{"decimal": …}` |
| a record names another by its id | a quotation could be taken for a reference | `{"ref": …}` |
| five types of record | the memo's figures follow from tables that are none of them, and the date of the conclusions is not known when a case is opened | `input` and `report` |
| each edit has its reason | the history turns into noise | the list in section 6 |
| strict parsing rules, one by one | — | one rule: canonical or refused |
| a vector with U+FB33 | that letter has no NFC form of its own, so the vector could not exist | U+FEFB |

Found on the same day, before anything was kept in the format:

| It was | What happened | Now |
| --- | --- | --- |
| each journal has its own order | a hold in one and an erasure in another could be read in an order they were not written in, and the store refused to open | one order for the case, by a `recorded_at` that always grows |
| an event lies in the stream of its record | exports and checks told the client of the closed journals | the `log` stream |
| `declassify` shows header, salt and body | an invented event passed | the signature is there too, and what it does not prove is said |
| erasing a record | its words stayed where it had been opened, explained, proposed or checked | all of them, in every stream |
| `withheld` was the sender's word | it told numbers and types, and could say anything | ids and streams, rebuilt by the reader |
| a file is checked by itself | two histories fit under one point | `--earlier`, and the limit is named |
| shapes of bodies only | the two readers disagreed on thirteen files | shapes for every line, and the thirteen are vectors |

And on a second pass, over the answers to the first:

| It was | What happened | Now |
| --- | --- | --- |
| only exports, checks and imports lie in `log` | nothing of an imported case could be erased | `erase` lies wherever the content was |
| what no event names is removed at opening | an older copy of the journal, put back, cost the evidence taken in since, hold or no hold | only an erasure removes, and only what it named |
| a busy clock adds one millisecond | the gaps told the client of every closed event | random steps, and an import writes journal by journal |
| a token is whatever is over the point | one reader took tokens nobody had signed | one strict reading in both, and the store asks openssl first |
| any key may be revoked | revoking the only one closed the case for good | the last key of a person stays |

## Not done in this stage

- Encryption of bodies in the store and the recovery of the case key by two holders of three. Until then the
  folder belongs on an encrypted disk, and an erasure relies on the disk having kept no other copy.
- Keys in the Secure Enclave and by WebAuthn; a key is a file now.
- Branches, a second copy of a case, merges. Witnesses that cosign the points of a deployment (C2SP
  tlog-witness) and refuse a second history outright, where a log only shows it.
- The log is Rekor's API v1. Its key comes from the reader; nothing fetches it from Sigstore's trust root
  (TUF), and Rekor v2, which signs no time and has no search, is not read yet. Nothing counts the entries of a
  deployment in the log yet: `rekor-cli search` does it by hand.
- Points are anchored when someone asks: nothing makes and anchors a point every day on its own.
- Evidence records by RFC 4998 and the renewal of time-stamps; the point in the C2SP checkpoint format.
- The dispute set still reads its manifest and token from the folder of the case, not from a point, so a dispute
  is checked in its folder and `journal.py check` refuses it.
- Nothing stops a clock that ran ahead: every later event is dated after it. A time-stamp shows it, for a point
  dated more than five minutes after its token is refused.
- Signatures are written with the low S. Readers of this edition still take the high S, which journals
  written before carry; trees and points cover ids, not signatures, so the other form changes nothing they
  hold. A file, though, is named in its `export` event by its sha256, and its seal can be put in the other
  form without the key: both readers say so when they meet a seal in its high-S form. The next edition
  refuses it, and names a file by the hash of its lines before the seal.
- A token is verified against the certificate the reader names, as at the token's time; the chain and its
  revocation status at that time are not kept with the point yet, and nothing checks that the authority is
  on the EU trusted list.
- A clock that ran ahead also blocks stamping: until real time passes its last event, no point of the store
  can be stamped.
- A `merged` field, other branches and the kinds that come with them are refused, not skipped.
- PostgreSQL. The store is SQLite.
