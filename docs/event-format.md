# The event format

Edition 1.2, 19 December 2026. It replaces the drafts 1.0 and 1.1; no data was ever kept in them.

An event is the only thing written into the journal of a case. Tables, search, reports and exports are built
from events and can be built again. This document fixes the bytes of an event and its hash, what is open to
every reader of it and what is closed by a commitment, how events are chained and brought under one root, how
they are signed, and what makes a sequence of them a case. What the records themselves mean is in
[evidence-model.md](evidence-model.md); an event only carries them.

It does not fix the tables built from a journal, the interface, how two copies of a case exchange events, or
which authority gives the time-stamps.

**The test of the format.** One event gives the same bytes and the same hash wherever it is kept, in two
implementations sharing no code. They are `tools/event.py` with `tools/state.py`, and `verify/verify.mjs`. The
vectors are in `vectors/format-1.json`.

## 1. An event

| Part | What it is |
| --- | --- |
| Header | A JSON object. Open to every reader of the journal it lies in. Its hash is the id of the event |
| Body | A JSON object: what is recorded. The header holds only a commitment to it |
| Salt | 32 random bytes, kept and given out only together with the body |
| Signature | The author's, over the id. Not part of the id |

The header has exactly these fields; `prev` is there from `seq` 1 on, and `merged` only in a merge.

| Field | What | Example |
| --- | --- | --- |
| `v` | the version of the format | `"tabla-event/1"` |
| `case` | the case: 16 random bytes in hex | `"9f2c…"` |
| `branch` | `main`, or 16 bytes in hex | `"main"` |
| `stream` | the ground on which the event is closed, section 5 | `"conf"` |
| `seq` | its number in the journal, from 0, without gaps | `41` |
| `prev` | the id of the event before it in the same journal | `"sha256:…"` |
| `merged` | the heads of the journals merged here | `["sha256:…"]` |
| `kind` | section 6 | `"record.put"` |
| `author` | the id of the key that signs | `"sha256:…"` |
| `recorded_at` | when it was written: UTC, milliseconds | `"2026-12-19T10:58:03.605Z"` |
| `clock` | where that time came from | `"device"`, `"ntp:time.example"` |
| `core` | the hash of the build that wrote it | `"sha256:…"` |
| `schema` | the version of the body's schema for this kind | `1` |
| `body` | the commitment to the body | `"sha256:…"` |

Why something was changed, and every judgement, lives in a body and never in a header.

## 2. Bytes

A value becomes bytes by RFC 8785 (JCS): keys in the order of their UTF-16 code units, no spaces, UTF-8. The
values allowed are fewer than JSON has:

- Text is in Unicode NFC. Text that is not is refused, not repaired: a hash must not depend on who repaired
  it. Text from people and documents is brought to NFC when it is entered. The bytes of files never are.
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
only in the body of the event that took it in.

## 4. Keys and signatures

ES256 over the 32 bytes of the id; the signature is kept as 64 bytes R ‖ S (RFC 7518, section 3.4):
`{"alg": "ES256", "key": "sha256:…", "sig": "…"}`. Only P-256, and only the one DER form of a key.

- The first event of a case is `case.create`, in the open stream. The key that signed it is declared by a
  `key.add` in the same stream. Every other event is signed by a key added before it was recorded.
- `key.revoke` names a moment; events the key signed from then on do not count.
- A key is held by a person, by the orchestrator, which signs what a model proposes, or by the core, which
  signs what the program does by itself. Only a person's key accepts a proposal. Nobody writes "who" by
  hand: it is read from the signatures.

This is a confirmation, not a qualified electronic signature (eIDAS, articles 3(12) and 25(2)).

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

In a deal the client is the buyer and the other side is the seller. "Decision" means: never by default, and
when it is given, the `export` says on what ground. The last three streams are for deals. **No lawyer has
checked this table yet**; until one has, every cell is a proposal.

**The rule of references.** A record may name another that every reader of its own stream can read. When it
must name one that is closed to some of them, it says so: `{"ref": …, "stream": "pd"}`. Its readers then know
that something is there and on what ground it is closed, and nothing else; the export lists it as withheld.
A closed record named without saying so is refused, so nobody gives its existence away by accident.

**The opening of a case is open**, and so is the record of its examiner: every recipient gets them. Nothing
else goes there by itself. In a deal that holds for public sources too: anyone may read a public register,
but that we looked there is ours to tell.

**Opening a stream.** `declassify`, in a stream with more readers, carries the header, the salt and the body
of the closed event. Anyone can check the body against the commitment, and the id against the header.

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
| `check.run` | the set that was run, the size and the root of each journal it ran over, whether it passed, what failed |
| `export` | to whom, which streams, under which point, the sha256 of the file, the check it had passed, what was withheld |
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
  given out in an export. Elsewhere it is welcome and not asked for. `reason` is text when every reader of the record may read it,
  otherwise `{"stream": "lpp-lit"}`, and the text lies in a `reason` event there.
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
python tools/journal.py point STORE --token answer.tsr
openssl ts -verify -data point.json -in answer.tsr -CAfile authority.pem
```

`recorded_at` is what the writer's clock said. Only the token proves that an event existed by a certain time,
and only if the authority is one the reader trusts for a reason outside the file. A certificate that comes
with the file proves nothing.

**An export** is one file of lines, each canonical JSON and ended by a line feed:

1. `{"pack": "tabla-pack/1", "case", "recipient", "streams", "deployment": {"id", "spki"}, "withheld"}`
2. `{"point", "signature", "token"}`, the token when there is one
3. for each stream, `{"journal": {"branch", "stream"}, "head": {"salt", "root", "size", "place"}, "proof"}`,
   where the proof shows the head under the point, and then its events, `{"event", "signature", "salt",
   "body"}`; an erased event has no salt and no body
4. `{"seal": signature}` over everything before it

A reader checks, in this order: that each line is canonical; the seal and the point; the shape, the id, the
commitment, the chain and the signature of each event; that the events make the root of their journal and the
journal lies under the point; the rules of sections 4 to 6; every reference. Then the reader compares the
key of the deployment with what the sender said by another way: no file can vouch for its own key.

Later exports hold everything earlier ones did, in place. Two of them show it by a consistency proof of RFC
9162 between the roots of the same journal.

## 8. Time inside a record

Times in bodies are data, and follow the evidence model: as precise as they are known, a time of day with its
zone. Intervals, "about", "on one of these days" and the Hijri calendar, drafted in 1.1 as their own shape,
wait for the next version of the model.

A time an import brings is what the source claims. The journal's own time is that of the import.

## 9. Erasure

`erase` names events, the records of which nothing is left, the ground, and who is told. The body and the salt
of those events are destroyed, with the files only they held. The headers stay, so the chain, the roots and
the points still hold, and a reader sees that something was there and that it was erased. Without its salt a
commitment cannot be tested against a guess.

- An event whose body is missing and that no `erase` names is a fault.
- Under a hold nothing is erased.
- What makes the journal whole is never erased: the opening, the keys, the numbers, the exports, the holds,
  the erasures, the conclusion.
- Copies already given out are out of reach; their recipients can only be told.

Whether this is erasure in the sense of the GDPR in a given case is a question for a lawyer (EDPB guidelines
02/2025 name the conditions).

## 10. Versions

`v` changes only when bytes or hashes do. Old events are never rewritten. A body may gain an optional field or
a kind without a new `v`; `schema` says which version of the shape an event was written to.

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

## Not done in this stage

- Encryption of bodies in the store and the recovery of the case key by two holders of three. Until then the
  folder belongs on an encrypted disk, and an erasure relies on the disk having kept no other copy.
- Keys in the Secure Enclave and by WebAuthn; a key is a file now.
- Branches, a second copy of a case, merges, witnesses.
- Evidence records by RFC 4998 and the renewal of time-stamps; the point in the C2SP checkpoint format.
- The dispute set still reads its manifest and token from the folder of the case, not from a point.
- PostgreSQL. The store is SQLite.
