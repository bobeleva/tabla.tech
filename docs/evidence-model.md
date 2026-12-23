# The evidence model

A reference to evidence has to be reopened by someone else and disputed by the other side. tabla keeps
eight kinds of record for that, and checks them under one of two sets: **deal**, for technical due
diligence, and **dispute**, for evidence that may go to court. The records are the same in both; what
fails the check differs.

The model draws on the FPF Library (snapshot of 17 December 2026, commit 234a2d8 of ailev/FPF; the verdicts on
19 December, commit 4d7650a), the addressing that archives and libraries use, and the rules courts and forensic
regulators set for exhibits and expert reports. The sources are listed at the end. No lawyer or forensic
examiner has reviewed it.

## Eight kinds of record

| Record | File | Required | When needed |
| --- | --- | --- | --- |
| Actor (`P`) | `evidence.yaml` | name; kind: person, group, company, system, tool, model | side, role |
| Carrier (`C`) | `evidence.yaml` | kind: file, folder, repository, paper, live_system, record; media type and sha256 for a file we hold, or `seen` for one we looked at and hold no copy of: who holds it, how, when and by whom it was looked at; from whom, by which route, when and by whom it was obtained; original, or derived and from what; access | the file in the case, part of what, who made it, who holds a closed original and how the other side gets it, the moment a live system was looked at |
| Source (`E`) | `evidence.yaml` | what it is; its edition or the moment it describes; the carriers that carry it | what it is about, how many conversations it records |
| Act (`T`) | `acts.yaml` | kind: said, wrote, approved, issued, did, probed, refused; who; when, or that it is unknown; where it is recorded; established, or a candidate known only from its record | to whom, by which channel, about what; for a probe, the rivals it tells apart, when they were declared and what each predicts |
| Excerpt (`X`) | `excerpts.yaml` | carrier, source, the address inside the carrier, the text word for word | translation and who made it, who transcribed it |
| Claim (`K`) | `claims.yaml` | text, kind (state, forecast, count), the act it is made in, the excerpt where it stands | the findings it bears on, what the report prints against it, what would refute it or why nobody can say, the requests it waits for, the verdict, and the narrower claim it holds for where only degraded uses carry it; in a dispute, whether it is material, to which issue, whom it favours and who contests it, and the number the parties know it by |
| Finding (`F`, `S`) | `findings.yaml` | title, kind (observation, analysis, version, evaluation, categorical), author, routes into the deal | rivals, the two propositions of an evaluation, reliance while another workstream has yet to confirm it |
| Use (`U`) | `uses.yaml` | excerpt, target (a claim or a finding), polarity (supports, refutes, limits, neutral), one sentence on what it shows, who recorded it and when; a disposition where it supports or refutes a claim or bears on a finding that goes into the price; for a degraded use of a claim, the narrower claim it carries | scope, window, limit, the live alternative, why an absence would have left a trace |

Requests (`R`) and carrier events (`V`) complete it. Events follow the PREMIS event types: ingestion,
message digest calculation, fixity check, replication, redaction, transfer, capture; each has who,
when, the tool and the outcome. `case.yaml` says which set applies, whether the case is a fictional
sample, whether its folder is public, the zone its dates are read in, and the date of the conclusions.

There is no record of "a piece of evidence" that stands for everything at once. FPF keeps apart the
carrier, what it holds, the act that made it, and what a use of it shows (A.2.4, A.2.9, A.10); archives
do the same with the item, the work and the instantiation (RiC-CM, IFLA LRM). A use is never a generic
"proves" edge (A.10:4.4): it says which way it points and what exactly it shows.

The disposition is FPF's reliance disposition (A.10): pass, degrade, abstain, reopen, evidence-needed,
assurance-needed, blocked-current-use. A finding that waits for another workstream carries a reliance:
what may be done with it now, to name it and to price it, and what it awaits.

## Addresses

An excerpt's `at` follows the W3C Web Annotation selectors: a page, a path with lines at a revision (what
a SWHID records for code, ISO/IEC 18670), a sheet and rows, a query, a media time range, an image region
(IIIF `xywh`), a message id, the UID of a calendar entry, a quote with its prefix and suffix, or a search: tool, scope, patterns.
`whole: true` addresses the carrier itself, and is allowed only for a use about the carrier.

## Times

A time is written as precisely as it is known: `2026`, `2026-11`, `2026-11-06`, or a time of day with its
zone, `2026-11-06T11:20+01:00`. A time of day without a zone is refused. Dates are read in the zone
`case.yaml` names; without one, a date may be in any zone. Two times conflict only when one lies wholly
before the other, so an imprecise time never fails a check it might pass.

## The verdict on a claim

There are two verdicts, **confirmed** and **refuted**. Only uses with the disposition pass or degrade count.
Supports and refutes are first told apart by scope: a refuted scope makes the claim refuted, and a supported
one confirmed. Several excerpts of one source count as one (C.2.2:4.3), and the check says so.

A use that passed carries the claim as it is stated. A degraded one carries only a narrower claim, and names
it (`narrows`): in FPF a degraded use supports a named narrower use and no more (A.10), and degrade narrows the
claim rather than adding a verdict of its own (C.37). So where no use that passed carries the verdict, it holds
only for the narrower claim, which the claim names in `narrowed` and the register prints beside the verdict. A
refutation is carried as stated by one refuted scope with a use that passed; a confirmation, by such a use in
every scope. The check says when `narrowed` is missing, or stands where a passed use carries the claim.

Without a verdict, the record says why:

| Value | Why there is no verdict |
| --- | --- |
| `inconclusive` | Within one scope the evidence goes both ways. It stays so until a person settles which use holds. |
| `not_testable` | Nobody can write what would be observed if the claim were false; `not_testable` says why. It goes back to whoever made it, to be restated. |
| `access_refused` | What the claim waits for (`awaits`) was asked for and not received. |
| `not_checked` | Nothing that counts has been found yet. |

A testable claim says in `refuted_if` what would be observed if it were false, and says it before the evidence
is read. `refuted` and `inconclusive` are values of evidence status in FPF, and an inconclusive claim is not a
false one (F.10:4.5); when deciding facts are missing, FPF withholds the verdict and reports what remains to be
checked (F.10:4.2). So none of the four values above says that the claim is false.

## Checks

### Hard, in both sets

1. Every use has an excerpt with an address and its text. The whole carrier is an address only for a use
   about the carrier.
2. Every use has a polarity and one sentence on what it shows. A use that supports or refutes a claim, or
   bears on a finding that goes into the price, has a disposition; a degraded one that supports or refutes a
   claim names the narrower claim it carries.
3. Every file has a sha256, and a file kept in the case hashes to it. A file that was seen and not kept, as in
   a data room nothing may leave, says who holds it instead. A fictional sample has no files; the check skips
   hashes and says so in a note.
4. A derived carrier names what it was made from: another carrier, the system it was exported from, the
   act it records, or none, with the reason. A record made from something else names who made it.
5. Known times do not contradict each other: a derived carrier is not older than what it was made from,
   a record not older than the act it records, a use not older than the carrier it reads, a probe not
   older than the declaration of its rivals, and nothing a conclusion rests on is later than the
   conclusion (`concluded_at`). A use with a window reads a source that describes that window.
6. The verdict on a claim is rebuilt by the rule above and compared with what the report prints.
7. A carrier a model wrote is never the excerpt of a use that supports or refutes: it says where to look.
   A use is recorded, and a finding signed, by a person; `drafted_by` names the model. A use a model has only
   proposed names the model in `by`, has the disposition assurance-needed and counts for nothing until a
   person takes it over.
8. In a public case, a confidential, privileged or personal carrier keeps no file unless it is redacted,
   and names who holds the original and how the other side gets it.
9. A conclusion from absence rests on a search with its tool and scope, and says why what was searched
   for would have left a trace there (RMP.11:4.4). A search that found nothing cannot support or refute
   without it.

Every id a record names must exist, and an excerpt's carrier must carry its source, or be part of one
that does.

### Soft: notes for the next version of the report

- Carriers that were seen and not kept: what rests on them is reopened only at their holder.
- A live system with no moment it was looked at, or looked at too long before the conclusions (G.11).
- A source that came in under no request.
- A pass on evidence that moves the price, with no live alternative named.
- Several conversations recorded as one source; a joint statement is allowed (A.2.9:4.5).
- A source printed vaguely ("logs").
- A version that goes into the price without two propositions weighed.
- A finding that goes into the price while it awaits another workstream.
- A probe run by a party: work with a performer, not our own observation (C.26.1).
- A claim that rests on a source its findings do not name.

### Dispute: added hard checks

| | Rule | Where it comes from |
| --- | --- | --- |
| D1 | Every file is in the case under `data/`, hashed and listed in the BagIt manifest; no file in the case goes unregistered | BagIt, RFC 8493; FRE 902(14) in US federal courts only |
| D2 | Each carrier's events start with intake, and no event is made by anyone who did not hold the carrier then; how it came to be what was taken in (`before_intake`) is said | ACPO principles 1 and 3; ISO/IEC 27037 |
| D3 | The hash is taken at intake and checked again after intake and before each use | ISO/IEC 27037; in US federal courts, FRE 902(14) with a certificate under 902(11) or (12), which tabla does not write |
| D4 | An RFC 3161 time-stamp token over the manifest, using sha256, verified as at its own time against the certificate of an authority the reader names from outside the case (`check.py --ca`); a certificate kept in the case proves nothing. The stamp comes before the conclusions it supports, a date without a zone read where it ends first, and the gap from the last intake to it is noted: until then the hashes were the examiner's word. Revocation of the authority's certificate is not checked yet, and the check cannot tell a public authority from one the examiner made | RFC 3161 |
| D5 | Every tool that made a carrier, ran a probe, a search or a hash check names its version: a number such as 1.2 or 1.2.3, a commit or a digest. The check sees that a version is recorded, not that it is right | ISO/IEC 27037 5.3 and 27042: repeatability and reproducibility |
| D6 | Every evaluation weighs two propositions (the schema enforces it in both sets) | FSR-GUI-0004; ISO 21043-4 |
| D7 | The case does not sit in a git repository that has a remote, and nothing derived from a privileged carrier is less closed than it. This closes one way a case leaves the examiner's hands; sync folders, mail and AI providers are not checked, and whether anything is privileged is not the check's to decide | Confidentiality, on which privilege depends |

The dispute set also notes where a claim will be pressed: a material claim with nothing that counts; a claim
that rests, whole or for one of its parts, only on privileged carriers, and so cannot go into an open paper as it
stands; a claim that rests only on what the side that makes it has said; several claims that stand on the same
words. What a model has proposed is read as if a person had taken it over, so that these are seen before the
decision.

`tools/texts.py` reads the files piece by piece: a page, a slide, a message of a mailbox, an entry of a calendar.
Pages and pictures with no text of their own are read by OCR, and what rests on OCR says so. What was read is
kept in `texts/` beside the files, as closed as they are, and can be made again at any time.

`tools/intake.py` takes files into a dispute, hashes them again, looks excerpts up in the text of their files,
lets a person take over what a model proposed, and seals the manifest. A seal made with `--test` comes from an
authority made on the spot: the check says that it tells nothing about when.

A dispute case is never a sample and never public. The method of analysis itself is a matter for
ISO/IEC 27041 and 27042; ISO/IEC 27037 covers only collection and preservation.

## What tabla takes from CycloneDX, OSCAL and SARIF

Read on 17 December 2026, schemas only: CycloneDX 1.7.2 (`declarations`), OSCAL v1.2.3 (assessment
common and assessment results), SARIF 2.1.0. None of the three has a deal in it: no price, no route into
the purchase agreement, no cost of a fix in engineer-months, and none records what was asked for and not
received.

| tabla | CycloneDX 1.7 declarations | OSCAL 1.2.3 assessment results | SARIF 2.1.0 |
| --- | --- | --- | --- |
| request: requested, received, not received | none | none | none |
| source and its carriers | `evidence`: description, data contents url, created, expires, author | `observation.relevant-evidence`: href; `collected`, `expires` | the SARIF file of a run |
| method: examine, interview, test | none | `observation.methods` | `invocation` |
| actor and its side | `evidence.author`; `assessors.thirdParty` | `origin.actors`: party, tool, assessment-platform | `tool.driver` |
| use: polarity and what it shows | the claim's `evidence` against its `counterEvidence` | `observation`, then `finding` | `result.message` |
| verdict on a claim | attestation `conformance` | `finding.target.status.state` | `result.kind` |
| disposition and reliance | none | `risk.status` | `suppressions.status` |
| routes and the cost of the fix | `claims.mitigationStrategies` | `risk.remediations` | `result.fixes` |

The output of a tool run is a carrier whose file is the SARIF log; the tool and its version stay in it.

## Not taken

- A universal taxonomy of evidence types. In FPF a type of evidence is a hint at what to look for, not a
  kind of object (A.2.4:4.5); the media is the carrier's media type, the origin its `obtained`.
- Decimal confidence or conformance scores: they claim a precision the fieldwork does not have.
- UUIDs in what people read: short ids are what reports print and people cite. In the journal a record has an
  id that never changes, and the short one is given to it (docs/event-format.md).
- Not yet: signed WACZ for web pages, PDF signature, DKIM and C2PA
  checks, OCFL storage, and export to OSCAL, CASE/UCO and W3C PROV-O.

## Sources

- FPF Library, https://fpf.tools: A.2.4, A.2.9, A.10, B.5.2, C.2.2, C.26.1, F.10, G.11, RMP.5,
  RMP.11.
- W3C Web Annotation Data Model; IIIF Image and Presentation APIs; SWHID, ISO/IEC 18670:2025; BagIt,
  RFC 8493; PREMIS 3.0; RiC-CM 1.0; IFLA LRM.
- Federal Rules of Evidence 901, 902(11)–(14) and 702; ACPO Good Practice Guide for Digital Evidence;
  ISO/IEC 27037:2012, 27041 and 27042; UK Forensic Science Regulator, FSR-GUI-0004; ISO 21043-4 and -5;
  CASE/UCO; RFC 3161.
