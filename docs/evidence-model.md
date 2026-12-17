# Evidence: what tabla takes from CycloneDX, OSCAL and SARIF

Read on 17 December 2026, schemas only: CycloneDX 1.7.2 (`schema/bom-1.7.schema.json`, the `declarations`
object), OSCAL v1.2.3 (`src/metaschema/oscal_assessment-common_metaschema.xml` and
`oscal_assessment-results_metaschema.xml`), SARIF 2.1.0 (`sarif-schema-2.1.0.json`). The prose
specifications were not read.

## What each one records

- **CycloneDX declarations**: claims an organisation makes about a target, the evidence and counter-evidence
  for each, and an assessor's attestation that maps claims to requirements with a conformance score and a
  confidence score.
- **OSCAL assessment results**: an assessor's observations (by which method, on what evidence, collected
  when), findings against control objectives, and risks with a characterisation (likelihood, impact) and
  remediations.
- **SARIF**: the output of one run of an analysis tool: results with a rule, a level, a kind and a location.

None of the three has a deal in it: no price, no route into the purchase agreement, no cost of a fix in
engineer-months. None records the request side of fieldwork: what was asked for and not received.

## Field by field

| tabla | CycloneDX 1.7 declarations | OSCAL 1.2.3 assessment results | SARIF 2.1.0 |
| --- | --- | --- | --- |
| request: requested, received, not received | none | none (the assessment plan has subjects and tasks, not receipts) | none |
| evidence item | `evidence`: bom-ref, description, data contents url, created, expires, author, reviewer | `observation.relevant-evidence`: href, description; `observation.collected`, `expires` | the SARIF file of a run |
| method: examine, interview, test | none | `observation.methods`: EXAMINE, INTERVIEW, TEST, UNKNOWN | `invocation` of a tool |
| origin: seller, seller at our request, public | `evidence.author`; `assessors.thirdParty` | `origin.actors`: party, tool, assessment-platform | `tool.driver` |
| observation kept apart from judgement | `claims.predicate` and `reasoning` | `observation`, then `finding`, then `risk.statement` | `result.message` |
| severity and likelihood, giving the rating | none | `risk.characterizations` facets: likelihood, impact, severity | `result.level` |
| confidence: High, Medium, Low | attestation `confidence.score` from 0 to 1, with a rationale | none | none |
| claim status: observed, contradicted, not verified | the claim's `evidence` against its `counterEvidence`; attestation `conformance` | `finding.target.status.state`: satisfied, not-satisfied | `result.kind`: pass, fail, review, open, notApplicable, informational |
| channel: unclaimed | none | `observation.types`: discovery | none |
| deal routes and the cost of the fix | `claims.mitigationStrategies`: references to evidence, no cost | `risk.remediations`: lifecycle (recommendation, planned, completed), required assets, tasks; `deadline` | `result.fixes` |
| preliminary, waiting for another workstream | none | `risk.status`: investigating, deviation-requested and others | `suppressions.status`: underReview |

## What tabla takes

1. From OSCAL: the observation kept apart from the finding and the risk, as the memo's register already does
   (observation with its sources, then judgement); its three methods, in lower case; `collected` and
   `expires` on an evidence item, optional because the sample memo carries no dates; `href` as in
   `relevant-evidence`. A finding of the unclaimed channel is what OSCAL calls an observation of type
   `discovery`.
2. From CycloneDX, for the claims register: an observed claim points at its evidence, a contradicted one at
   counter-evidence, and the claim names the item it is made in (CycloneDX keeps the claim's target apart;
   here the source is the seller's document). The check rebuilds each claim's status from these lists, and
   a claim may cite only items its findings rest on. `author` and `reviewer` on an evidence item when a deal
   has more than one examiner.
3. From SARIF: nothing in the records. The output of a tool run is one evidence item whose `href` is the SARIF
   file; the tool's name, version and command line stay in that file.
4. tabla's own: the requests with what was not received, every printed source traced to items, and the deal.

## Not taken

- Scores from 0 to 1 for confidence and conformance: the memo states High, Medium or Low, and a decimal
  would claim a precision the fieldwork does not have.
- UUIDs: short ids (F1, E12, R3) are what the memo prints and what people cite.
- Export: an OSCAL assessment-results file or a CycloneDX declarations object can be written from the
  records. Not written yet.

## What the check does with evidence

- Every finding names at least one evidence item, and every item it names exists.
- Every source the memo prints in brackets for a finding is traced to items, and those items must equal the
  finding's evidence list. Words that name no single item ("logs") and references inside the memo ("claims
  register") are declared in `evidence.yaml` and reported as notes.
- Every item came in under a row of the memo's request table, or is public, or carries a `gap` that says
  why no row covers it. Gaps are reported as notes.
- The list of second-channel findings and the list of findings preliminary for the legal DD, both on page 9,
  are rebuilt from the records.
- A claim's status is rebuilt: counter-evidence makes it contradicted, evidence alone observed, neither not
  verified. Every item a claim cites must be in the evidence of its findings; where a finding prints a vague
  word, a claim may read it as one item, and the check reports that reading as a note.
