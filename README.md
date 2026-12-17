# tabla

A technology due diligence memo kept as data. The findings, their costs, their routes into the deal and
the evidence they rest on are records in YAML. The figures and lists the memo derives are rebuilt from those
records and compared with what the memo states, so a number that no longer follows from its inputs fails
the build; every source the memo prints is traced to an item of evidence and to the request it came in
under.

The one deal here, Project Bletchley, is the sample red-flag memo published at
[rotormachine.com](https://rotormachine.com). Rotormachine, the company in it, is fictional; the method is not.

## What is here

- `deals/bletchley/parameters.yaml`: the rate per engineer-month, the contingency, the entry multiple and
  the rating matrix.
- `deals/bletchley/findings.yaml`: the findings register. Each finding has a severity, a likelihood, a
  confidence, a cost as engineers × months plus external spend, and its routes into the deal.
- `deals/bletchley/financials.yaml`, `levers.yaml`: revenue by line, the price bridge inputs and the
  value creation levers.
- `deals/bletchley/memo_lists.yaml`: the lists the memo prints outside the register.
- `deals/bletchley/options.yaml`: the options the memo compares for a finding, each costed by the same rule.
- `deals/bletchley/claims.yaml`: the AI claims register the memo prints, what the seller's documents say
  against primary evidence, each claim ending as observed, contradicted or not verified. Each claim names the
  item it is made in, and the evidence or counter-evidence it ends on.
- `deals/bletchley/questions.yaml`: the open questions for management.
- `deals/bletchley/evidence.yaml`: what was requested and received (page 9), and every source a finding
  names, each as an item with its method (examine, interview, test), its origin and the request it came in
  under.
- `schema/`: a JSON Schema for each file.
- `docs/evidence-model.md`: which fields the evidence follows from OSCAL assessment results and CycloneDX
  declarations, what SARIF is used for, and what none of them has.
- `tools/check.py`: validates the records against the schemas, rebuilds ratings, costs, totals, the price
  bridge and the lists, and reports each value that differs from what the memo states.

```
pip install -r requirements.txt
python tools/check.py deals/bletchley
```

The check exits with 1 when a record does not fit its schema or a rebuilt value differs, and runs on
every push.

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
| the evidence items of each finding | the sources the memo prints in brackets for it |
| the findings marked as found by the second channel, or preliminary for the legal DD | the two lists on page 9 |
| the evidence and counter-evidence of each claim | its status: observed, contradicted or not verified |

It also requires every finding named in a list, an option, a claim or a question to be in the register.

## State

Checked against the red-flag memo v0.9: 68 values rebuild to what the memo states, the evidence of all 20
findings matches the sources printed for them, the two lists on page 9 rebuild, and so does the status of
each of the five tested claims on page 7.

The first run found one difference. The list of specific indemnities on page 7 of v0.9 names F7 and F17,
and their rows in the register carried no SPA route. The register here has the route on both rows; the
memo's own register gets the same correction in its next version.

The evidence layer leaves notes for the memo's next version. Five sources that findings name are in no row
of the request table on page 9: CI data (F4), an on-call log (F3), product analytics (F11), status history
(F9) and the feature-flag service (S1). F1, F2 and F11 print "logs" as a source, which names no single log.
The claim "AI-written, human-verified KIIS" is contradicted by prompt logs, and F11, its finding, names them
only as "logs".

Not here yet: the claims outside the AI register, an export to OSCAL or CycloneDX, and the generator that
writes the memo from the records.

## Licences

- **The schemas and the check** (`schema/`, `tools/`) are under the [Apache License 2.0](LICENSE): use them
  for your own deals.
- **The records of Project Bletchley** (`deals/bletchley/`) are the sample memo as data, © 2026 Anastasia
  Bobeleva, under [CC BY-NC-ND 4.0](LICENSES/CC-BY-NC-ND-4.0.txt), the same licence as the memo itself.

`REUSE.toml` says which licence covers which file.
