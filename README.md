# redflag

A technology due diligence memo kept as data. The findings, their costs and their routes into the deal
are records in YAML; every figure and list the memo prints is rebuilt from them and compared.

Working name, first cut. The one deal here, Project Bletchley, is about Rotormachine, a fictional company.

## What is here

- `deals/bletchley/parameters.yaml`: the rate per engineer-month, the contingency, the entry multiple and
  the rating matrix.
- `deals/bletchley/findings.yaml`: the findings register. Each finding has a severity, a likelihood, a
  confidence, a cost as engineers × months plus external spend, and its routes into the deal.
- `deals/bletchley/financials.yaml`, `levers.yaml`: revenue by line, the price bridge inputs and the
  value creation levers.
- `deals/bletchley/memo_lists.yaml`: the lists the memo prints outside the register.
- `tools/check.py`: rebuilds ratings, costs, totals, the price bridge and those lists, and reports each
  value that differs from what the memo states.

```
python tools/check.py deals/bletchley
```

## State

Checked against the red-flag memo v0.9: 63 values rebuild to what the memo states; one list differs
(the SPA indemnities on page 7 name F7 and F17, whose register rows carry no SPA route).

Not here yet: the evidence layer (what was requested and received, the source of each observation),
the claims register, the options per finding, the open questions, a schema file, and the generator
that writes the memo from the records.
