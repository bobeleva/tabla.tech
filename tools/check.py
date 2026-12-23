"""Check a case: its records against the schemas, its evidence against the rules of its set, and, for a
deal with a memo, every figure and list the memo derives rebuilt from the records and compared.

    python tools/check.py deals/bletchley
    python tools/check.py CASE --ca AUTHORITY.pem     a dispute: the certificate of the time-stamping authority
                                                       you trust, from outside the case

Exit code 0 when the records are valid, no hard check fails and every rebuilt value equals the stated
one; 1 otherwise. Notes never fail the run.
"""

import json
import sys
from decimal import ROUND_HALF_UP, Decimal
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

import evidence as ev

SCHEMAS = Path(__file__).resolve().parent.parent / "schema"
CASE = ("case", "evidence")
RECORDS = ("acts", "excerpts", "claims", "uses", "findings")
MEMO = ("parameters", "financials", "levers", "memo_lists")
MEMO_OPTIONAL = ("options", "questions")


def present(deal):
    """The files of a case, in the order they are checked: the case, its records, and a memo's own files."""
    names = list(CASE) + [n for n in RECORDS if (deal / f"{n}.yaml").exists()]
    if (deal / "parameters.yaml").exists():
        names += list(MEMO) + [n for n in MEMO_OPTIONAL if (deal / f"{n}.yaml").exists()]
    return names


def millions(eur):
    """EUR as millions rounded half up to two places, the way the memo prints them."""
    return float((Decimal(str(eur)) / Decimal(1_000_000)).quantize(Decimal("0.01"), ROUND_HALF_UP))


def r2(value):
    return float(Decimal(str(value)).quantize(Decimal("0.01"), ROUND_HALF_UP))


def load(deal, name):
    return yaml.safe_load((deal / f"{name}.yaml").read_text(encoding="utf-8"))


def ranges(node, path=""):
    """Every [low, high] pair of numbers in a record, with where it sits."""
    if isinstance(node, dict):
        for key, value in node.items():
            yield from ranges(value, f"{path}.{key}" if path else str(key))
    elif isinstance(node, list):
        if len(node) == 2 and all(isinstance(v, (int, float)) for v in node):
            yield path, node
        else:
            for index, value in enumerate(node):
                where = value.get("id", index) if isinstance(value, dict) else index
                yield from ranges(value, f"{path}[{where}]")


def printed_terms(sources):
    """The single sources inside each bracketed list the memo prints: split at semicolons, then commas."""
    return [term.strip() for group in sources for part in group.split(";") for term in part.split(",") if term.strip()]


def resolve(term, evidence):
    """The sources a printed source stands for; None when the words are vague or point inside the memo."""
    if term in evidence.get("vague", []) or term in evidence.get("references", []):
        return None
    return [source["id"] for source in evidence["sources"] if term in source["printed_as"]]


def structure_errors(deal):
    """What is wrong with the records before any figure is rebuilt or any evidence checked."""
    errors, records = [], {}
    schemas = {
        path.name: json.loads(path.read_text(encoding="utf-8")) for path in sorted(SCHEMAS.glob("*.schema.json"))
    }
    registry = Registry().with_resources((name, Resource.from_contents(schema)) for name, schema in schemas.items())
    for name in present(deal):
        if not (deal / f"{name}.yaml").exists():
            errors.append(f"{name}.yaml is missing")
            continue
        records[name] = load(deal, name)
        validator = Draft202012Validator(schemas[f"{name}.schema.json"], registry=registry)
        for error in sorted(validator.iter_errors(records[name]), key=lambda e: list(e.path)):
            where = "/".join(str(part) for part in error.path)
            errors.append(f"{name}.yaml {where}: {error.message}")
    if errors:
        return errors, records
    findings = records.get("findings", [])
    ids = [f["id"] for f in findings]
    errors += [f"findings.yaml: id {fid} appears twice" for fid in sorted({i for i in ids if ids.count(i) > 1})]
    evidence = records["evidence"]
    source_ids = [s["id"] for s in evidence["sources"]]
    for f in findings:
        errors += [f"findings.yaml {f['id']}: source {e} is not in evidence.yaml" for e in f["evidence"] if e not in source_ids]
        for term in printed_terms(f["stated"].get("sources", [])):
            if resolve(term, evidence) == []:
                errors.append(f"findings.yaml {f['id']}: the memo prints the source {term!r}, and no source is printed so")
    if "parameters" not in records:
        return errors, records
    for name in ("findings", "financials", "levers", "options"):
        errors += [
            f"{name}.yaml {where}: low {low} is above high {high}"
            for where, (low, high) in ranges(records.get(name, [])) if low > high
        ]
    referenced = {
        "parameters.yaml contingency": records["parameters"]["contingency"]["findings"],
        "financials.yaml price_deduction": [records["financials"]["price_deduction"]["finding"]],
        "financials.yaml normalisation": records["financials"]["normalisation"],
        **{f"memo_lists.yaml {name}": members for name, members in records["memo_lists"].items()},
        "options.yaml": [entry["finding"] for entry in records.get("options", [])],
        **{f"questions.yaml {q['n']}": q.get("findings", []) for q in records.get("questions", [])},
    }
    for where, members in referenced.items():
        errors += [f"{where}: {fid} is not in the findings register" for fid in members if fid not in ids]
    for f in findings:
        if f.get("first_100_days") and "staffing" not in f.get("cost", {}):
            errors.append(f"findings.yaml {f['id']}: first_100_days needs cost.staffing")
    for entry in records.get("options", []):
        recommended = [o["id"] for o in entry["options"] if o["verdict"] == "recommended"]
        if len(recommended) != 1:
            errors.append(f"options.yaml {entry['finding']}: {len(recommended)} recommended options, expected one")
    numbers = [q["n"] for q in records.get("questions", [])]
    if numbers != list(range(1, len(numbers) + 1)):
        errors.append("questions.yaml: the questions are not numbered 1, 2, 3, ... in order")
    return errors, records


class Report:
    def __init__(self):
        self.passed, self.failed = 0, []

    def same(self, what, rebuilt, stated):
        if rebuilt == stated:
            self.passed += 1
        else:
            self.failed.append(f"{what}: rebuilt {rebuilt}, memo states {stated}")


def one_off(finding, params):
    """[low, high] in EUR, or None when the finding carries no one-off cost."""
    cost = finding.get("cost")
    if not cost:
        return None
    low = high = 0
    if "staffing" in cost:
        engineers, months = cost["staffing"]["engineers"], cost["staffing"]["months"]
        low += engineers[0] * months[0] * params["engineer_month"]
        high += engineers[1] * months[1] * params["engineer_month"]
    if "external" in cost:
        low += cost["external"][0]
        high += cost["external"][1]
    return [low, high]


def run_rate_cost(finding, params):
    rate = finding.get("run_rate", {})
    if "hires" in rate:
        managers = rate["managers"]
        return [
            (hires - managers) * 12 * params["engineer_month"] + managers * params["manager_year"]
            for hires in rate["hires"]
        ]
    return rate.get("cost")


def rebuilt_verdict(claim, uses, requests):
    """The verdict the uses give, and whether it holds only for the narrower claim its degraded uses name."""
    value = ev.verdict(claim, uses, requests)
    return value + (", narrowed" if ev.narrowed(claim, uses, requests) else "")


def stated_verdict(claim):
    return claim["verdict"] + (", narrowed" if "narrowed" in claim else "")


def evaluate(deal, ca=None):
    """Every check on a case: what does not fit the schema, or else the case, its failed hard checks, the
    report of rebuilt values, and the notes."""
    errors, records = structure_errors(deal)
    if errors:
        return errors, None, [], Report(), []
    case = ev.Case(deal, records["case"], records["evidence"], records.get("acts"), records.get("excerpts"),
                   records.get("claims"), records.get("uses"), records.get("findings"), ca=ca)
    hard_errors, notes = ev.check(case)
    report = Report()
    if ev.references(case):
        pass  # something names what is not there, and nothing can be rebuilt from it
    elif "parameters" in records:
        notes += rebuild(deal, records, case, report)
    else:
        for kid, claim in case.claims.items():
            if "verdict" in claim and claim["kind"] != "count":
                report.same(f"claim {kid} verdict", rebuilt_verdict(claim, case.uses_of(kid), case.requests), stated_verdict(claim))
    return [], case, hard_errors, report, notes


def main(deal, ca=None):
    errors, case, hard_errors, report, notes = evaluate(deal, ca)
    if errors:
        print(f"{deal.name}: the records do not fit the schema")
        for line in errors:
            print("  INVALID  " + line)
        return 1
    print(f"{deal.name} ({case.case['profile']}): {report.passed} checks pass, {len(report.failed)} differ, "
          f"{len(hard_errors)} hard checks fail")
    for line in hard_errors:
        print("  INVALID  " + line)
    for line in report.failed:
        print("  DIFFERS  " + line)
    for line in notes:
        print("  NOTE     " + line)
    return 1 if report.failed or hard_errors else 0


def rebuild(deal, records, case, report):
    """Rebuild every figure and list the memo derives, into report; return the notes for the memo."""
    params, findings = records["parameters"], records["findings"]
    money, levers, lists = records["financials"], records["levers"], records["memo_lists"]
    stated = money["stated"]

    one_offs, run_costs, run_savings = {}, {}, {}
    for f in findings:
        fid = f["id"]
        report.same(f"{fid} rating", params["rating_matrix"][f["severity"]][f["likelihood"]], f["stated"]["rating"])
        cost = one_off(f, params)
        if cost or "one_off" in f["stated"]:
            one_offs[fid] = [millions(v) for v in cost] if cost else None
            report.same(f"{fid} one-off", one_offs[fid], f["stated"].get("one_off"))
        run = run_rate_cost(f, params)
        if run or "run_rate_cost" in f["stated"]:
            run_costs[fid] = [millions(v) for v in run] if run else None
            report.same(f"{fid} run-rate cost", run_costs[fid], f["stated"].get("run_rate_cost"))
        saving = f.get("run_rate", {}).get("saving")
        if saving or "run_rate_saving" in f["stated"]:
            run_savings[fid] = [millions(v) for v in saving] if saving else None
            report.same(f"{fid} run-rate saving", run_savings[fid], f["stated"].get("run_rate_saving"))

    # Totals add the rounded figures shown, as the memo says.
    contingency = [
        r2(params["contingency"]["rate"] * sum(one_offs[fid][i] for fid in params["contingency"]["findings"]))
        for i in (0, 1)
    ]
    report.same("contingency", contingency, stated["contingency"])
    total = [r2(sum(v[i] for v in one_offs.values()) + contingency[i]) for i in (0, 1)]
    report.same("one-off total", total, stated["one_off_total"])
    report.same("run-rate cost total", [r2(sum(v[i] for v in run_costs.values())) for i in (0, 1)], stated["run_rate_cost_total"])
    report.same("run-rate saving total", [r2(sum(v[i] for v in run_savings.values())) for i in (0, 1)], stated["run_rate_saving_total"])

    # Revenue and the price bridge.
    core = r2(sum(money["net_revenue"]["core"].values()))
    outside = r2(sum(money["net_revenue"]["outside_licence"].values()))
    report.same("net revenue", r2(core + outside), stated["net_revenue_total"])
    report.same("core revenue", core, stated["core_revenue"])
    report.same("outside share, %", round(100 * outside / (core + outside)), stated["outside_share_percent"])
    report.same(
        "group EBITDA from contributions",
        r2(money["contribution"]["core"] + money["contribution"]["outside_licence"] - money["shared_costs"]),
        money["group_ebitda"],
    )
    floor = r2(money["group_ebitda"] - money["contribution"]["outside_licence"])
    report.same("core EBITDA if all shared costs stay", floor, stated["core_ebitda_floor"])
    normalisation = [r2(sum(run_costs[fid][i] for fid in money["normalisation"])) for i in (0, 1)]
    normalised = [r2(floor - normalisation[1]), r2(floor - normalisation[0])]
    report.same("core, normalised", normalised, stated["core_normalised"])
    deduction = one_offs[money["price_deduction"]["finding"]][money["price_deduction"]["case"] == "high"]
    report.same(
        "core at close (floor)",
        [r2(v * params["entry_multiple"] - deduction) for v in normalised],
        stated["core_at_close"],
    )
    report.same(
        "one-off, % of group EBITDA",
        [round(100 * v / money["group_ebitda"]) for v in total],
        stated["one_off_share_of_group_ebitda_percent"],
    )
    report.same("one-off, % of core EBITDA", [round(100 * v / floor) for v in total], stated["one_off_share_of_core_ebitda_percent"])

    # Levers and the model line.
    savings = [r2(sum(l["saving"][i] for l in levers if "saving" in l)) for i in (0, 1)]
    report.same("savings V1, V3, V6", savings, stated["savings_v1_v3_v6"])
    mid = lambda pair: r2((Decimal(str(pair[0])) + Decimal(str(pair[1]))) / 2)
    recovery = [r2(run_costs["F17"][i] + run_costs["S2"][i]) for i in (0, 1)]
    model = r2(mid(savings) - mid(run_costs["F4"]) - mid(run_costs["F12"]) - mid(recovery))
    report.same("model: EBITDA effect a year", model, stated["model_ebitda_effect"])

    # Engineers the first 100 days take.
    plan = [f for f in findings if f.get("first_100_days")]
    report.same("first 100 days: findings", sorted(f["id"] for f in plan), sorted(lists["engineers_first_100_days"]))
    report.same(
        "first 100 days: engineers",
        [sum(f["cost"]["staffing"]["engineers"][i] for f in plan) for i in (0, 1)],
        stated["engineers_first_100_days"],
    )

    # Lists the memo prints outside the register, rebuilt from the routes.
    for name, route in (
        ("before_signing", "before_signing"),
        ("conditions_to_close", "condition_to_close"),
        ("sellers_covenants_before_close", "before_close"),
        ("spa_specific_indemnities", "spa_indemnity"),
    ):
        rebuilt = sorted(f["id"] for f in findings if route in f["routes"])
        report.same(f"list: {name}", rebuilt, sorted(lists[name]))

    # Options: each one costed by the same rule, the recommended one being what the finding costs.
    if "options" in records:
        for entry in records["options"]:
            fid = entry["finding"]
            for option in entry["options"]:
                rebuilt = [millions(v) for v in one_off(option, params)]
                report.same(f"{fid} option {option['id']} one-off", rebuilt, option["stated"]["one_off"])
                if option["verdict"] == "recommended":
                    report.same(f"{fid} costs what its recommended option {option['id']} costs", rebuilt, one_offs[fid])

    # Evidence: what each finding rests on, rebuilt from the sources the memo prints for it.
    evidence = records["evidence"]
    notes, cited = [], {}
    for f in findings:
        terms = printed_terms(f["stated"].get("sources", []))
        resolved = sorted({e for term in terms for e in (resolve(term, evidence) or [])})
        report.same(f"{f['id']} evidence: the records against the sources printed", sorted(f["evidence"]), resolved)
        for e in f["evidence"]:
            cited.setdefault(e, []).append(f["id"])
        notes += [f"{f['id']} prints {term!r} as a source, which names no single source" for term in terms
                  if term in evidence.get("vague", [])]
    report.same(
        "list: second channel",
        sorted(f["id"] for f in findings if f.get("channel") == "unclaimed"),
        sorted(lists["second_channel"]),
    )
    report.same(
        "list: preliminary, for the legal DD",
        sorted(f["id"] for f in findings if f.get("reliance", {}).get("awaiting") == "legal DD"),
        sorted(lists["preliminary_for_legal_dd"]),
    )

    # Claims: the verdict follows from the uses aimed at each claim. A claim should rest on what its findings
    # name; where it does not, the memo's next version has a source to add.
    by_id = {f["id"]: f for f in findings}
    for kid, claim in case.claims.items():
        if "excerpt" in claim:
            cited.setdefault(case.excerpts[claim["excerpt"]]["source"], []).append(kid)
        uses = case.uses_of(kid)
        if "verdict" in claim and claim["kind"] != "count":
            report.same(f"claim {kid} verdict", rebuilt_verdict(claim, uses, case.requests), stated_verdict(claim))
        named = {e for fid in claim["findings"] for e in by_id[fid]["evidence"]}
        vague = [fid for fid in claim["findings"] if any(term in evidence.get("vague", [])
                 for term in printed_terms(by_id[fid]["stated"].get("sources", [])))]
        for source in sorted({case.excerpts[u["excerpt"]]["source"] for u in uses
                              if u["polarity"] in ("supports", "refutes")}):
            cited.setdefault(source, []).append(kid)
            if not claim["findings"] or source in named:
                continue
            name = case.sources[source]["name"]
            if vague:
                notes.append(f"{kid} rests on {source} {name}, which {', '.join(vague)} prints only as 'logs'")
            else:
                notes.append(f"{kid} rests on {source} {name}, and {', '.join(claim['findings'])} does not name it")
    for use in case.uses.values():
        cited.setdefault(case.excerpts[use["excerpt"]]["source"], []).append(use["target"])
    for source in evidence["sources"]:
        users = ", ".join(sorted(set(cited.get(source["id"], [])))) or "no finding"
        if "gap" in source:
            notes.append(f"{source['id']} {source['name']}, cited by {users}, is in no request: {source['gap']}")
        elif source["id"] not in cited and "note" not in source:
            notes.append(f"{source['id']} {source['name']} was received and no finding names it")
    return notes


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Check a case and rebuild what its memo derives.")
    parser.add_argument("case")
    parser.add_argument("--ca", help="the certificate of the time-stamping authority you trust, kept outside the case")
    arguments = parser.parse_args()
    sys.exit(main(Path(arguments.case), arguments.ca))
