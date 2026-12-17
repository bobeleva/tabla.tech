"""Rebuild every figure and list a memo prints from its records, and compare.

    python tools/check.py deals/bletchley

The records are first validated against the schemas in schema/. Exit code 0 when the records are
valid and every rebuilt value equals the stated one, 1 otherwise.
"""

import json
import sys
from decimal import ROUND_HALF_UP, Decimal
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

SCHEMAS = Path(__file__).resolve().parent.parent / "schema"
FILES = ("parameters", "findings", "financials", "levers", "memo_lists")
OPTIONAL = ("options", "claims", "questions")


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


def structure_errors(deal):
    """What is wrong with the records before any figure is rebuilt."""
    errors, records = [], {}
    schemas = {
        path.name: json.loads(path.read_text(encoding="utf-8")) for path in sorted(SCHEMAS.glob("*.schema.json"))
    }
    registry = Registry().with_resources((name, Resource.from_contents(schema)) for name, schema in schemas.items())
    for name in FILES + tuple(n for n in OPTIONAL if (deal / f"{n}.yaml").exists()):
        records[name] = load(deal, name)
        validator = Draft202012Validator(schemas[f"{name}.schema.json"], registry=registry)
        for error in sorted(validator.iter_errors(records[name]), key=lambda e: list(e.path)):
            where = "/".join(str(part) for part in error.path)
            errors.append(f"{name}.yaml {where}: {error.message}")
    if errors:
        return errors
    ids = [f["id"] for f in records["findings"]]
    errors += [f"findings.yaml: id {fid} appears twice" for fid in sorted({i for i in ids if ids.count(i) > 1})]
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
        **{f"claims.yaml {c['claim']!r}": c["findings"] for c in records.get("claims", [])},
        **{f"questions.yaml {q['n']}": q.get("findings", []) for q in records.get("questions", [])},
    }
    for where, members in referenced.items():
        errors += [f"{where}: {fid} is not in the findings register" for fid in members if fid not in ids]
    for f in records["findings"]:
        if f.get("first_100_days") and "staffing" not in f.get("cost", {}):
            errors.append(f"findings.yaml {f['id']}: first_100_days needs cost.staffing")
    for entry in records.get("options", []):
        recommended = [o["id"] for o in entry["options"] if o["verdict"] == "recommended"]
        if len(recommended) != 1:
            errors.append(f"options.yaml {entry['finding']}: {len(recommended)} recommended options, expected one")
    numbers = [q["n"] for q in records.get("questions", [])]
    if numbers != list(range(1, len(numbers) + 1)):
        errors.append("questions.yaml: the questions are not numbered 1, 2, 3, ... in order")
    return errors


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


def main(deal):
    errors = structure_errors(deal)
    if errors:
        print(f"{deal.name}: the records do not fit the schema")
        for line in errors:
            print("  INVALID  " + line)
        return 1
    params, findings = load(deal, "parameters"), load(deal, "findings")
    money, levers, lists = load(deal, "financials"), load(deal, "levers"), load(deal, "memo_lists")
    stated = money["stated"]
    report = Report()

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
    if (deal / "options.yaml").exists():
        for entry in load(deal, "options"):
            fid = entry["finding"]
            for option in entry["options"]:
                rebuilt = [millions(v) for v in one_off(option, params)]
                report.same(f"{fid} option {option['id']} one-off", rebuilt, option["stated"]["one_off"])
                if option["verdict"] == "recommended":
                    report.same(f"{fid} costs what its recommended option {option['id']} costs", rebuilt, one_offs[fid])

    print(f"{deal.name}: {report.passed} checks pass, {len(report.failed)} differ")
    for line in report.failed:
        print("  DIFFERS  " + line)
    return 1 if report.failed else 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1])))
