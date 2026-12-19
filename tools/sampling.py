"""How many to look at, and what may be said afterwards: section 4 of the method.

    python tools/sampling.py size --share 5 --chance 5 [--population 6400]
    python tools/sampling.py plan --stated 10 --harm 20 [--refute-true 5 --confirm-false 5]
    python tools/sampling.py after --looked-at 59 --exceptions 2 [--population 6400] [--chance 5]
    python tools/sampling.py draw --seed TEXT --take 59 < one-identifier-per-line
    python tools/sampling.py tables

Percentages on the command line; shares between 0 and 1 in the functions. Everything is exact: whole
numbers and fractions, no approximation by a normal or a Poisson distribution. Only the standard library.
"""

import argparse
import hashlib
import sys
from fractions import Fraction
from math import ceil, comb, log


def _share(x, name="share"):
    x = Fraction(str(x)) if isinstance(x, float) else Fraction(x)
    if not 0 < x < 1:
        raise ValueError(f"{name} must lie between 0 and 1")
    return x


def at_most(k, n, share=None, *, population=None, exceptions=None):
    """The chance of k exceptions or fewer among n items: of a very large population, where ``share``
    of them are exceptions, or of ``population`` items of which ``exceptions`` are."""
    if population is None:
        p = Fraction(share)
        return sum(comb(n, i) * p**i * (1 - p) ** (n - i) for i in range(min(k, n) + 1))
    ways = sum(comb(exceptions, i) * comb(population - exceptions, n - i) for i in range(min(k, n, exceptions) + 1))
    return Fraction(ways, comb(population, n))


def size(share, chance, population=None):
    """Items to look at for "every X is Y": if at least ``share`` of them are exceptions, the chance of
    meeting none is at most ``chance``. In a small population the share is rounded up to whole items."""
    share, chance = _share(share), _share(chance, "chance")
    exceptions = None if population is None else ceil(share * population)
    if population is None:
        n = max(1, ceil(log(chance) / log(1 - share)) - 1)
    else:
        n = 1
    while at_most(0, n, share, population=population, exceptions=exceptions) > chance:
        n += 1
    return n


def most_exceptions(k, n, chance, population=None):
    """After k exceptions among n items: the largest share (or, with a population, number) of exceptions
    under which so few would still be met with a chance above ``chance``. One-sided, exact."""
    chance = _share(chance, "chance")
    if not 0 <= k <= n or n < 1 or (population is not None and n > population):
        raise ValueError("no such sample")
    if population is not None:
        low, high = k, population - n + k  # at least those met, at most all that were not looked at
        while low < high:
            mid = (low + high + 1) // 2
            low, high = (mid, high) if at_most(k, n, population=population, exceptions=mid) > chance else (low, mid - 1)
        return low
    if k == n:
        return 1.0
    low, high = 0.0, 1.0
    for _ in range(50):
        mid = (low + high) / 2
        low, high = (mid, high) if at_most(k, n, Fraction(mid)) > chance else (low, mid)
    return high


def plan(stated, harm, refute_true=Fraction(1, 20), confirm_false=Fraction(1, 20), limit=5000):
    """(n, c) for "at most ``stated`` are exceptions": look at n, confirm if there are c or fewer.
    The smallest n for which a true statement is refuted with a chance of at most ``refute_true``, and one
    with ``harm`` exceptions confirmed with a chance of at most ``confirm_false``."""
    stated, harm = float(_share(stated, "stated")), float(_share(harm, "harm"))
    refute_true, confirm_false = float(_share(refute_true)), float(_share(confirm_false))
    if stated >= harm:
        raise ValueError("the harmful share must be above the stated one")
    good, bad = [1.0], [1.0]  # chances of 0, 1, 2 ... exceptions among n, built up item by item

    def grow(row, p):
        return [a * (1 - p) + b * p for a, b in zip(row + [0.0], [0.0] + row, strict=True)]

    for n in range(1, limit + 1):
        good, bad = grow(good, stated), grow(bad, harm)
        met = 0.0
        for c in range(n):
            met += bad[c]
            if met > confirm_false:
                break
            if 1 - sum(good[: c + 1]) <= refute_true:
                return n, c
    raise ValueError(f"more than {limit} items: the two shares are too close")


def belief(k, n, share):
    """The chance that more than ``share`` are exceptions, after k among n, if before the check every share
    was taken to be equally likely (the beta-binomial rule with a flat start)."""
    return at_most(k, n + 1, _share(share))


def lines(stated, harm, refute_true=0.05, confirm_false=0.05):
    """Wald's sequential test: (slope, lower, upper). After n items stop and confirm at slope*n + lower
    exceptions or fewer, stop and refute at slope*n + upper or more, else go on."""
    p0, p1 = float(_share(stated, "stated")), float(_share(harm, "harm"))
    g = log(p1 * (1 - p0) / (p0 * (1 - p1)))
    return (log((1 - p0) / (1 - p1)) / g, log(confirm_false / (1 - refute_true)) / g,
            log((1 - confirm_false) / refute_true) / g)


def order(seed, identifiers):
    """The population in the order in which it is looked at: by SHA-256 of seed and identifier. Anybody can
    repeat it, nobody can steer it once the list and the seed are fixed, and a longer sample is the same
    list read further."""
    ids = list(identifiers)
    if len(set(ids)) != len(ids):
        raise ValueError("an identifier stands twice in the list")
    return sorted(ids, key=lambda i: hashlib.sha256(f"{seed}\n{i}".encode()).digest())


def tables():
    """The tables printed in the method."""
    shares, chances = (1, 2, 5, 10), (10, 5, 1)
    out = ["Every X is Y: items to look at, all of them without an exception", "",
           "| Tolerated share | " + " | ".join(f"{c} %" for c in chances) + " |", "| --- |" + " --- |" * len(chances)]
    for s in shares:
        out.append(f"| {s} % | " + " | ".join(str(size(Fraction(s, 100), Fraction(c, 100))) for c in chances) + " |")
    out += ["", "The same for a chance of 5 %, by population", "",
            "| Population | " + " | ".join(f"{s} %" for s in shares) + " |", "| --- |" + " --- |" * len(shares)]
    for pop in (50, 100, 200, 500, 1000, 5000):
        out.append(f"| {pop} | " + " | ".join(str(size(Fraction(s, 100), Fraction(1, 20), pop)) for s in shares) + " |")
    out += ["", "At most S are exceptions, harm begins at H: look at n, confirm with c or fewer", "",
            "| Stated | Harm | n | c |", "| --- | --- | --- | --- |"]
    for s, h in ((1, 5), (2, 10), (5, 10), (5, 15), (10, 20), (10, 30), (20, 40)):
        n, c = plan(Fraction(s, 100), Fraction(h, 100))
        out.append(f"| {s} % | {h} % | {n} | {c} |")
    out += ["", "After the sample: the share of exceptions is below (chance of error 5 %)", "",
            "| Exceptions met | " + " | ".join(f"{n} looked at" for n in (30, 60, 100, 300)) + " |", "| --- |" + " --- |" * 4]
    for k in range(4):
        out.append(f"| {k} | " + " | ".join(f"{100 * most_exceptions(k, n, Fraction(1, 20)):.1f} %" for n in (30, 60, 100, 300)) + " |")
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="what", required=True)

    def pct(text):
        return Fraction(text) / 100

    p = sub.add_parser("size")
    p.add_argument("--share", type=pct, required=True)
    p.add_argument("--chance", type=pct, default=Fraction(1, 20))
    p.add_argument("--population", type=int)
    p = sub.add_parser("plan")
    p.add_argument("--stated", type=pct, required=True)
    p.add_argument("--harm", type=pct, required=True)
    p.add_argument("--refute-true", type=pct, default=Fraction(1, 20))
    p.add_argument("--confirm-false", type=pct, default=Fraction(1, 20))
    p = sub.add_parser("after")
    p.add_argument("--looked-at", type=int, required=True)
    p.add_argument("--exceptions", type=int, required=True)
    p.add_argument("--population", type=int)
    p.add_argument("--chance", type=pct, default=Fraction(1, 20))
    p = sub.add_parser("draw")
    p.add_argument("--seed", required=True)
    p.add_argument("--take", type=int, required=True)
    sub.add_parser("tables")
    a = ap.parse_args(argv)
    try:
        if a.what == "size":
            print(size(a.share, a.chance, a.population))
        elif a.what == "plan":
            n, c = plan(a.stated, a.harm, a.refute_true, a.confirm_false)
            print(f"look at {n}, confirm with {c} or fewer")
        elif a.what == "after":
            most = most_exceptions(a.exceptions, a.looked_at, a.chance, a.population)
            print(f"at most {most} of {a.population}" if a.population else f"below {100 * most:.1f} %")
        elif a.what == "draw":
            for i in order(a.seed, [line.rstrip("\n") for line in sys.stdin if line.strip()])[: a.take]:
                print(i)
        else:
            print(tables())
    except ValueError as exc:
        ap.error(str(exc))


if __name__ == "__main__":
    main()
