"""The numbers of section 4 of the method, checked by counting, not by trusting the formulas.

    python -m pytest tests/test_sampling.py
"""

import hashlib
import subprocess
import sys
from fractions import Fraction as F
from itertools import combinations, product
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import sampling as s  # noqa: E402


def test_the_chance_by_counting_every_sample():
    for pop, exc, n in product(range(2, 9), range(0, 4), range(1, 5)):
        if exc > pop or n > pop:
            continue
        samples = list(combinations(range(pop), n))  # items 0 .. exc-1 are the exceptions
        for k in range(n + 1):
            by_hand = F(sum(sum(i < exc for i in x) <= k for x in samples), len(samples))
            assert s.at_most(k, n, population=pop, exceptions=exc) == by_hand


def test_the_chance_by_counting_every_outcome():
    p = F(1, 3)
    for n in range(1, 7):
        for k in range(n + 1):
            by_hand = sum(p ** sum(x) * (1 - p) ** (n - sum(x)) for x in product((0, 1), repeat=n) if sum(x) <= k)
            assert s.at_most(k, n, p) == by_hand


def test_sizes_are_the_smallest_that_do():
    assert [s.size(F(x, 100), F(1, 20)) for x in (1, 2, 5, 10)] == [299, 149, 59, 29]  # as widely published
    for share, chance, pop in ((F(1, 100), F(1, 20), 200), (F(5, 100), F(1, 100), 77), (F(1, 10), F(1, 10), 10), (F(1, 50), F(1, 20), None)):
        n = s.size(share, chance, pop)
        exc = None if pop is None else -(-share.numerator * pop // share.denominator)
        assert s.at_most(0, n, share, population=pop, exceptions=exc) <= chance
        assert n == 1 or s.at_most(0, n - 1, share, population=pop, exceptions=exc) > chance
    assert s.size(F(1, 100), F(1, 20), 5) == 5  # one exception among five: look at all of them


def test_a_larger_population_never_needs_much_more():
    last = 0
    for pop in (20, 40, 100, 200, 1000, 5000):
        n = s.size(F(1, 20), F(1, 20), pop)
        assert last <= n <= 59
        last = n


def test_what_may_be_said_afterwards():
    """The bound holds: with more exceptions than it says, so few would be met in at most 5 % of samples."""
    for k, n in ((0, 59), (1, 30), (3, 100)):
        b = s.most_exceptions(k, n, F(1, 20))
        assert s.at_most(k, n, F(b + 1e-6)) <= F(1, 20) < s.at_most(k, n, F(b - 1e-6))
    for k, n, pop in ((0, 45, 100), (2, 59, 6400), (0, 10, 10), (3, 10, 10)):
        b = s.most_exceptions(k, n, F(1, 20), pop)
        assert b == pop - n + k or s.at_most(k, n, population=pop, exceptions=b + 1) <= F(1, 20)
        assert s.at_most(k, n, population=pop, exceptions=b) > F(1, 20)
    assert s.most_exceptions(3, 10, F(1, 20), 10) == 3  # everything was looked at
    assert s.most_exceptions(4, 4, F(1, 20)) == 1.0


@pytest.mark.parametrize("stated, harm", [(1, 5), (2, 10), (5, 15), (10, 20), (10, 30), (20, 40)])
def test_plans_keep_both_errors(stated, harm):
    stated, harm, e = F(stated, 100), F(harm, 100), F(1, 20)
    n, c = s.plan(stated, harm)
    assert 1 - s.at_most(c, n, stated) <= e and s.at_most(c, n, harm) <= e
    for m in range(max(1, n - 3), n):  # and nothing a little smaller does
        assert not any(1 - s.at_most(d, m, stated) <= e and s.at_most(d, m, harm) <= e for d in range(m))


def test_the_bayes_rule_is_the_beta_distribution():
    """P(share > x | k of n) with a flat start, against numerical integration of share^k (1-share)^(n-k)."""
    for k, n, x in ((0, 20, F(1, 10)), (2, 59, F(1, 20)), (5, 12, F(1, 2))):
        steps = 20000

        def part(a, b, k=k, n=n):
            h = (b - a) / steps
            return sum(((a + (i + 0.5) * h) ** k) * ((1 - a - (i + 0.5) * h) ** (n - k)) for i in range(steps)) * h

        assert float(s.belief(k, n, x)) == pytest.approx(part(float(x), 1) / part(0, 1), rel=1e-5)


def run_to_the_end(p, stated, harm, limit=3000, last=None):
    """Wald's test by exact recursion: (chance to refute, average number looked at). ``last``: (n, c) of
    the fixed plan, which decides if neither line has been reached after n items."""
    slope, low, high = s.lines(stated, harm)
    alive, refuted, average = {0: 1.0}, 0.0, 0.0
    for n in range(1, limit):
        average += sum(alive.values())
        new = {}
        for k, w in alive.items():
            for j, q in ((k, 1 - p), (k + 1, p)):
                new[j] = new.get(j, 0.0) + w * q
        alive = {}
        for k, w in new.items():
            if k >= slope * n + high:
                refuted += w
            elif k > slope * n + low:
                alive[k] = w
        if last and n == last[0]:
            return refuted + sum(w for k, w in alive.items() if k > last[1]), average
        if sum(alive.values()) < 1e-12:
            break
    return refuted, average


def test_the_sequential_test_keeps_the_errors_and_saves_work():
    n, _ = s.plan(F(1, 10), F(1, 5))
    true, average_true = run_to_the_end(0.10, F(1, 10), F(1, 5))
    false, average_false = run_to_the_end(0.20, F(1, 10), F(1, 5))
    assert true <= 0.05 and 1 - false <= 0.05
    assert n == 135 and round(average_true) == 75 and round(average_false) == 65


def test_the_order_can_be_repeated_and_read_further():
    ids = [f"PR-{i}" for i in range(500)]
    got = s.order("seed", ids)
    assert got == s.order("seed", reversed(ids)) and sorted(got) == sorted(ids) and got != s.order("other", ids)
    assert got[0] == min(ids, key=lambda i: hashlib.sha256(b"seed\n" + i.encode()).hexdigest())
    with pytest.raises(ValueError, match="twice"):
        s.order("seed", ["a", "a"])


def test_every_item_comes_first_about_as_often():
    first = [0] * 10
    for i in range(5000):
        first[int(s.order(str(i), map(str, range(10)))[0])] += 1
    assert all(400 < n < 600 for n in first)


def test_nonsense_is_refused():
    for call in (lambda: s.size(0, F(1, 20)), lambda: s.size(F(1, 20), 1), lambda: s.plan(F(1, 5), F(1, 10)),
                 lambda: s.plan(F(50, 1000), F(51, 1000)), lambda: s.most_exceptions(3, 2, F(1, 20)),
                 lambda: s.most_exceptions(0, 20, F(1, 20), 10)):
        with pytest.raises(ValueError):
            call()


def test_the_command_line():
    def out(*args, text=None):
        p = subprocess.run([sys.executable, str(ROOT / "tools" / "sampling.py"), *args], capture_output=True, text=True, input=text)
        return p.returncode, p.stdout.strip()

    assert out("size", "--share", "5", "--population", "100") == (0, "45")
    assert out("plan", "--stated", "10", "--harm", "20") == (0, "look at 135, confirm with 19 or fewer")
    assert out("after", "--looked-at", "59", "--exceptions", "2", "--population", "6400")[1].startswith("at most 6")
    assert out("draw", "--seed", "x", "--take", "2", text="a\nb\nc\n")[1].split() == s.order("x", "abc")[:2]
    assert out("size", "--share", "0")[0] == 2


@pytest.mark.parametrize("stated, harm", [(1, 5), (2, 10), (5, 15), (10, 20), (20, 40)])
def test_stopping_at_the_fixed_plan_costs_little(stated, harm):
    stated, harm = F(stated, 100), F(harm, 100)
    plan = s.plan(stated, harm)
    true, a = run_to_the_end(float(stated), stated, harm, last=plan)
    false, b = run_to_the_end(float(harm), stated, harm, last=plan)
    print(plan, round(true, 4), round(1 - false, 4), round(a), round(b))
    assert true <= 0.07 and 1 - false <= 0.07 and max(a, b) < 0.75 * plan[0]
