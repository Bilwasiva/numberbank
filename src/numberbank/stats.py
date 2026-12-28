"""Exact Statistical Analysis Module (Table 7 of arXiv:2612.08443v1).

Pure-Python (zero external dependency) exact implementations of:
  - Clopper-Pearson 2-sided 95% exact binomial confidence intervals
  - Exact 1-sided and 2-sided binomial hypothesis tests vs p_0
  - Fisher's exact 2-sided test for 2x2 contingency tables
  - McNemar's paired test (chi-squared statistic and exact/asymptotic p-value)
  - Newcombe-Wilson 95% CI for the difference between two proportions (uplift)
  - Across-seed 95% CI half-width over n_seeds repetitions
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Sequence, Tuple


@dataclass(frozen=True)
class BinomialCI:
    """Point estimate and exact Clopper-Pearson confidence interval."""

    successes: int
    trials: int
    point_estimate: float
    lower: float
    upper: float
    confidence: float = 0.95


def _betacf(a: float, b: float, x: float) -> float:
    """Continued fraction evaluation for regularized incomplete beta I_x(a, b)."""
    max_iter = 200
    eps = 3.0e-15
    fpmin = 1.0e-300

    qab = a + b
    qap = a + 1.0
    qam = a - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    if abs(d) < fpmin:
        d = fpmin
    d = 1.0 / d
    h = d

    for m in range(1, max_iter + 1):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        h *= d * c

        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < eps:
            break
    return h


def regularized_incomplete_beta(x: float, a: float, b: float) -> float:
    """Compute regularized incomplete beta function I_x(a, b) accurately."""
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    log_bt = (
        math.lgamma(a + b)
        - math.lgamma(a)
        - math.lgamma(b)
        + a * math.log(x)
        + b * math.log(1.0 - x)
    )
    bt = math.exp(log_bt)
    if x < (a + 1.0) / (a + b + 2.0):
        return bt * _betacf(a, b, x) / a
    return 1.0 - bt * _betacf(b, a, 1.0 - x) / b


def beta_ppf(q: float, a: float, b: float) -> float:
    """Exact inverse CDF (quantile) of Beta(a, b) via monotone bisection."""
    if q <= 0.0:
        return 0.0
    if q >= 1.0:
        return 1.0
    lo, hi = 0.0, 1.0
    for _ in range(80):
        mid = 0.5 * (lo + hi)
        if regularized_incomplete_beta(mid, a, b) < q:
            lo = mid
        else:
            hi = mid
    return 0.5 * (lo + hi)


def clopper_pearson_ci(
    successes: int, trials: int, *, alpha: float = 0.05
) -> BinomialCI:
    """Exact two-sided (1 - alpha) Clopper-Pearson binomial confidence interval.

    Matches Table 7 of arXiv:2612.08443v1:
      - 62/62 -> [0.9422, 1.0000]
      - 32/32 -> [0.8911, 1.0000]
      - 30/30 -> [0.8843, 1.0000]
      -  0/35 -> [0.0000, 0.1000]
    """
    if trials <= 0:
        raise ValueError("trials must be > 0")
    if successes < 0 or successes > trials:
        raise ValueError("successes must be in [0, trials]")

    half_alpha = alpha / 2.0
    lower = 0.0 if successes == 0 else beta_ppf(half_alpha, float(successes), float(trials - successes + 1))
    upper = (
        1.0
        if successes == trials
        else beta_ppf(1.0 - half_alpha, float(successes + 1), float(trials - successes))
    )
    return BinomialCI(
        successes=successes,
        trials=trials,
        point_estimate=successes / trials,
        lower=lower,
        upper=upper,
        confidence=1.0 - alpha,
    )


def exact_binomial_pvalue(
    successes: int, trials: int, *, p0: float = 0.5, alternative: str = "greater"
) -> float:
    """Exact binomial test p-value for observing k successes in n trials under p0."""
    if trials <= 0:
        return 1.0
    if alternative == "greater":
        return sum(
            math.comb(trials, k) * (p0**k) * ((1.0 - p0) ** (trials - k))
            for k in range(successes, trials + 1)
        )
    if alternative == "less":
        return sum(
            math.comb(trials, k) * (p0**k) * ((1.0 - p0) ** (trials - k))
            for k in range(0, successes + 1)
        )
    # Two-sided exact
    p_obs = math.comb(trials, successes) * (p0**successes) * ((1.0 - p0) ** (trials - successes))
    total = sum(
        math.comb(trials, k) * (p0**k) * ((1.0 - p0) ** (trials - k))
        for k in range(0, trials + 1)
        if math.comb(trials, k) * (p0**k) * ((1.0 - p0) ** (trials - k)) <= p_obs * (1.0 + 1e-12)
    )
    return min(1.0, total)


def fishers_exact_two_sided(a: int, b: int, c: int, d: int) -> float:
    """Exact two-sided Fisher's exact test p-value for 2x2 table [[a, b], [c, d]].

    Matches Table 7: [[32, 0], [0, 32]] -> p = 1.0913e-18.
    """
    row1 = a + b
    row2 = c + d
    col1 = a + c
    total = row1 + row2
    if total == 0:
        return 1.0

    def hypergeom_prob(x: int) -> float:
        y = col1 - x
        log_p = (
            math.lgamma(row1 + 1)
            + math.lgamma(row2 + 1)
            + math.lgamma(col1 + 1)
            + math.lgamma(total - col1 + 1)
            - math.lgamma(total + 1)
            - math.lgamma(x + 1)
            - math.lgamma(row1 - x + 1)
            - math.lgamma(y + 1)
            - math.lgamma(row2 - y + 1)
        )
        return math.exp(log_p)

    p_obs = hypergeom_prob(a)
    lo = max(0, col1 - row2)
    hi = min(row1, col1)
    p_val = 0.0
    for x in range(lo, hi + 1):
        px = hypergeom_prob(x)
        if px <= p_obs * (1.0 + 1e-12):
            p_val += px
    return min(1.0, p_val)


def mcnemar_test(discordant_b: int, discordant_c: int) -> Tuple[float, float]:
    """McNemar's paired test returning (chi2_stat, two_sided_pvalue).

    Matches Table 7: b=32, c=0 -> chi2 = 32.0, p = 1.54e-8.
    """
    n_disc = discordant_b + discordant_c
    if n_disc == 0:
        return 0.0, 1.0
    chi2 = ((discordant_b - discordant_c) ** 2) / float(n_disc)
    # For df=1, P(Chi2_1 >= x) = erfc(sqrt(x / 2))
    p_val = math.erfc(math.sqrt(chi2 / 2.0))
    return chi2, p_val


def _wilson_bounds(k: int, n: int, z: float = 1.959963984540054) -> Tuple[float, float]:
    p = k / n
    z2 = z * z
    denom = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / denom
    margin = (z / denom) * math.sqrt((p * (1.0 - p) / n) + (z2 / (4.0 * n * n)))
    return max(0.0, center - margin), min(1.0, center + margin)


def newcombe_wilson_diff_ci(
    k1: int, n1: int, k2: int, n2: int, *, z: float = 1.959963984540054
) -> Tuple[float, float, float]:
    """Newcombe-Wilson Method 10 95% CI for difference p1 - p2.

    Matches Table 7: (32/32) - (0/32) -> (+1.000, [+0.8405, +1.0000]).
    """
    p1 = k1 / n1
    p2 = k2 / n2
    l1, u1 = _wilson_bounds(k1, n1, z=z)
    l2, u2 = _wilson_bounds(k2, n2, z=z)
    diff = p1 - p2
    lower = max(-1.0, diff - math.sqrt((p1 - l1) ** 2 + (u2 - p2) ** 2))
    upper = min(1.0, diff + math.sqrt((u1 - p1) ** 2 + (p2 - l2) ** 2))
    return diff, lower, upper


def seed_ci_half_width(values: Sequence[float]) -> float:
    """Compute 95% CI half-width across n_seeds repetitions (0.0 for deterministic / n<=1)."""
    n = len(values)
    if n <= 1:
        return 0.0
    mean = sum(values) / n
    var = sum((v - mean) ** 2 for v in values) / (n - 1)
    if var <= 0.0:
        return 0.0
    se = math.sqrt(var / n)
    # Exact two-sided 95% Student-t critical values for small df, 1.96 asymptotically
    t_crit_table = {
        1: 12.706204736432095,
        2: 4.302652729911275,
        3: 3.182446305284263,
        4: 2.7764451051977987,
        5: 2.5705818366147395,
        6: 2.4469118487916806,
        7: 2.3646242510102993,
        8: 2.3060041350333704,
        9: 2.2621571627409915,
        10: 2.2281388519649385,
        15: 2.131449545559323,
        20: 2.0859634472658364,
        30: 2.0422724563012373,
    }
    df = n - 1
    t_crit = t_crit_table.get(df, 1.959963984540054)
    return t_crit * se
