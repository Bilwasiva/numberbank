"""Zero-Dependency Forensic Statistical Plausibility Suite (v4.0).

Unifies pre-compile cryptographic gating with post-hoc forensic meta-science
(Brown & Heathers 2017 GRIM; Anaya 2016 GRIMMER; Heathers et al. 2018 SPRITE;
Nuijten & Polanin 2020 statcheck) using 100% pure Python stdlib mathematics:

  1. Exact Special-Function p-Value Engine (t, z, F, chi^2, Pearson r)
     using Lentz continued-fraction regularized incomplete beta & gamma functions.
  2. `check_grim`   - Exact integer-granularity mean realizability test.
  3. `check_grimmer`- Exact integer-granularity SD realizability + sum-of-squares parity test.
  4. `check_sprite_bounds` - Exact discrete minimum & maximum feasible SD on bounded [L, U] scales.
  5. `scan_forensic_faults` - Scans LaTeX/text/PDF manuscripts for:
       - `statcheck_decision_error` (reported p flips statistical significance vs recomputed p)
       - `statcheck_p_mismatch`     (reported p disagrees numerically beyond statistic rounding ULP)
       - `grim_impossibility`       (reported mean mathematically impossible for integer N)
       - `grimmer_impossibility`    (reported SD mathematically impossible for integer N & mean)
       - `sprite_sd_impossible`     (reported SD falls outside feasible [s_min, s_max] on [L, U])
  6. `audit_ledger_free` - Standalone ledger-free manuscript audit combining Security +
     Claims + Table Algebra + Statistical Forensics + Truncated-Axis detection for any
     published arXiv paper or peer-review submission lacking a `ledger.json`.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from decimal import Decimal, ROUND_HALF_EVEN, ROUND_HALF_UP
from typing import Any, Dict, List, Optional, Tuple

from numberbank.ast_lexer import _is_escaped, _line_col_table, _offset_to_line_col
from numberbank.claims import ClaimFault, scan_claim_faults
from numberbank.security import SecurityFault, scan_security_faults
from numberbank.table_algebra import TableAlgebraFault, scan_table_algebra_faults


# ---------------------------------------------------------------------------
# Exact Pure-Python Special Functions (Incomplete Beta & Incomplete Gamma)
# ---------------------------------------------------------------------------

def _betacf(a: float, b: float, x: float) -> float:
    max_iter = 200
    eps = 3.0e-14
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


def reg_incomplete_beta(x: float, a: float, b: float) -> float:
    """Regularized incomplete beta function I_x(a, b) in [0, 1]."""
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    bt = math.exp(
        math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b) + a * math.log(x) + b * math.log(1.0 - x)
    )
    if x < (a + 1.0) / (a + b + 2.0):
        return bt * _betacf(a, b, x) / a
    return 1.0 - bt * _betacf(b, a, 1.0 - x) / b


def reg_upper_incomplete_gamma(s: float, x: float) -> float:
    """Regularized upper incomplete gamma Q(s, x) = Gamma(s, x) / Gamma(s) in [0, 1]."""
    if x <= 0.0:
        return 1.0
    if s <= 0.0:
        return 0.0
    gln = math.lgamma(s)
    if x < s + 1.0:
        # Series representation for lower incomplete gamma P(s, x)
        ap = s
        term = 1.0 / s
        total = term
        for _ in range(300):
            ap += 1.0
            term *= x / ap
            total += term
            if abs(term) < abs(total) * 1.0e-14:
                break
        p_lower = total * math.exp(-x + s * math.log(x) - gln)
        return max(0.0, min(1.0, 1.0 - p_lower))
    # Lentz continued fraction for upper incomplete gamma Q(s, x)
    fpmin = 1.0e-300
    b = x + 1.0 - s
    c = 1.0 / fpmin
    d = 1.0 / b if abs(b) >= fpmin else 1.0 / fpmin
    h = d
    for i in range(1, 300):
        an = -i * (i - s)
        b += 2.0
        d = an * d + b
        if abs(d) < fpmin:
            d = fpmin
        c = b + an / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < 1.0e-14:
            break
    q_upper = math.exp(-x + s * math.log(x) - gln) * h
    return max(0.0, min(1.0, q_upper))


def p_from_z(z_val: float) -> float:
    """Exact two-sided p-value from standard normal Z statistic."""
    return math.erfc(abs(z_val) / math.sqrt(2.0))


def p_from_t(t_val: float, df: float) -> float:
    """Exact two-sided p-value from Student's t(df) statistic."""
    if df <= 0.0:
        return 1.0
    x = df / (df + t_val * t_val)
    return max(0.0, min(1.0, reg_incomplete_beta(x, 0.5 * df, 0.5)))


def p_from_chi2(chi2_val: float, df: float) -> float:
    """Exact upper-tail p-value from chi-squared(df) statistic."""
    if df <= 0.0 or chi2_val < 0.0:
        return 1.0
    return reg_upper_incomplete_gamma(0.5 * df, 0.5 * chi2_val)


def p_from_f(f_val: float, df1: float, df2: float) -> float:
    """Exact upper-tail p-value from F(df1, df2) statistic."""
    if df1 <= 0.0 or df2 <= 0.0 or f_val < 0.0:
        return 1.0
    if f_val == 0.0:
        return 1.0
    x = df2 / (df2 + df1 * f_val)
    return max(0.0, min(1.0, reg_incomplete_beta(x, 0.5 * df2, 0.5 * df1)))


def p_from_r(r_val: float, df: float) -> float:
    """Exact two-sided p-value from Pearson correlation r(df) where df = N - 2."""
    if df <= 0.0:
        return 1.0
    ar = abs(r_val)
    if ar >= 1.0:
        return 0.0
    t_val = ar * math.sqrt(df / (1.0 - ar * ar))
    return p_from_t(t_val, df)


# ---------------------------------------------------------------------------
# GRIM, GRIMMER, and SPRITE Discrete Bounds
# ---------------------------------------------------------------------------

def _fmt_dec(val: Decimal, decimals: int, rounding_mode: str) -> str:
    q = Decimal(1) if decimals == 0 else Decimal(10) ** (-decimals)
    r = val.quantize(q, rounding=rounding_mode)
    return f"{r:.{decimals}f}"


def check_grim(mean_str: str, n: int, *, items: int = 1) -> Tuple[bool, str]:
    """Exact GRIM test (Brown & Heathers 2017) for integer-valued observations.

    Returns `(is_possible, explanation)`. Conservative: passes if EITHER
    ROUND_HALF_EVEN or ROUND_HALF_UP reproduces `mean_str`, or if `n * items >= 10**d`.
    """
    clean = mean_str.strip().lstrip("+")
    decimals = len(clean.split(".", 1)[1]) if "." in clean else 0
    total_n = n * items
    if total_n <= 0 or decimals == 0:
        return True, "GRIM skipped (non-positive N or 0 decimals)."
    if total_n >= 10 ** decimals:
        return True, f"GRIM trivially satisfied (N*items={total_n} >= 10^{decimals})."

    target_val = Decimal(clean)
    target_fmt = f"{target_val:.{decimals}f}"
    approx_sum = int(round(float(target_val) * total_n))
    for k in range(approx_sum - 2, approx_sum + 3):
        cand = Decimal(k) / Decimal(total_n)
        for mode in (ROUND_HALF_EVEN, ROUND_HALF_UP):
            if _fmt_dec(cand, decimals, mode) == target_fmt:
                return True, f"GRIM consistent (sum={k}, {k}/{total_n} -> {target_fmt})."

    nearest = Decimal(approx_sum) / Decimal(total_n)
    return (
        False,
        f"GRIM impossibility: mean {target_fmt} cannot arise from N={total_n} integer observations "
        f"(nearest possible is {approx_sum}/{total_n} = {float(nearest):.{decimals + 2}f}).",
    )


def check_grimmer(mean_str: str, sd_str: str, n: int, *, items: int = 1) -> Tuple[bool, str]:
    """Exact GRIMMER test (Anaya 2016) checking integer-data SD & sum-of-squares parity."""
    grim_ok, grim_msg = check_grim(mean_str, n, items=items)
    if not grim_ok:
        return False, grim_msg
    total_n = n * items
    if total_n <= 1:
        return True, "GRIMMER skipped (N <= 1)."
    sd_clean = sd_str.strip().lstrip("+")
    d_sd = len(sd_clean.split(".", 1)[1]) if "." in sd_clean else 0
    if d_sd == 0 or total_n > 99:
        return True, "GRIMMER skipped (0 decimals or N > 99)."

    sd_val = float(sd_clean)
    if sd_val < 0:
        return False, f"GRIMMER impossibility: negative SD {sd_clean}."

    target_mean = Decimal(mean_str.strip().lstrip("+"))
    d_m = len(mean_str.strip().split(".", 1)[1]) if "." in mean_str else 0
    mean_fmt = f"{target_mean:.{d_m}f}"
    sd_fmt = f"{Decimal(sd_clean):.{d_sd}f}"

    # Find all GRIM-valid integer sums S
    approx_s = int(round(float(target_mean) * total_n))
    valid_sums: List[int] = []
    for k in range(approx_s - 2, approx_s + 3):
        cand = Decimal(k) / Decimal(total_n)
        if any(_fmt_dec(cand, d_m, mode) == mean_fmt for mode in (ROUND_HALF_EVEN, ROUND_HALF_UP)):
            valid_sums.append(k)
    if not valid_sums:
        return False, grim_msg

    half_ulp = 0.5 * (10.0 ** (-d_sd))
    s_lo = max(0.0, sd_val - half_ulp - 1e-9)
    s_hi = sd_val + half_ulp + 1e-9

    # For integer observations x_i, Q = sum(x_i^2) is an integer with Q == S (mod 2)
    # and sample variance s^2 = (Q - S^2 / N) / (N - 1).
    for s_int in valid_sums:
        q_lo = math.ceil((total_n - 1) * (s_lo * s_lo) + (s_int * s_int) / total_n - 1e-9)
        q_hi = math.floor((total_n - 1) * (s_hi * s_hi) + (s_int * s_int) / total_n + 1e-9)
        for q_int in range(max(0, q_lo), max(0, q_hi) + 1):
            if (q_int % 2) != (s_int % 2):
                continue  # Parity invariant: x^2 == x (mod 2) for all integers!
            var = (q_int - (s_int * s_int) / total_n) / (total_n - 1)
            if var < -1e-12:
                continue
            cand_sd = Decimal(str(math.sqrt(max(0.0, var))))
            if any(_fmt_dec(cand_sd, d_sd, mode) == sd_fmt for mode in (ROUND_HALF_EVEN, ROUND_HALF_UP)):
                return True, f"GRIMMER consistent (S={s_int}, sum_sq={q_int})."

    return (
        False,
        f"GRIMMER impossibility: SD={sd_fmt} is mathematically impossible for N={total_n} integer "
        f"observations with mean M={mean_fmt} (no integer sum-of-squares satisfies parity and rounding).",
    )


def check_sprite_bounds(
    mean_val: float,
    sd_val: float,
    n: int,
    scale_min: int,
    scale_max: int,
    *,
    sd_decimals: int = 2,
) -> Tuple[bool, float, float, str]:
    """Exact discrete SPRITE feasible SD bounds [s_min, s_max] on integer scale [L, U]."""
    if n <= 1 or scale_max <= scale_min:
        return True, 0.0, 0.0, "SPRITE skipped."
    if mean_val < scale_min - 1e-6 or mean_val > scale_max + 1e-6:
        return (
            False,
            0.0,
            0.0,
            f"SPRITE impossibility: mean {mean_val} falls outside scale bounds [{scale_min}, {scale_max}].",
        )
    s_int = int(round(mean_val * n))
    s_int = max(n * scale_min, min(n * scale_max, s_int))
    exact_mean = s_int / n

    # Minimum variance: distribute S across floor(mean) and ceil(mean)
    lo_val = s_int // n
    n_hi = s_int - n * lo_val
    n_lo = n - n_hi
    ss_min = n_lo * ((lo_val - exact_mean) ** 2) + n_hi * ((lo_val + 1 - exact_mean) ** 2)
    sd_min = math.sqrt(max(0.0, ss_min / (n - 1)))

    # Maximum variance: push observations to scale_min and scale_max (+ at most 1 middle integer)
    excess = s_int - n * scale_min
    span = scale_max - scale_min
    n_max = excess // span
    rem = excess % span
    if rem == 0:
        n_min = n - n_max
        ss_max = n_min * ((scale_min - exact_mean) ** 2) + n_max * ((scale_max - exact_mean) ** 2)
    else:
        mid = scale_min + rem
        n_min = n - n_max - 1
        ss_max = (
            n_min * ((scale_min - exact_mean) ** 2)
            + ((mid - exact_mean) ** 2)
            + n_max * ((scale_max - exact_mean) ** 2)
        )
    sd_max = math.sqrt(max(0.0, ss_max / (n - 1)))

    tol = 0.5 * (10.0 ** (-sd_decimals)) + 1e-4
    if sd_val < sd_min - tol or sd_val > sd_max + tol:
        return (
            False,
            sd_min,
            sd_max,
            f"SPRITE impossibility: SD={sd_val} falls outside exact feasible bounds "
            f"[{sd_min:.4f}, {sd_max:.4f}] for N={n}, M={mean_val} on [{scale_min}, {scale_max}].",
        )
    return True, sd_min, sd_max, f"SPRITE feasible within [{sd_min:.4f}, {sd_max:.4f}]."


# ---------------------------------------------------------------------------
# Manuscript Forensic Scanner (Statcheck + GRIM/GRIMMER + SPRITE)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ForensicFault:
    """Single post-hoc statistical plausibility / forensic verification fault."""

    fault_type: str  # statcheck_decision_error | statcheck_p_mismatch | grim_impossibility | grimmer_impossibility | sprite_sd_impossible
    line: int
    column: int
    message: str
    snippet: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "fault_type": self.fault_type,
            "line": self.line,
            "column": self.column,
            "message": self.message,
            "snippet": self.snippet,
        }


_PVAL_PART = (
    r"(?P<pop>[=<>]|\\le|\\ge|\\leq|\\geq)\s*"
    r"(?:"
    r"(?P<pmant>[0-9]+(?:\.[0-9]+)?)\s*\\times\s*10\^\{\s*(?P<pexp>[+\-]?[0-9]+)\s*\}"
    r"|(?P<psci>[0-9]+(?:\.[0-9]+)?[eE][+\-]?[0-9]+)"
    r"|(?P<pplain>0?\.[0-9]+|[0-9]+\.[0-9]+)"
    r")"
)

_T_STAT_RE = re.compile(
    r"(?<![A-Za-z\\])\$?\bt\s*\(\s*(?P<df>\d+(?:\.\d+)?)\s*\)\s*=\s*(?P<stat>[+\-]?\d+(?:\.\d+)?)\$?"
    r"\s*[,;]\s*\$?p\s*" + _PVAL_PART,
    re.IGNORECASE,
)
_F_STAT_RE = re.compile(
    r"(?<![A-Za-z\\])\$?\bF\s*\(\s*(?P<df1>\d+(?:\.\d+)?)\s*,\s*(?P<df2>\d+(?:\.\d+)?)\s*\)\s*=\s*(?P<stat>\d+(?:\.\d+)?)\$?"
    r"\s*[,;]\s*\$?p\s*" + _PVAL_PART,
)
_CHI2_STAT_RE = re.compile(
    r"(?:\\chi\^\{?2\}?|chi2|chi\^2|\u03c7\u00b2)\s*\(\s*(?:df\s*=\s*)?(?P<df>\d+(?:\.\d+)?)(?:\s*,\s*N\s*=\s*\d+)?\s*\)\s*=\s*(?P<stat>\d+(?:\.\d+)?)\$?"
    r"\s*[,;]\s*\$?p\s*" + _PVAL_PART,
    re.IGNORECASE,
)
_R_STAT_RE = re.compile(
    r"(?<![A-Za-z\\])\$?\br\s*\(\s*(?P<df>\d+)\s*\)\s*=\s*(?P<stat>[+\-]?0?\.\d+)\$?"
    r"\s*[,;]\s*\$?p\s*" + _PVAL_PART,
)
_Z_STAT_RE = re.compile(
    r"(?<![A-Za-z\\])\$?\bz\s*=\s*(?P<stat>[+\-]?\d+(?:\.\d+)?)\$?"
    r"\s*[,;]\s*\$?p\s*" + _PVAL_PART,
)

# Explicit integer-scale summary statistics: e.g. "Likert (1-7) rating: N = 28, M = 3.45, SD = 1.12"
# or "N = 28, M = 3.45, SD = 1.12" (APA style with explicit integer N <= 99 and 2+ decimal M)
_SCALE_PREFIX_RE = re.compile(
    r"(?P<scale>(?:1|0)\s*[-–]\s*(?P<smax>[3-9]|10))\s*(?:point\s+)?(?:Likert|scale|rating)",
    re.IGNORECASE,
)
_GRIM_APA_RE = re.compile(
    r"\bN\s*=\s*(?P<n>\d{1,2})\b[^.\n]{0,30}?"
    r"\bM\s*=\s*(?P<m>\d+\.\d{2,})"
    r"(?:[^.\n]{0,25}?\bSD\s*=\s*(?P<sd>\d+\.\d{2,}))?",
)


def _extract_p_from_match(m: re.Match) -> Tuple[Optional[float], str, int]:
    op = m.group("pop")
    if m.group("pmant") is not None and m.group("pexp") is not None:
        return float(m.group("pmant")) * (10.0 ** int(m.group("pexp"))), op, 4
    if m.group("psci") is not None:
        return float(m.group("psci")), op, 4
    if m.group("pplain") is not None:
        s = m.group("pplain")
        d = len(s.split(".", 1)[1]) if "." in s else 0
        return float(s), op, d
    return None, op, 3


def _stat_half_ulp(s: str) -> float:
    clean = s.strip().lstrip("+-")
    d = len(clean.split(".", 1)[1]) if "." in clean else 0
    return 0.5 * (10.0 ** (-d))


def _strip_comments_fast(source: str) -> str:
    if "%" not in source:
        return source
    parts: List[str] = []
    n = len(source)
    last = 0
    i = 0
    while True:
        pos = source.find("%", i)
        if pos == -1:
            parts.append(source[last:])
            break
        if not _is_escaped(source, pos):
            nl = source.find("\n", pos)
            end = n if nl == -1 else nl
            parts.append(source[last:pos])
            parts.append(" " * (end - pos))
            last = end
            i = end + 1
        else:
            i = pos + 1
    return "".join(parts)


def _evaluate_stat_p(
    test_label: str,
    p_lo: float,
    p_hi: float,
    p_mid: float,
    rep_p: float,
    op: str,
    p_decimals: int,
    alpha: float,
    line: int,
    col: int,
    snippet: str,
) -> Optional[ForensicFault]:
    p_tol = 0.5 * (10.0 ** (-p_decimals)) + 1e-4

    # Check decision error first (significance flip across alpha)
    if op in ("=", "<", r"\le", r"\leq") and rep_p < alpha and p_lo >= alpha + 1e-4:
        return ForensicFault(
            fault_type="statcheck_decision_error",
            line=line,
            column=col,
            message=(
                f"Statistical decision error ({test_label}): reported p {op} {rep_p:.4g} (< {alpha}), "
                f"but exact recomputed p = {p_mid:.4g} (range [{p_lo:.4g}, {p_hi:.4g}] >= {alpha})."
            ),
            snippet=snippet,
        )
    if op in ("=", ">", r"\ge", r"\geq") and rep_p >= alpha and p_hi < alpha - 1e-4:
        return ForensicFault(
            fault_type="statcheck_decision_error",
            line=line,
            column=col,
            message=(
                f"Statistical decision error ({test_label}): reported p {op} {rep_p:.4g} (>= {alpha}), "
                f"but exact recomputed p = {p_mid:.4g} (< {alpha})."
            ),
            snippet=snippet,
        )

    # Check numeric consistency for exact '=' or contradicted inequalities
    if op == "=":
        if rep_p < p_lo - p_tol - 0.005 or rep_p > p_hi + p_tol + 0.005:
            return ForensicFault(
                fault_type="statcheck_p_mismatch",
                line=line,
                column=col,
                message=(
                    f"Reported p-value mismatch ({test_label}): manuscript reports p = {rep_p:.4g}, "
                    f"but exact recomputed p = {p_mid:.4g} (allowed interval [{p_lo:.4g}, {p_hi:.4g}])."
                ),
                snippet=snippet,
            )
    elif op in ("<", r"\le", r"\leq") and p_lo > rep_p + p_tol + 0.005:
        return ForensicFault(
            fault_type="statcheck_p_mismatch",
            line=line,
            column=col,
            message=(
                f"False p-value bound ({test_label}): manuscript claims p {op} {rep_p:.4g}, "
                f"but exact recomputed p = {p_mid:.4g}."
            ),
            snippet=snippet,
        )
    elif op in (">", r"\ge", r"\geq") and p_hi < rep_p - p_tol - 0.005:
        return ForensicFault(
            fault_type="statcheck_p_mismatch",
            line=line,
            column=col,
            message=(
                f"False p-value bound ({test_label}): manuscript claims p {op} {rep_p:.4g}, "
                f"but exact recomputed p = {p_mid:.4g}."
            ),
            snippet=snippet,
        )
    return None


def scan_forensic_faults(
    source: str,
    *,
    alpha: float = 0.05,
    is_latex: bool = True,
) -> List[ForensicFault]:
    """Scan manuscript text for statistical test inconsistencies, GRIM, GRIMMER, and SPRITE faults."""
    cleaned = _strip_comments_fast(source) if is_latex else source
    if is_latex:
        bd = cleaned.find(r"\begin{document}")
        if bd != -1:
            body_start = bd + len(r"\begin{document}")
            cleaned = (" " * body_start) + cleaned[body_start:]

    line_starts: Optional[List[int]] = None
    faults: List[ForensicFault] = []

    def _lc(pos: int) -> Tuple[int, int]:
        nonlocal line_starts
        if line_starts is None:
            line_starts = _line_col_table(source)
        return _offset_to_line_col(pos, line_starts)

    def _snip(s: int, e: int) -> str:
        return source[max(0, s - 12) : min(len(source), e + 12)].replace("\n", " ").strip()

    # 1. t(df) = X, p ...
    if "(" in cleaned and "p" in cleaned.lower():
        for m in _T_STAT_RE.finditer(cleaned):
            rep_p, op, pd = _extract_p_from_match(m)
            if rep_p is None:
                continue
            df = float(m.group("df"))
            st_s = m.group("stat")
            st = abs(float(st_s))
            hu = _stat_half_ulp(st_s)
            p_mid = p_from_t(st, df)
            p_lo = p_from_t(st + hu, df)
            p_hi = p_from_t(max(0.0, st - hu), df)
            line, col = _lc(m.start())
            flt = _evaluate_stat_p(f"t({df:g})={st_s}", p_lo, p_hi, p_mid, rep_p, op, pd, alpha, line, col, _snip(m.start(), m.end()))
            if flt:
                faults.append(flt)

        # 2. F(df1, df2) = X, p ...
        for m in _F_STAT_RE.finditer(cleaned):
            rep_p, op, pd = _extract_p_from_match(m)
            if rep_p is None:
                continue
            df1, df2 = float(m.group("df1")), float(m.group("df2"))
            st_s = m.group("stat")
            st = float(st_s)
            hu = _stat_half_ulp(st_s)
            p_mid = p_from_f(st, df1, df2)
            p_lo = p_from_f(st + hu, df1, df2)
            p_hi = p_from_f(max(0.0, st - hu), df1, df2)
            line, col = _lc(m.start())
            flt = _evaluate_stat_p(f"F({df1:g},{df2:g})={st_s}", p_lo, p_hi, p_mid, rep_p, op, pd, alpha, line, col, _snip(m.start(), m.end()))
            if flt:
                faults.append(flt)

        # 3. chi^2(df) = X, p ...
        for m in _CHI2_STAT_RE.finditer(cleaned):
            rep_p, op, pd = _extract_p_from_match(m)
            if rep_p is None:
                continue
            df = float(m.group("df"))
            st_s = m.group("stat")
            st = float(st_s)
            hu = _stat_half_ulp(st_s)
            p_mid = p_from_chi2(st, df)
            p_lo = p_from_chi2(st + hu, df)
            p_hi = p_from_chi2(max(0.0, st - hu), df)
            line, col = _lc(m.start())
            flt = _evaluate_stat_p(f"chi2({df:g})={st_s}", p_lo, p_hi, p_mid, rep_p, op, pd, alpha, line, col, _snip(m.start(), m.end()))
            if flt:
                faults.append(flt)

        # 4. r(df) = X, p ...
        for m in _R_STAT_RE.finditer(cleaned):
            rep_p, op, pd = _extract_p_from_match(m)
            if rep_p is None:
                continue
            df = float(m.group("df"))
            st_s = m.group("stat")
            st = abs(float(st_s))
            if st >= 1.0:
                continue
            hu = _stat_half_ulp(st_s)
            p_mid = p_from_r(st, df)
            p_lo = p_from_r(min(0.999999, st + hu), df)
            p_hi = p_from_r(max(0.0, st - hu), df)
            line, col = _lc(m.start())
            flt = _evaluate_stat_p(f"r({int(df)})={st_s}", p_lo, p_hi, p_mid, rep_p, op, pd, alpha, line, col, _snip(m.start(), m.end()))
            if flt:
                faults.append(flt)

    # 5. z = X, p ...
    if "=" in cleaned and "p" in cleaned.lower():
        for m in _Z_STAT_RE.finditer(cleaned):
            rep_p, op, pd = _extract_p_from_match(m)
            if rep_p is None:
                continue
            st_s = m.group("stat")
            st = abs(float(st_s))
            hu = _stat_half_ulp(st_s)
            p_mid = p_from_z(st)
            p_lo = p_from_z(st + hu)
            p_hi = p_from_z(max(0.0, st - hu))
            line, col = _lc(m.start())
            flt = _evaluate_stat_p(f"z={st_s}", p_lo, p_hi, p_mid, rep_p, op, pd, alpha, line, col, _snip(m.start(), m.end()))
            if flt:
                faults.append(flt)

    # 6. GRIM / GRIMMER / SPRITE integer-granularity checks on APA `N = ..., M = ..., SD = ...`
    if "=" in cleaned and "N" in cleaned and "M" in cleaned:
        for m in _GRIM_APA_RE.finditer(cleaned):
            n_val = int(m.group("n"))
            m_str = m.group("m")
            sd_str = m.group("sd")
            line, col = _lc(m.start())
            snip = _snip(m.start(), m.end())

            g_ok, g_msg = check_grim(m_str, n_val)
            if not g_ok:
                faults.append(
                    ForensicFault(
                        fault_type="grim_impossibility",
                        line=line,
                        column=col,
                        message=g_msg,
                        snippet=snip,
                    )
                )
                continue
            if sd_str is not None:
                gr_ok, gr_msg = check_grimmer(m_str, sd_str, n_val)
                if not gr_ok:
                    faults.append(
                        ForensicFault(
                            fault_type="grimmer_impossibility",
                            line=line,
                            column=col,
                            message=gr_msg,
                            snippet=snip,
                        )
                    )
                prefix_win = cleaned[max(0, m.start() - 72) : m.start()]
                sm = _SCALE_PREFIX_RE.search(prefix_win)
                if sm:
                    smin = 0 if sm.group("scale").strip().startswith("0") else 1
                    smax = int(sm.group("smax"))
                    d_sd = len(sd_str.split(".", 1)[1]) if "." in sd_str else 2
                    sp_ok, _, _, sp_msg = check_sprite_bounds(
                        float(m_str), float(sd_str), n_val, smin, smax, sd_decimals=d_sd
                    )
                    if not sp_ok:
                        faults.append(
                            ForensicFault(
                                fault_type="sprite_sd_impossible",
                                line=line,
                                column=col,
                                message=sp_msg,
                                snippet=snip,
                            )
                        )

    if len(faults) > 1:
        faults.sort(key=lambda f: (f.line, f.column, f.fault_type))
    return faults


@dataclass(frozen=True)
class LedgerFreeAuditReport:
    """Unified standalone ledger-free forensic audit report (works on ANY paper without ledger.json)."""

    source_path: str
    security_faults: Tuple[SecurityFault, ...]
    claim_faults: Tuple[ClaimFault, ...]
    table_faults: Tuple[TableAlgebraFault, ...]
    forensic_faults: Tuple[ForensicFault, ...]
    truncated_axis_lines: Tuple[int, ...]
    cross_modal_faults: Tuple[Any, ...] = ()

    @property
    def total_faults(self) -> int:
        return (
            len(self.security_faults)
            + len(self.claim_faults)
            + len(self.table_faults)
            + len(self.forensic_faults)
            + len(self.truncated_axis_lines)
            + len(self.cross_modal_faults)
        )

    @property
    def blocks(self) -> bool:
        return self.total_faults > 0

    @property
    def passed(self) -> bool:
        return not self.blocks

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source_path": self.source_path,
            "status": "PASS" if self.passed else "BLOCKED",
            "total_faults": self.total_faults,
            "security_faults": [f.to_dict() for f in self.security_faults],
            "claim_faults": [f.to_dict() for f in self.claim_faults],
            "table_faults": [f.to_dict() for f in self.table_faults],
            "forensic_faults": [f.to_dict() for f in self.forensic_faults],
            "cross_modal_faults": [f.to_dict() for f in self.cross_modal_faults],
            "truncated_axis_lines": list(self.truncated_axis_lines),
        }

    def format_report(self) -> str:
        verdict = "PASS (Forensics Clean)" if self.passed else "BLOCKED (Forensic Anomalies Found)"
        lines = [
            f"NumberBank Ledger-Free Forensic Audit: {verdict}",
            f"  Source:             {self.source_path}",
            f"  Security faults:    {len(self.security_faults)}",
            f"  Claim faults:       {len(self.claim_faults)}",
            f"  Table algebra:      {len(self.table_faults)}",
            f"  Statistical tests:  {len(self.forensic_faults)}",
            f"  Cross-modal links:  {len(self.cross_modal_faults)}",
            f"  Truncated axes:     {len(self.truncated_axis_lines)}",
        ]
        for f in self.security_faults:
            lines.append(f"  [SECURITY] {f.line}:{f.column} ({f.fault_type}) — {f.message}")
        for f in self.claim_faults:
            lines.append(f"  [CLAIM]    {f.line}:{f.column} ({f.fault_type}) — {f.message}")
        for f in self.table_faults:
            lines.append(f"  [TABLE]    {f.line}:{f.column} ({f.fault_type}) — {f.message}")
        for f in self.forensic_faults:
            lines.append(f"  [FORENSIC] {f.line}:{f.column} ({f.fault_type}) — {f.message}")
        for f in self.cross_modal_faults:
            lines.append(f"  [X-MODAL]  {f.line}:{f.column} ({f.fault_type}) — {f.message}")
        for ln in self.truncated_axis_lines:
            lines.append(f"  [AXIS]     line {ln} (pgfplots_truncated_axis_lie) — bar chart starts at non-zero baseline.")
        return "\n".join(lines)


_TRUNC_YBAR_RE = re.compile(
    r"\\begin\{axis\}\s*\[([^\]]*(?:ybar|xbar)[^\]]*)\]",
    re.DOTALL,
)
_AXIS_MIN_RE = re.compile(r"\b(?:ymin|xmin)\s*=\s*([0-9]*\.?[0-9]+)")


def audit_ledger_free(
    source: str,
    *,
    source_path: str = "<memory>.tex",
    is_latex: bool = True,
    alpha: float = 0.05,
) -> LedgerFreeAuditReport:
    """Audit ANY manuscript (LaTeX or extracted PDF text) without requiring `ledger.json`."""
    from numberbank.cross_modal import scan_cross_modal_faults
    from numberbank.table_algebra import parse_latex_tables

    sec = scan_security_faults(source, is_latex=is_latex)
    clm = scan_claim_faults(source, alpha=alpha, is_latex=is_latex)
    parsed_tables = parse_latex_tables(source) if (is_latex and r"\begin{tabular" in source) else []
    tbl = scan_table_algebra_faults(source, tables=parsed_tables) if parsed_tables else []
    xmod = list(scan_cross_modal_faults(source, tables=parsed_tables).faults) if parsed_tables else []
    frn = scan_forensic_faults(source, alpha=alpha, is_latex=is_latex)

    trunc_lines: List[int] = []
    if is_latex and r"\begin{axis}" in source:
        line_starts = _line_col_table(source)
        for m in _TRUNC_YBAR_RE.finditer(source):
            opts = m.group(1)
            mm = _AXIS_MIN_RE.search(opts)
            if mm and float(mm.group(1)) > 0.0:
                ln, _ = _offset_to_line_col(m.start(), line_starts)
                trunc_lines.append(ln)

    return LedgerFreeAuditReport(
        source_path=source_path,
        security_faults=tuple(sec),
        claim_faults=tuple(clm),
        table_faults=tuple(tbl),
        forensic_faults=tuple(frn),
        truncated_axis_lines=tuple(trunc_lines),
        cross_modal_faults=tuple(xmod),
    )
