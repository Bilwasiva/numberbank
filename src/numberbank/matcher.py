"""Definition 3: Canonical Numeric Equivalence and IEEE-754 Rounding Gate.

Implements Eq. (2) token parsing and Eq. (3) canonical matching:
    Match(x_j, v_k) <=>
      val(x_j) == v_k and d(x_j) == 0,                                       if tau_k = int
      |val(x_j) - round_even(s(x_j) * v_k, d(x_j))| <= 10^-(d(x_j)+2)
          and d(x_j) >= d_min,                                               if tau_k in {float, pct}

Also provides rich diagnostic classification for untraced literals
(1-ULP rounding drift, digit transposition, sign flip, stale scaling, fabrication).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation, ROUND_HALF_EVEN
from typing import Dict, Iterable, List, Optional, Tuple

from numberbank.ledger import DType, LedgerEntry

# Eq. (2) lexer grammar (+ LaTeX escaped percent `\%` and Unicode minus `−`).
NUM_LITERAL_RE = re.compile(
    r"""
    (?P<sign>[+\-\u2212])?
    (?P<mantissa>(?:[0-9]+(?:\.[0-9]+)?|\.[0-9]+))
    (?:[eE](?P<exp>[+\-]?[0-9]+))?
    (?P<pct>\\%|%)?
    """,
    re.VERBOSE,
)


@dataclass(frozen=True)
class ParsedNumericToken:
    """Structured representation of an extracted numeric literal x_j."""

    raw: str
    value: Decimal
    decimals: int
    is_percent: bool
    is_scientific: bool
    exponent: int
    sign: str
    mantissa_digits: str


@dataclass(frozen=True)
class MatchResult:
    """Outcome of Eq. (3) Match(x_j, v_k) against a single ledger entry."""

    matched: bool
    entry_key: str
    expected_display: Optional[str] = None
    reason: str = ""


@dataclass(frozen=True)
class DriftDiagnosis:
    """Best-effort diagnostic explaining WHY an untraced literal failed Eq. (3)."""

    category: str  # rounding_drift_1ulp | digit_transposition | sign_flip | stale_drift | truncation_below_dmin | unbacked_literal
    nearest_key: Optional[str]
    expected_value: Optional[str]
    detail: str


from functools import lru_cache

_QUANTUMS: Tuple[Decimal, ...] = tuple(
    Decimal(1) if d == 0 else Decimal(10) ** (-d) for d in range(16)
)


def round_half_to_even(value: Decimal, decimals: int) -> Decimal:
    """Exact IEEE-754 round-half-to-even to `decimals` decimal places."""
    if decimals < 0:
        raise ValueError("decimals must be >= 0")
    quantum = _QUANTUMS[decimals] if decimals < len(_QUANTUMS) else (Decimal(10) ** (-decimals))
    return value.quantize(quantum, rounding=ROUND_HALF_EVEN)


@lru_cache(maxsize=4096)
def parse_numeric_token(raw: str) -> ParsedNumericToken:
    """Parse a numeric token matching Eq. (2) into exact Decimal components."""
    text = raw.strip()
    m = NUM_LITERAL_RE.fullmatch(text)
    if not m:
        raise ValueError(f"Token {raw!r} does not conform to Eq. (2) NumLiteral grammar.")

    raw_sign = m.group("sign") or ""
    sign = "-" if raw_sign in ("-", "\u2212") else ("+" if raw_sign == "+" else "")
    mantissa = m.group("mantissa")
    exp_str = m.group("exp")
    pct_str = m.group("pct")

    if "." in mantissa:
        decimals = len(mantissa.split(".", 1)[1])
    else:
        decimals = 0

    is_scientific = exp_str is not None
    exponent = int(exp_str) if exp_str is not None else 0
    is_percent = pct_str is not None

    norm = f"{sign}{mantissa}" + (f"e{exponent}" if is_scientific else "")
    try:
        dec_val = Decimal(norm)
    except InvalidOperation as exc:
        raise ValueError(f"Invalid numeric literal {raw!r}") from exc

    digits_only = mantissa.replace(".", "")
    return ParsedNumericToken(
        raw=raw,
        value=dec_val,
        decimals=decimals,
        is_percent=is_percent,
        is_scientific=is_scientific,
        exponent=exponent,
        sign=sign,
        mantissa_digits=digits_only,
    )


def _format_decimal(value: Decimal, decimals: int, is_percent: bool = False) -> str:
    rounded = round_half_to_even(value, decimals)
    if decimals == 0:
        base = f"{rounded:.0f}"
    else:
        base = f"{rounded:.{decimals}f}"
    return f"{base}%" if is_percent else base


def _scientific_match(token: ParsedNumericToken, scaled: Decimal, d_min: int) -> Tuple[bool, str]:
    """Handle scientific notation literals like 1.09e-18 under IEEE-754 rounding."""
    if token.decimals < d_min and token.decimals != 0:
        return False, f"Displayed decimals d={token.decimals} < d_min={d_min}."
    if scaled == 0:
        return token.value == 0, "0"
    # Align scaled value onto token's exponent scale: scaled = m * 10^exp
    shift = Decimal(10) ** (-token.exponent)
    scaled_mantissa = scaled * shift
    rounded_mantissa = round_half_to_even(scaled_mantissa, token.decimals)
    token_mantissa = token.value * shift
    tol = Decimal(10) ** (-(token.decimals + 2))
    ok = abs(token_mantissa - rounded_mantissa) <= tol
    exp_str = f"{rounded_mantissa:.{token.decimals}f}e{token.exponent}"
    return ok, exp_str


def match_literal_to_entry(
    token: ParsedNumericToken,
    entry: LedgerEntry,
    *,
    d_min: int = 1,
) -> MatchResult:
    """Evaluate Definition 3 / Eq. (3) Match(x_j, v_k)."""
    if not entry.is_numeric:
        return MatchResult(False, entry.key, reason="Ledger entry is non-numeric.")

    if entry.dtype == DType.INT:
        if token.is_percent:
            return MatchResult(False, entry.key, reason="Integer entry cannot match percentage token.")
        target = Decimal(int(entry.value))
        if token.decimals == 0 and not token.is_scientific and token.value == target:
            return MatchResult(True, entry.key, expected_display=str(int(entry.value)))
        return MatchResult(
            False,
            entry.key,
            expected_display=str(int(entry.value)),
            reason=f"Expected exact integer {int(entry.value)} (d=0), got {token.raw!r} (d={token.decimals}).",
        )

    # tau_k in {float, pct}
    raw_val = Decimal(str(entry.value))
    scale = Decimal(100) if (token.is_percent or entry.dtype == DType.PCT) else Decimal(1)

    # Note: if entry is PCT and the paper omits `%` in a table column header labeled "(%)",
    # scale is still 100 per Eq. (3) ("s = 100 if x_j carries a % suffix or maps to tau_k = pct").
    scaled = raw_val * scale

    if token.is_scientific:
        ok, exp_disp = _scientific_match(token, scaled, d_min=d_min)
        return MatchResult(
            ok,
            entry.key,
            expected_display=exp_disp,
            reason="" if ok else f"Expected {exp_disp}, got {token.raw!r}.",
        )

    if token.decimals < d_min:
        expected_disp = _format_decimal(scaled, d_min, is_percent=token.is_percent)
        return MatchResult(
            False,
            entry.key,
            expected_display=expected_disp,
            reason=(
                f"Float/pct literal {token.raw!r} displays d={token.decimals} < d_min={d_min} "
                f"decimal digits (arbitrary truncation blocked by Eq. 3)."
            ),
        )

    rounded = round_half_to_even(scaled, token.decimals)
    tol = Decimal(10) ** (-(token.decimals + 2))
    diff = abs(token.value - rounded)
    expected_disp = _format_decimal(scaled, token.decimals, is_percent=token.is_percent)
    if diff <= tol:
        return MatchResult(True, entry.key, expected_display=expected_disp)

    return MatchResult(
        False,
        entry.key,
        expected_display=expected_disp,
        reason=(
            f"IEEE-754 rounding mismatch: got {token.raw!r}, expected "
            f"round_even({scaled}, {token.decimals}) = {expected_disp}."
        ),
    )


def match_ci_to_entry(
    token: ParsedNumericToken,
    entry: LedgerEntry,
    *,
    d_min: int = 1,
) -> MatchResult:
    """Verify a `\\pm <sigma>` confidence-interval half-width literal against entry.ci_half_width."""
    if entry.ci_half_width is None or not entry.is_numeric:
        return MatchResult(False, entry.key, reason="Ledger entry has no recorded ci_half_width sigma_m.")
    if token.decimals < d_min and not token.is_scientific:
        return MatchResult(False, entry.key, reason=f"CI half-width decimals d={token.decimals} < d_min={d_min}.")

    scale = Decimal(100) if (token.is_percent or entry.dtype == DType.PCT) else Decimal(1)
    scaled_ci = Decimal(str(entry.ci_half_width)) * scale
    rounded = round_half_to_even(scaled_ci, token.decimals)
    tol = Decimal(10) ** (-(token.decimals + 2))
    expected_disp = _format_decimal(scaled_ci, token.decimals, is_percent=token.is_percent)
    if abs(token.value - rounded) <= tol:
        return MatchResult(True, f"{entry.key}#ci", expected_display=expected_disp)
    return MatchResult(
        False,
        f"{entry.key}#ci",
        expected_display=expected_disp,
        reason=(
            f"CI half-width mismatch on '{entry.key}': got {token.raw!r}, "
            f"expected round_even({scaled_ci}, {token.decimals}) = {expected_disp}."
        ),
    )


def _are_adjacent_transposition(a: str, b: str) -> bool:
    """Return True if strings a and b differ by swapping one adjacent pair of distinct digits."""
    if len(a) != len(b) or a == b or len(a) < 2:
        return False
    diffs = [i for i in range(len(a)) if a[i] != b[i]]
    if len(diffs) == 2 and diffs[1] == diffs[0] + 1:
        i, j = diffs
        return a[i] == b[j] and a[j] == b[i]
    return False


def diagnose_untraced_token(
    token: ParsedNumericToken,
    entries: Iterable[LedgerEntry],
    *,
    bound_key: Optional[str] = None,
    d_min: int = 1,
) -> DriftDiagnosis:
    """Classify why an untraced token failed verification and identify the closest ledger key."""
    candidates: List[LedgerEntry] = [e for e in entries if e.is_numeric]
    if bound_key is not None:
        bound = [e for e in candidates if e.key == bound_key]
        if bound:
            candidates = bound

    best_rel_err: Optional[Decimal] = None
    best_candidate: Optional[Tuple[LedgerEntry, Decimal, str]] = None

    for entry in candidates:
        raw_val = Decimal(str(entry.value))
        scale = Decimal(100) if (token.is_percent or entry.dtype == DType.PCT) else Decimal(1)
        if entry.dtype == DType.INT and token.is_percent:
            continue
        scaled = raw_val * scale
        target_d = 0 if entry.dtype == DType.INT else max(token.decimals, d_min)
        expected_dec = round_half_to_even(scaled, target_d)
        expected_str = _format_decimal(scaled, target_d, is_percent=token.is_percent)

        # 1. Sign flip check
        if expected_dec != 0 and token.value == -expected_dec:
            return DriftDiagnosis(
                category="sign_flip",
                nearest_key=entry.key,
                expected_value=expected_str,
                detail=(
                    f"Sign flip relative to ledger key '{entry.key}': "
                    f"manuscript reports {token.raw!r} but ledger records {expected_str!r}."
                ),
            )

        # 2. Exact 1-ULP last-digit / rounding drift check
        if entry.dtype in (DType.FLOAT, DType.PCT) and token.decimals >= d_min:
            ulp = Decimal(10) ** (-token.decimals)
            expected_at_d = round_half_to_even(scaled, token.decimals)
            if abs(abs(token.value - expected_at_d) - ulp) <= ulp / Decimal(100):
                exp_s = _format_decimal(scaled, token.decimals, is_percent=token.is_percent)
                return DriftDiagnosis(
                    category="rounding_drift_1ulp",
                    nearest_key=entry.key,
                    expected_value=exp_s,
                    detail=(
                        f"1-ULP rounding/transcription drift on '{entry.key}': "
                        f"manuscript has {token.raw!r}, exact IEEE-754 round_even({scaled}, {token.decimals}) is {exp_s!r}."
                    ),
                )

        # 3. Adjacent digit transposition check
        exp_digits = expected_str.rstrip("%").lstrip("+-").replace(".", "")
        if _are_adjacent_transposition(token.mantissa_digits, exp_digits) and (
            (token.value < 0) == (expected_dec < 0)
        ):
            return DriftDiagnosis(
                category="digit_transposition",
                nearest_key=entry.key,
                expected_value=expected_str,
                detail=(
                    f"Adjacent digit transposition relative to '{entry.key}': "
                    f"manuscript has {token.raw!r}, ledger expects {expected_str!r}."
                ),
            )

        # 4. Truncation below d_min check
        if entry.dtype in (DType.FLOAT, DType.PCT) and token.decimals < d_min:
            if round_half_to_even(scaled, 0) == token.value:
                return DriftDiagnosis(
                    category="truncation_below_dmin",
                    nearest_key=entry.key,
                    expected_value=expected_str,
                    detail=(
                        f"Excessive truncation on '{entry.key}': {token.raw!r} has d={token.decimals} < d_min={d_min} "
                        f"(use at least {expected_str!r})."
                    ),
                )

        # Track nearest numeric candidate for stale-drift detection
        denom = abs(expected_dec) if expected_dec != 0 else Decimal(1)
        rel_err = abs(token.value - expected_dec) / denom
        if best_rel_err is None or rel_err < best_rel_err:
            best_rel_err = rel_err
            best_candidate = (entry, rel_err, expected_str)

    if best_candidate is not None and best_rel_err is not None:
        entry, rel_err, expected_str = best_candidate
        if bound_key is not None or rel_err <= Decimal("0.60"):
            return DriftDiagnosis(
                category="stale_drift",
                nearest_key=entry.key,
                expected_value=expected_str,
                detail=(
                    f"Value drift relative to '{entry.key}': manuscript has {token.raw!r}, "
                    f"ledger expects {expected_str!r} (relative diff {float(rel_err)*100:.1f}%)."
                ),
            )

    return DriftDiagnosis(
        category="unbacked_literal",
        nearest_key=best_candidate[0].key if best_candidate else None,
        expected_value=best_candidate[2] if best_candidate else None,
        detail=(
            f"Unbacked empirical literal {token.raw!r}: does not match any recorded measurement in ledger."
        ),
    )


class LedgerMatcherIndex:
    """Pre-indexed, Decimal-cached matcher accelerating Pass 2 from O(N*M) to ~O(N).

    Maintains:
      - O(1) exact integer hash map `int -> LedgerEntry`
      - Pre-parsed `(LedgerEntry, Decimal, Decimal_x100)` tuples for float/pct entries
      - Tenths-bucket inverted index (`int(floor(scaled * 10))`) for non-scientific tokens
        so large 1,000+ key ledgers only test nearby buckets instead of scanning every key.
    """

    def __init__(self, entries: Iterable[LedgerEntry], *, d_min: int = 1) -> None:
        self.d_min = d_min
        self._int_map: Dict[int, LedgerEntry] = {}
        self._float_entries: List[Tuple[LedgerEntry, Decimal, Decimal]] = []
        self._raw_buckets: Dict[int, List[Tuple[LedgerEntry, Decimal]]] = {}
        self._pct_buckets: Dict[int, List[Tuple[LedgerEntry, Decimal]]] = {}
        self._scientific_pool: List[LedgerEntry] = []

        for e in entries:
            if not e.is_numeric:
                continue
            if e.dtype == DType.INT:
                ival = int(e.value)
                self._int_map.setdefault(ival, e)
            else:
                dec = Decimal(str(e.value))
                dec100 = dec * Decimal(100)
                self._float_entries.append((e, dec, dec100))
                self._scientific_pool.append(e)
                # Index raw value into its tenths bucket (for float without % suffix)
                if e.dtype == DType.FLOAT:
                    b_raw = int((dec * Decimal(10)).to_integral_value(rounding=ROUND_HALF_EVEN))
                    self._raw_buckets.setdefault(b_raw, []).append((e, dec))
                # Index scaled x100 value into pct bucket (for % suffix or dtype == PCT)
                b_pct = int((dec100 * Decimal(10)).to_integral_value(rounding=ROUND_HALF_EVEN))
                self._pct_buckets.setdefault(b_pct, []).append((e, dec100))

    def find_match(self, token: ParsedNumericToken) -> Optional[LedgerEntry]:
        """Return the first LedgerEntry matching `token` under Eq. (3), or None."""
        # Fast O(1) path for integer literals (d == 0, non-scientific, non-percent)
        if token.decimals == 0 and not token.is_scientific and not token.is_percent:
            hit = self._int_map.get(int(token.value))
            if hit is not None:
                return hit
            # If d_min == 0, floats could also match integer tokens
            if self.d_min > 0:
                return None

        # Scientific notation path (rare; check pre-filtered scientific pool)
        if token.is_scientific:
            for entry in self._scientific_pool:
                if match_literal_to_entry(token, entry, d_min=self.d_min).matched:
                    return entry
            return None

        if token.decimals < self.d_min:
            return None

        tol = Decimal(10) ** (-(token.decimals + 2))
        center = int((token.value * Decimal(10)).to_integral_value(rounding=ROUND_HALF_EVEN))

        # Check matching scale buckets (neighboring +/-1 tenths buckets cover rounding boundaries)
        if token.is_percent:
            for b in (center - 1, center, center + 1):
                for entry, scaled in self._pct_buckets.get(b, ()):
                    if abs(token.value - round_half_to_even(scaled, token.decimals)) <= tol:
                        return entry
            return None

        # Non-percent decimal: matches FLOAT at scale=1 OR PCT at scale=100 (per Eq. 3)
        for b in (center - 1, center, center + 1):
            for entry, scaled in self._raw_buckets.get(b, ()):
                if abs(token.value - round_half_to_even(scaled, token.decimals)) <= tol:
                    return entry
            for entry, scaled in self._pct_buckets.get(b, ()):
                if entry.dtype == DType.PCT:
                    if abs(token.value - round_half_to_even(scaled, token.decimals)) <= tol:
                        return entry
        return None

