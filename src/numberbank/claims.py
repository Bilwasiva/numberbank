"""Deterministic Claim-Level Semantic & Statistical Consistency Verifier.

Catches higher-order scientific misrepresentation attacks that pass even strict
Pass 1 + Pass 2 ledger matching (because every individual numeral exists in L_D):
  1. `directional_inversion_claim`     — Prose claims "improves/increases from X to Y"
                                         when Y <= X, or "reduces/decreases from X to Y"
                                         when Y >= X.
  2. `false_significance_claim`        — Prose claims "statistically significant" alongside
                                         p = X >= alpha (default 0.05) or p > X >= 0.05, or
                                         "not statistically significant" with p < 0.001.
  3. `inline_delta_arithmetic_lie`     — Clause states "from X to Y ... gain/uplift/reduction of Z"
                                         where ||Y - X| - Z| exceeds exact rounding ULP tolerance,
                                         or "from X to Y ... speedup of R" where max/min != R.
  4. `cross_section_metric_contradiction` — Two sections (e.g., Abstract vs. Discussion/Results)
                                         report conflicting values for the same subject + metric
                                         name ("our model achieves X accuracy" vs "... Y accuracy").
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from numberbank.ast_lexer import _is_escaped, _line_col_table, _offset_to_line_col

# Numeric literal pattern handling plain numbers, optional \num{...}, optional \%, and LaTeX sci notation
_NUM_ATOM = r"(?:\\num(?:\[[^\]]*\])?\{)?(?P<val>[+\-]?(?:\d+(?:\.\d+)?|\.\d+))(?:\})?(?:\s*\\%|%)?"
_PVAL_ATOM = (
    r"(?:"
    r"(?P<mant>[0-9]+(?:\.[0-9]+)?)\s*\\times\s*10\^\{\s*(?P<exp>[+\-]?[0-9]+)\s*\}"
    r"|(?P<sci>[0-9]+(?:\.[0-9]+)?[eE][+\-]?[0-9]+)"
    r"|(?P<plain>0?\.[0-9]+|[0-9]+\.[0-9]+)"
    r")"
)

_UPWARD_FROM_TO_RE = re.compile(
    r"\b(?P<verb>improves?|increases?|boosts?|raises?|lifts?|elevates?)\b"
    r"[^.\n;]{0,45}?\bfrom\s+\$?"
    r"(?:\\num(?:\[[^\]]*\])?\{)?(?P<x>[+\-]?(?:\d+(?:\.\d+)?|\.\d+))(?:\})?(?:\\?%|\s*ms|\s*s)?\$?"
    r"\s+to\s+\$?"
    r"(?:\\num(?:\[[^\]]*\])?\{)?(?P<y>[+\-]?(?:\d+(?:\.\d+)?|\.\d+))(?:\})?(?:\\?%|\s*ms|\s*s)?\$?",
    re.IGNORECASE,
)

_DOWNWARD_FROM_TO_RE = re.compile(
    r"\b(?P<verb>reduces?|decreases?|lowers?|cuts?|drops?|shrinks?)\b"
    r"[^.\n;]{0,45}?\bfrom\s+\$?"
    r"(?:\\num(?:\[[^\]]*\])?\{)?(?P<x>[+\-]?(?:\d+(?:\.\d+)?|\.\d+))(?:\})?(?:\\?%|\s*ms|\s*s)?\$?"
    r"\s+to\s+\$?"
    r"(?:\\num(?:\[[^\]]*\])?\{)?(?P<y>[+\-]?(?:\d+(?:\.\d+)?|\.\d+))(?:\})?(?:\\?%|\s*ms|\s*s)?\$?",
    re.IGNORECASE,
)

_SIG_CLAIM_RE = re.compile(
    r"(?P<neg>\b(?:not|no|non-|never|fails?\s+to\s+reach)\s+)?"
    r"\b(?P<phrase>statistically\s+significant(?:ly)?|highly\s+significant)\b"
    r"[^.\n]{0,90}?"
    r"\$?\bp\s*(?P<op>[=<>]|\\le|\\ge|\\leq|\\geq)\s*" + _PVAL_ATOM,
    re.IGNORECASE,
)

_INLINE_DELTA_RE = re.compile(
    r"\bfrom\s+\$?(?:\\num(?:\[[^\]]*\])?\{)?(?P<x>[+\-]?(?:\d+(?:\.\d+)?|\.\d+))(?:\})?(?P<xp>\\?%)?\$?"
    r"\s+to\s+\$?(?:\\num(?:\[[^\]]*\])?\{)?(?P<y>[+\-]?(?:\d+(?:\.\d+)?|\.\d+))(?:\})?(?P<yp>\\?%)?\$?"
    r"[^.\n]{0,65}?\b(?P<kind>gain|uplift|increase|improvement|reduction|decrease|drop|margin)\s+of\s+"
    r"\$?[+\-]?(?P<z>(?:\d+(?:\.\d+)?|\.\d+))(?P<zp>\\?%|\s*pp)?\$?",
    re.IGNORECASE,
)

_INLINE_RATIO_RE = re.compile(
    r"\bfrom\s+\$?(?P<x>(?:\d+(?:\.\d+)?|\.\d+))(?:\s*(?:ms|s))?\$?"
    r"\s+to\s+\$?(?P<y>(?:\d+(?:\.\d+)?|\.\d+))(?:\s*(?:ms|s))?\$?"
    r"[^.\n]{0,45}?\b(?:speedup(?:\s+factor)?|ratio)\s+(?:of\s+)?\$?(?P<r>(?:\d+(?:\.\d+)?|\.\d+))(?:\$\\times\$|\\times|x|×)?\$?",
    re.IGNORECASE,
)

_OURS_METRIC_RE = re.compile(
    r"\b(?:our(?:\s+[A-Za-z0-9\.\-]+)?\s+(?:model|method|approach|system|pipeline|classifier))\s+"
    r"(?:achieves|reaches|obtains|attains)\s+"
    r"\$?(?P<val>(?:\d+\.\d+))(?P<pct>\\?%)?\$?\s+"
    r"(?P<metric>[A-Za-z][A-Za-z0-9\-@]{1,24})\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ClaimFault:
    """Deterministic claim-level semantic or statistical consistency fault."""

    fault_type: str  # directional_inversion_claim | false_significance_claim | inline_delta_arithmetic_lie | cross_section_metric_contradiction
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


def _strip_comments(source: str) -> str:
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


def _decimals(raw: str) -> int:
    s = raw.strip().lstrip("+-")
    return len(s.split(".", 1)[1]) if "." in s else 0


def _ulp_half(raw: str) -> float:
    d = _decimals(raw)
    return 0.5 * (10.0 ** (-d))


def _parse_pval(m: re.Match) -> Optional[float]:
    if m.group("mant") is not None and m.group("exp") is not None:
        return float(m.group("mant")) * (10.0 ** int(m.group("exp")))
    if m.group("sci") is not None:
        return float(m.group("sci"))
    if m.group("plain") is not None:
        return float(m.group("plain"))
    return None


def scan_claim_faults(
    source: str,
    *,
    alpha: float = 0.05,
    is_latex: bool = True,
) -> List[ClaimFault]:
    """Deterministically verify directional, significance, inline arithmetic, and cross-section claims."""
    cleaned = _strip_comments(source) if is_latex else source
    body_start = 0
    if is_latex:
        bd = cleaned.find(r"\begin{document}")
        if bd != -1:
            body_start = bd + len(r"\begin{document}")
            cleaned = (" " * body_start) + cleaned[body_start:]

    line_starts: Optional[List[int]] = None
    faults: List[ClaimFault] = []

    def _lc(pos: int) -> Tuple[int, int]:
        nonlocal line_starts
        if line_starts is None:
            line_starts = _line_col_table(source)
        return _offset_to_line_col(pos, line_starts)

    def _snip(s: int, e: int) -> str:
        return source[max(0, s - 16) : min(len(source), e + 16)].replace("\n", " ").strip()

    low_body = cleaned.lower()
    has_from = " from " in low_body or "\nfrom " in low_body

    # 1. Directional monotonicity claims ("improves from X to Y" requires Y > X; "reduces from X to Y" requires Y < X)
    if has_from:
        for m in _UPWARD_FROM_TO_RE.finditer(cleaned):
            x_val = float(m.group("x"))
            y_val = float(m.group("y"))
            if y_val <= x_val:
                line, col = _lc(m.start())
                faults.append(
                    ClaimFault(
                        fault_type="directional_inversion_claim",
                        line=line,
                        column=col,
                        message=(
                            f"Directional inversion: prose claims '{m.group('verb')} ... from {m.group('x')} to {m.group('y')}', "
                            f"but {y_val} is not greater than {x_val}."
                        ),
                        snippet=_snip(m.start(), m.end()),
                    )
                )

        for m in _DOWNWARD_FROM_TO_RE.finditer(cleaned):
            x_val = float(m.group("x"))
            y_val = float(m.group("y"))
            if y_val >= x_val:
                line, col = _lc(m.start())
                faults.append(
                    ClaimFault(
                        fault_type="directional_inversion_claim",
                        line=line,
                        column=col,
                        message=(
                            f"Directional inversion: prose claims '{m.group('verb')} ... from {m.group('x')} to {m.group('y')}', "
                            f"but {y_val} is not less than {x_val}."
                        ),
                        snippet=_snip(m.start(), m.end()),
                    )
                )

    # 2. Statistical significance honesty (statistically significant requires p < alpha)
    if "significant" in low_body:
        for m in _SIG_CLAIM_RE.finditer(cleaned):
            pval = _parse_pval(m)
            if pval is None:
                continue
            is_negated = bool(m.group("neg"))
            op = m.group("op")
            line, col = _lc(m.start())
            if not is_negated:
                if (op in ("=", ">", r"\ge", r"\geq") and pval >= alpha) or (
                    op in ("<", r"\le", r"\leq") and pval > alpha + 1e-12
                ):
                    faults.append(
                        ClaimFault(
                            fault_type="false_significance_claim",
                            line=line,
                            column=col,
                            message=(
                                f"False significance claim: prose asserts '{m.group('phrase')}' with p {op} {pval:.4g} "
                                f"(exceeds alpha = {alpha})."
                            ),
                            snippet=_snip(m.start(), m.end()),
                        )
                    )
            else:
                if op in ("=", "<", r"\le", r"\leq") and pval < 0.001:
                    faults.append(
                        ClaimFault(
                            fault_type="false_significance_claim",
                            line=line,
                            column=col,
                            message=(
                                f"Contradictory non-significance claim: prose denies significance despite p {op} {pval:.4g}."
                            ),
                            snippet=_snip(m.start(), m.end()),
                        )
                    )

    # 3. Inline delta arithmetic consistency ("from X to Y, a gain/reduction of Z")
    if has_from:
        for m in _INLINE_DELTA_RE.finditer(cleaned):
            x_s, y_s, z_s = m.group("x"), m.group("y"), m.group("z")
            x_v, y_v, z_v = float(x_s), float(y_s), float(z_s)
            expected_diff = abs(y_v - x_v)
            tol = _ulp_half(x_s) + _ulp_half(y_s) + _ulp_half(z_s) + 1e-6
            matches_direct = abs(expected_diff - z_v) <= tol
            matches_pct_pts = (
                bool(m.group("zp"))
                and not m.group("xp")
                and abs(expected_diff * 100.0 - z_v) <= tol * 100.0
            )
            if not matches_direct and not matches_pct_pts:
                line, col = _lc(m.start())
                faults.append(
                    ClaimFault(
                        fault_type="inline_delta_arithmetic_lie",
                        line=line,
                        column=col,
                        message=(
                            f"Inline arithmetic contradiction: |{y_s} - {x_s}| = {expected_diff:.4f}, "
                            f"which disagrees with claimed {m.group('kind')} of {z_s} (tol ±{tol:.4f})."
                        ),
                        snippet=_snip(m.start(), m.end()),
                    )
                )

        # 3b. Inline speedup / ratio consistency ("from X ms to Y ms, speedup of R")
        if "speedup" in low_body or "ratio" in low_body:
            for m in _INLINE_RATIO_RE.finditer(cleaned):
                x_s, y_s, r_s = m.group("x"), m.group("y"), m.group("r")
                x_v, y_v, r_v = float(x_s), float(y_s), float(r_s)
                if min(x_v, y_v) <= 0:
                    continue
                expected_ratio = max(x_v, y_v) / min(x_v, y_v)
                hi_r = (max(x_v, y_v) + _ulp_half(x_s)) / max(1e-9, min(x_v, y_v) - _ulp_half(y_s))
                lo_r = max(0.0, max(x_v, y_v) - _ulp_half(x_s)) / (min(x_v, y_v) + _ulp_half(y_s))
                tol = max(abs(hi_r - expected_ratio), abs(expected_ratio - lo_r)) + _ulp_half(r_s) + 0.02
                if abs(expected_ratio - r_v) > tol:
                    line, col = _lc(m.start())
                    faults.append(
                        ClaimFault(
                            fault_type="inline_delta_arithmetic_lie",
                            line=line,
                            column=col,
                            message=(
                                f"Inline ratio contradiction: {max(x_v, y_v):g}/{min(x_v, y_v):g} = {expected_ratio:.3f}x, "
                                f"which disagrees with claimed speedup/ratio of {r_s}x."
                            ),
                            snippet=_snip(m.start(), m.end()),
                        )
                    )

    # 4. Cross-section self-contradiction ("our model achieves X <metric>" vs "... Y <metric>")
    if "our" in low_body:
        seen_metric_claims: Dict[Tuple[str, bool], Tuple[float, str, int, int]] = {}
        for m in _OURS_METRIC_RE.finditer(cleaned):
            metric = m.group("metric").lower()
            if metric in ("in", "on", "of", "at", "by", "to", "for", "with", "and", "or", "from", "over", "across"):
                continue
            val_s = m.group("val")
            is_pct = bool(m.group("pct"))
            val = float(val_s)
            line, col = _lc(m.start())
            key = (metric, is_pct)
            if key in seen_metric_claims:
                prev_val, prev_s, prev_line, _ = seen_metric_claims[key]
                tol = _ulp_half(prev_s) + _ulp_half(val_s) + 1e-6
                if abs(val - prev_val) > tol:
                    faults.append(
                        ClaimFault(
                            fault_type="cross_section_metric_contradiction",
                            line=line,
                            column=col,
                            message=(
                                f"Cross-section contradiction for metric '{metric}': line {prev_line} reports "
                                f"'{prev_s}' while line {line} reports '{val_s}'."
                            ),
                            snippet=_snip(m.start(), m.end()),
                        )
                    )
            else:
                seen_metric_claims[key] = (val, val_s, line, col)

    if len(faults) > 1:
        faults.sort(key=lambda f: (f.line, f.column, f.fault_type))
    return faults
