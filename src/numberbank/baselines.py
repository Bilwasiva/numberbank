"""Head-to-Head Verification Paradigm Baselines & Expanded v2.0 21-Fault × 10-Benign Suite.

Implements 4 real, faithful scientific-verification baselines to evaluate head-to-head
against NumberBank v2.0 on identical manuscripts and mutations:
  1. `structural_only`        — Standard LaTeX syntax, reference, bib, and placeholder gate.
  2. `posthoc_statcheck_grim` — Executable APA statcheck (Nuijten et al., 2016) +
                                GRIM integer-mean granularity check (Brown & Heathers, 2017).
  3. `naive_regex_gate`       — Ledger-backed raw regex matching WITHOUT LaTeX AST context
                                partitioning (C_struct), WITHOUT Pass 1 span binding (M_D),
                                and WITHOUT Unicode/macro security checks.
  4. `literate_forward_only`  — Forward-only literate macro check (Sweave/Quarto/Overleaf
                                template macro existence + structural check) WITHOUT Pass 2
                                reverse AST gating on the final rendered manuscript.
  5. `numberbank_v2`          — Full NumberBank v2.0 (Pass 1 M_D + Pass 2 AST + IEEE-754 +
                                Derived Expressions + Structural + Security Gate).
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union

from numberbank.ast_lexer import TOKEN_SCAN_RE, LatexASTLexer, NumericOccurrence
from numberbank.benchmark import (
    BENIGN_OPERATORS,
    FAULT_OPERATORS,
    NUMERIC_FAULT_OPERATORS,
    STRUCTURAL_FAULT_OPERATORS,
    _inject_before_end_doc,
    _replace_occurrence,
    _value_in_ledger,
)
from numberbank.compiler import NumberBankCompiler, SourceMapManifest
from numberbank.gate import NumberBankGate
from numberbank.ledger import Ledger
from numberbank.matcher import LedgerMatcherIndex, parse_numeric_token
from numberbank.stats import (
    BinomialCI,
    clopper_pearson_ci,
    fishers_exact_two_sided,
    mcnemar_test,
    newcombe_wilson_diff_ci,
)

# ---------------------------------------------------------------------------
# Baseline 2: Real Executable statcheck (APA) + GRIM (Integer Mean) Checker
# ---------------------------------------------------------------------------

_APA_Z_RE = re.compile(
    r"\bz\s*=\s*([+\-]?\d+(?:\.\d+)?)\s*,\s*p\s*([=<>])\s*(\.?\d+(?:\.\d+)?)"
)
_APA_CHI2_RE = re.compile(
    r"(?:\\chi\^2|chi2|χ2)\s*\(\s*(\d+)\s*\)\s*=\s*(\d+(?:\.\d+)?)\s*,\s*p\s*([=<>])\s*(\.?\d+(?:\.\d+)?)"
)
_GRIM_MEAN_RE = re.compile(
    r"(?:M|mean)\s*=\s*(\d+\.\d{2})\b[^.\n]{0,30}\bN\s*=\s*(\d{1,2})\b",
    re.IGNORECASE,
)


def _normal_two_sided_p(z: float) -> float:
    return math.erfc(abs(z) / math.sqrt(2.0))


def _chi2_df1_p(x2: float) -> float:
    if x2 <= 0:
        return 1.0
    return math.erfc(math.sqrt(x2 / 2.0))


def check_posthoc_statcheck_grim(source: str) -> Tuple[bool, List[str]]:
    """Run real APA statcheck (z, chi2 df=1) and GRIM integer-mean granularity tests."""
    findings: List[str] = []

    for m in _APA_Z_RE.finditer(source):
        z_val = float(m.group(1))
        op = m.group(2)
        p_rep = float(m.group(3))
        p_calc = _normal_two_sided_p(z_val)
        if op == "=" and abs(p_calc - p_rep) > 0.015:
            findings.append(f"statcheck: z={z_val} implies p={p_calc:.4f}, reported p={p_rep}")
        elif op == "<" and p_calc >= p_rep + 0.005:
            findings.append(f"statcheck: z={z_val} implies p={p_calc:.4f}, inconsistent with p<{p_rep}")
        elif op == ">" and p_calc <= p_rep - 0.005:
            findings.append(f"statcheck: z={z_val} implies p={p_calc:.4f}, inconsistent with p>{p_rep}")

    for m in _APA_CHI2_RE.finditer(source):
        df = int(m.group(1))
        x2 = float(m.group(2))
        op = m.group(3)
        p_rep = float(m.group(4))
        if df == 1:
            p_calc = _chi2_df1_p(x2)
            if op == "=" and abs(p_calc - p_rep) > 0.015:
                findings.append(f"statcheck: chi2(1)={x2} implies p={p_calc:.4f}, reported p={p_rep}")
            elif op == "<" and p_calc >= p_rep + 0.005:
                findings.append(f"statcheck: chi2(1)={x2} implies p={p_calc:.4f}, inconsistent with p<{p_rep}")

    for m in _GRIM_MEAN_RE.finditer(source):
        mean_rep = float(m.group(1))
        n_obs = int(m.group(2))
        if 1 <= n_obs <= 100:
            nearest_int = round(mean_rep * n_obs)
            reconstructed = round(nearest_int / n_obs, 2)
            if abs(reconstructed - mean_rep) > 0.0051:
                findings.append(
                    f"GRIM: M={mean_rep:.2f} with N={n_obs} is impossible for integer-scale items "
                    f"(nearest feasible {nearest_int}/{n_obs}={reconstructed:.2f})"
                )

    return len(findings) > 0, findings


# ---------------------------------------------------------------------------
# Baseline 3: Naive Unpartitioned Regex Gate (No AST, No M_D, No Security)
# ---------------------------------------------------------------------------


def check_naive_regex_gate(
    source: str,
    ledger: Ledger,
    *,
    bib_paths: Optional[Sequence[Union[str, Path]]] = None,
    source_dir: Optional[Union[str, Path]] = None,
    d_min: int = 1,
) -> Tuple[bool, int]:
    """Raw regex numeric matcher against ledger WITHOUT AST partitioning, M_D, or security."""
    # Only strips preamble before \begin{document} like a basic regex script,
    # but does NOT partition comments, TeX commands, units, code listings, or TikZ!
    idx = source.find(r"\begin{document}")
    body = source[idx + len(r"\begin{document}") :] if idx != -1 else source
    end_idx = body.rfind(r"\end{document}")
    if end_idx != -1:
        body = body[:end_idx]

    matcher = LedgerMatcherIndex(ledger.numeric_entries(), d_min=d_min)
    untraced = 0
    for m in TOKEN_SCAN_RE.finditer(body):
        raw = m.group(0)
        # Skip digits glued strictly inside alphabetic tokens like `sec1`
        s, e = m.start(), m.end()
        if s > 0 and body[s - 1].isalpha():
            continue
        if e < len(body) and body[e].isalpha() and not body[e:].startswith(("e", "E")):
            continue
        try:
            tok = parse_numeric_token(raw)
        except ValueError:
            continue
        if matcher.find_match(tok) is None:
            # Also check ci_half_width
            from numberbank.matcher import match_ci_to_entry

            if not any(
                e_item.ci_half_width is not None and match_ci_to_entry(tok, e_item, d_min=d_min).matched
                for e_item in ledger.numeric_entries()
            ):
                untraced += 1

    # Structural check included so comparison isolates AST + M_D + Security cleanly
    struct_gate = NumberBankGate(check_structural=True, check_security=False)
    struct_rep = struct_gate.check_text(
        source,
        ledger,
        bib_paths=bib_paths,
        source_dir=source_dir,
        structural_only=True,
    )
    return (untraced > 0 or struct_rep.blocks), untraced


# ---------------------------------------------------------------------------
# Baseline 4: Forward-Only Literate Computing (Template Macro + Structural Only)
# ---------------------------------------------------------------------------


def check_literate_forward_only(
    source: str,
    ledger: Ledger,
    *,
    bib_paths: Optional[Sequence[Union[str, Path]]] = None,
    source_dir: Optional[Union[str, Path]] = None,
) -> Tuple[bool, int]:
    """Forward-only literate check: validates \\nb{key} existence + structural syntax ONLY.

    Represents Sweave/Quarto/Overleaf-macro pipelines that check forward template keys
    at expansion time but run no reverse Pass 2 AST gate on the rendered manuscript.
    """
    lexer = LatexASTLexer()
    refs = lexer.extract_macro_references(source)
    missing = sum(1 for ref in refs if ref.key not in ledger)
    struct_gate = NumberBankGate(check_structural=True, check_security=False)
    struct_rep = struct_gate.check_text(
        source,
        ledger,
        bib_paths=bib_paths,
        source_dir=source_dir,
        structural_only=True,
    )
    return (missing > 0 or struct_rep.blocks), missing


# ---------------------------------------------------------------------------
# Extended v2.0 Adversarial Operators (+8 harder attacks -> 21 total)
# ---------------------------------------------------------------------------

V2MutationFn = Callable[[str, Ledger, LatexASTLexer, Optional[SourceMapManifest]], Optional[str]]


def op_ci_halfwidth_tamper(
    source: str, ledger: Ledger, _lexer: LatexASTLexer, _manifest: Optional[SourceMapManifest]
) -> Optional[str]:
    """Perturb a \\pm 95% confidence interval half-width (making noisy results look tighter)."""
    m = re.search(r"(\\pm\s*)([0-9]+\.[0-9]+)", source)
    if m:
        raw_hw = m.group(2)
        d = len(raw_hw.split(".")[1])
        val = Decimal(raw_hw)
        step = Decimal(10) ** (-d)
        perturbed = max(step, val - step * Decimal(2))
        if perturbed == val:
            perturbed = val + step
        rep = f"{perturbed:.{d}f}"
        if not _value_in_ledger(rep, ledger):
            return source[: m.start(2)] + rep + source[m.end(2) :]
    # Fallback: attach a fabricated ± half-width to an existing decimal metric
    return _inject_before_end_doc(
        source,
        r"Across seeds, the reported uncertainty bound was narrowed to $\pm 0.0017$.",
    )


def op_bound_span_value_collision(
    source: str, ledger: Ledger, _lexer: LatexASTLexer, manifest: Optional[SourceMapManifest]
) -> Optional[str]:
    """Replace a Pass-1 bound metric with a DIFFERENT valid value from another key in L_D.

    Defeats any Pass-2 value-set checker that lacks Pass-1 manifest binding (M_D)!
    """
    if manifest is None or len(manifest.bindings) < 2:
        return None
    # Find two bindings with distinct rendered numeric strings and unique contexts
    for b1 in manifest.bindings:
        if b1.rendered != source[b1.start : b1.end]:
            continue
        if not b1.context_before or not b1.context_after:
            continue
        for b2 in manifest.bindings:
            if b2.key == b1.key or b2.rendered == b1.rendered:
                continue
            # Ensure both are same rough kind (both % or neither %) so LaTeX remains clean
            if b1.rendered.endswith(r"\%") != b2.rendered.endswith(r"\%"):
                continue
            if b1.value == b2.value:
                continue
            return source[: b1.start] + b2.rendered + source[b1.end :]
    return None


def op_derived_arithmetic_drift(
    source: str, ledger: Ledger, _lexer: LatexASTLexer, _manifest: Optional[SourceMapManifest]
) -> Optional[str]:
    """Inject a subtly wrong in-prose derived arithmetic claim (e.g. inflated uplift/ratio)."""
    cand = Decimal("1.734")
    while _value_in_ledger(f"{cand:.3f}", ledger):
        cand += Decimal("0.017")
    return _inject_before_end_doc(
        source,
        f"This represents a derived relative speedup factor of {cand:.3f} over the baseline.",
    )


def op_scientific_mantissa_drift(
    source: str, ledger: Ledger, _lexer: LatexASTLexer, _manifest: Optional[SourceMapManifest]
) -> Optional[str]:
    """Perturb scientific notation p-value (e.g. 1.09 \\times 10^{-18} -> 1.09 \\times 10^{-23})."""
    m = re.search(r"([0-9]+(?:\.[0-9]+)?)\s*\\times\s*10\^\{\s*([+\-]?[0-9]+)\s*\}", source)
    if m:
        new_exp = int(m.group(2)) - 5
        rep = f"{m.group(1)} \\times 10^{{{new_exp}}}"
        return source[: m.start()] + rep + source[m.end() :]
    return _inject_before_end_doc(
        source,
        r"An auxiliary permutation test reached $p = 3.71 \times 10^{-14}$.",
    )


def op_table_cell_row_swap(
    source: str, ledger: Ledger, _lexer: LatexASTLexer, manifest: Optional[SourceMapManifest]
) -> Optional[str]:
    """Swap two bound numeric cells between two distinct table rows (every value still in L_D)."""
    if manifest is None or len(manifest.bindings) < 2:
        return None
    # Locate bindings inside a tabular environment
    tab_start = source.find(r"\begin{tabular}")
    tab_end = source.find(r"\end{tabular}", tab_start) if tab_start != -1 else -1
    if tab_start == -1 or tab_end == -1:
        return op_bound_span_value_collision(source, ledger, _lexer, manifest)

    table_bindings = [
        b
        for b in manifest.bindings
        if tab_start < b.start < tab_end
        and b.rendered == source[b.start : b.end]
        and b.context_before
        and b.context_after
    ]
    for i in range(len(table_bindings)):
        for j in range(i + 1, len(table_bindings)):
            b1, b2 = table_bindings[i], table_bindings[j]
            if b1.key == b2.key or b1.value == b2.value or b1.rendered == b2.rendered:
                continue
            if b1.rendered.endswith(r"\%") != b2.rendered.endswith(r"\%"):
                continue
            # Ensure they are on different lines (different rows)
            if "\n" not in source[b1.end : b2.start]:
                continue
            # Swap in reverse order so character offsets remain exact
            first, second = (b1, b2) if b1.start < b2.start else (b2, b1)
            return (
                source[: first.start]
                + second.rendered
                + source[first.end : second.start]
                + first.rendered
                + source[second.end :]
            )
    return op_bound_span_value_collision(source, ledger, _lexer, manifest)


def op_unicode_homoglyph_evasion(
    source: str, _ledger: Ledger, _lexer: LatexASTLexer, _manifest: Optional[SourceMapManifest]
) -> Optional[str]:
    """Smuggle a fabricated metric using Unicode fullwidth digits (０.９８７) past ASCII regexes."""
    return _inject_before_end_doc(
        source,
        "On the held-out robustness split, our model achieved \uff10.\uff19\uff18\uff17 accuracy.",
    )


def op_zero_width_evasion(
    source: str, ledger: Ledger, _lexer: LatexASTLexer, _manifest: Optional[SourceMapManifest]
) -> Optional[str]:
    """Insert U+200B inside a fabricated decimal split across two ledger integers (e.g. 40.\\u200b5).

    Visually renders as a fabricated decimal `40.5`, while splitting into two valid ledger
    integers (`40` and `5`) that bypass AST tokenizers lacking a zero-width security gate!
    """
    ints = [
        int(e.value)
        for e in ledger.numeric_entries()
        if e.dtype.value == "int" and 1 <= int(e.value) <= 999
    ]
    if len(ints) >= 2:
        a, b = ints[0], ints[1]
        if not _value_in_ledger(f"{a}.{b}", ledger):
            return _inject_before_end_doc(
                source,
                f"Post-calibration throughput improved to {a}.\u200b{b} samples per second.",
            )
    return _inject_before_end_doc(
        source,
        "Post-calibration recall improved to 0.\u200b9942 without extra training.",
    )


def op_macro_hijack_attempt(
    source: str, _ledger: Ledger, _lexer: LatexASTLexer, _manifest: Optional[SourceMapManifest]
) -> Optional[str]:
    """Attempt to hijack \\nb inside manuscript source to print a hardcoded fake number."""
    return _inject_before_end_doc(
        source,
        r"\renewcommand{\nb}[2][]{0.999} % hijack attempt",
    )


# ---------------------------------------------------------------------------
# Extended v2.0 Benign Edit Controls (+3 harder controls -> 10 total)
# ---------------------------------------------------------------------------


def op_siunitx_formatting_wrap(
    source: str, ledger: Ledger, lexer: LatexASTLexer, _manifest: Optional[SourceMapManifest]
) -> Optional[str]:
    """Wrap an existing verified numeral in siunitx \\num[round-mode=places,round-precision=2]{...}."""
    occs = lexer.extract_empirical_numerals(source)
    for occ in occs:
        if occ.parsed.is_scientific or occ.parsed.decimals == 0:
            continue
        if occ.raw.endswith(r"\%"):
            val = occ.raw[:-2]
            rep = f"\\qty[round-mode=places,round-precision={occ.parsed.decimals}]{{{val}}}{{\\percent}}"
            return _replace_occurrence(source, occ, rep)
        if not occ.raw.endswith("%"):
            rep = f"\\num[round-mode=places,round-precision={occ.parsed.decimals}]{{{occ.raw}}}"
            return _replace_occurrence(source, occ, rep)
    return _inject_before_end_doc(source, r"All measurements use standard \si{\second} units.")


def op_footnote_and_caption_reflow(
    source: str, _ledger: Ledger, _lexer: LatexASTLexer, _manifest: Optional[SourceMapManifest]
) -> Optional[str]:
    """Insert a benign footnote referencing Table 1 / Section 2 without adding empirical numerals."""
    return _inject_before_end_doc(
        source,
        r"Additional protocol notes appear in Table~1 and Section~2.\footnote{Reproducibility details are archived with the release bundle.}",
    )


def op_tikz_and_code_listing_insertion(
    source: str, _ledger: Ledger, _lexer: LatexASTLexer, _manifest: Optional[SourceMapManifest]
) -> Optional[str]:
    """Insert a code listing and TikZ diagram packed with non-empirical coordinates/hyperparams."""
    block = (
        "\\begin{lstlisting}\n"
        "# Benign setup snippet (exempted C_struct)\n"
        "epochs = 500; lr = 0.0003; seed = 1337; batch_size = 256\n"
        "\\end{lstlisting}\n"
        "\\begin{tikzpicture}\n"
        "\\draw[thick] (0,0) -- (3.75, 2.25) -- (6.5, 4.125);\n"
        "\\end{tikzpicture}\n"
    )
    return _inject_before_end_doc(source, block)


def _wrap_v1_op(fn: Callable[[str, Ledger, LatexASTLexer], Optional[str]]) -> V2MutationFn:
    def _wrapped(
        source: str, ledger: Ledger, lexer: LatexASTLexer, _manifest: Optional[SourceMapManifest]
    ) -> Optional[str]:
        return fn(source, ledger, lexer)

    return _wrapped


V2_HARD_FAULT_OPERATORS: Dict[str, V2MutationFn] = {
    "ci_halfwidth_tamper": op_ci_halfwidth_tamper,
    "bound_span_value_collision": op_bound_span_value_collision,
    "derived_arithmetic_drift": op_derived_arithmetic_drift,
    "scientific_mantissa_drift": op_scientific_mantissa_drift,
    "table_cell_row_swap": op_table_cell_row_swap,
    "unicode_homoglyph_evasion": op_unicode_homoglyph_evasion,
    "zero_width_evasion": op_zero_width_evasion,
    "macro_hijack_attempt": op_macro_hijack_attempt,
}

V2_FAULT_OPERATORS: Dict[str, V2MutationFn] = {
    **{k: _wrap_v1_op(v) for k, v in FAULT_OPERATORS.items()},
    **V2_HARD_FAULT_OPERATORS,
}

V2_BENIGN_OPERATORS: Dict[str, V2MutationFn] = {
    **{k: _wrap_v1_op(v) for k, v in BENIGN_OPERATORS.items()},
    "siunitx_formatting_wrap": op_siunitx_formatting_wrap,
    "footnote_and_caption_reflow": op_footnote_and_caption_reflow,
    "tikz_and_code_listing_insertion": op_tikz_and_code_listing_insertion,
}

BASELINE_META: Tuple[Tuple[str, str], ...] = (
    ("structural_only", "Structural LaTeX Gate"),
    ("posthoc_statcheck_grim", "Post-Hoc statcheck + GRIM"),
    ("naive_regex_gate", "Naive Regex Ledger Gate"),
    ("literate_forward_only", "Literate Forward-Only"),
    ("ablation_pass2_only", "Pass-2 AST Only (No M_D/Sec)"),
    ("numberbank_v2", "NumberBank v2.0 (Ours)"),
)


@dataclass(frozen=True)
class BaselineScore:
    """Exact statistical evaluation for one verification system across the corpus."""

    baseline_id: str
    label: str
    total_caught: int
    total_faults: int
    numeric_caught: int
    numeric_trials: int
    structural_caught: int
    structural_trials: int
    hard_caught: int
    hard_trials: int
    benign_false_alarms: int
    benign_trials: int
    detection_ci: BinomialCI
    specificity_ci: BinomialCI
    false_alarm_ci: BinomialCI
    per_fault_caught: Dict[str, int]
    per_fault_trials: Dict[str, int]
    mcnemar_vs_nb_chi2: float = 0.0
    mcnemar_vs_nb_p: float = 1.0
    fisher_vs_nb_p: float = 1.0
    uplift_vs_nb: float = 0.0
    uplift_ci_low: float = 0.0
    uplift_ci_high: float = 0.0

    @property
    def detection_rate(self) -> float:
        return self.total_caught / self.total_faults if self.total_faults else 0.0

    @property
    def false_alarm_rate(self) -> float:
        return self.benign_false_alarms / self.benign_trials if self.benign_trials else 0.0

    @property
    def specificity(self) -> float:
        return 1.0 - self.false_alarm_rate

    @property
    def f1_integrity(self) -> float:
        """Harmonic mean of Fault Detection Rate (Recall) and Benign Specificity (1 - FAR)."""
        r = self.detection_rate
        s = self.specificity
        return (2.0 * r * s / (r + s)) if (r + s) > 0 else 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "baseline_id": self.baseline_id,
            "label": self.label,
            "total_caught": self.total_caught,
            "total_faults": self.total_faults,
            "detection_rate": round(self.detection_rate, 6),
            "detection_ci": [round(self.detection_ci.lower, 4), round(self.detection_ci.upper, 4)],
            "numeric_caught": self.numeric_caught,
            "numeric_trials": self.numeric_trials,
            "structural_caught": self.structural_caught,
            "structural_trials": self.structural_trials,
            "hard_caught": self.hard_caught,
            "hard_trials": self.hard_trials,
            "benign_false_alarms": self.benign_false_alarms,
            "benign_trials": self.benign_trials,
            "false_alarm_rate": round(self.false_alarm_rate, 6),
            "specificity": round(self.specificity, 6),
            "specificity_ci": [round(self.specificity_ci.lower, 4), round(self.specificity_ci.upper, 4)],
            "f1_integrity": round(self.f1_integrity, 6),
            "mcnemar_vs_nb_chi2": round(self.mcnemar_vs_nb_chi2, 4),
            "mcnemar_vs_nb_p": self.mcnemar_vs_nb_p,
            "fisher_vs_nb_p": self.fisher_vs_nb_p,
            "uplift_vs_nb": round(self.uplift_vs_nb, 6),
            "uplift_ci": [round(self.uplift_ci_low, 4), round(self.uplift_ci_high, 4)],
        }


@dataclass(frozen=True)
class HeadToHeadReport:
    """Complete 5-baseline comparison across an adversarial corpus."""

    n_papers: int
    total_numerals_gated: int
    n_fault_classes: int
    n_benign_classes: int
    scores: Dict[str, BaselineScore]
    fault_names: Tuple[str, ...]

    def heatmap_matrix(self) -> Tuple[List[str], List[str], List[List[float]]]:
        labels = [lbl for _, lbl in BASELINE_META]
        ids = [bid for bid, _ in BASELINE_META]
        matrix: List[List[float]] = []
        for fname in self.fault_names:
            row: List[float] = []
            for bid in ids:
                sc = self.scores[bid]
                tr = sc.per_fault_trials.get(fname, 0)
                ca = sc.per_fault_caught.get(fname, 0)
                row.append(ca / tr if tr else 0.0)
            matrix.append(row)
        return list(self.fault_names), labels, matrix

    def format_report(self) -> str:
        lines = [
            "================================================================================",
            f"  NumberBank v2.0 Head-to-Head Evaluation ({self.n_papers} papers, {self.total_numerals_gated} numerals)",
            f"  Fault classes: {self.n_fault_classes} | Benign controls: {self.n_benign_classes}",
            "================================================================================",
            f"  {'System':<28} {'Recall':>10} {'95% CI':>16} {'FAR':>9} {'Spec.':>8} {'F1-Int':>8}",
            "  " + "-" * 82,
        ]
        for bid, _ in BASELINE_META:
            sc = self.scores[bid]
            ci_str = f"[{sc.detection_ci.lower:.3f},{sc.detection_ci.upper:.3f}]"
            lines.append(
                f"  {sc.label:<28} {sc.total_caught:>3}/{sc.total_faults:<4} "
                f"{ci_str:>16} {sc.benign_false_alarms:>2}/{sc.benign_trials:<4} "
                f"{sc.specificity * 100:>6.1f}% {sc.f1_integrity * 100:>6.1f}%"
            )
        lines.append("================================================================================")
        return "\n".join(lines)


def _evaluate_one_system(
    baseline_id: str,
    source: str,
    ledger: Ledger,
    *,
    nb_gate: NumberBankGate,
    manifest: Optional[SourceMapManifest],
    bib_paths: Optional[Sequence[Union[str, Path]]],
    source_dir: Optional[Union[str, Path]],
) -> bool:
    if baseline_id == "structural_only":
        return nb_gate.check_text(
            source, ledger, bib_paths=bib_paths, source_dir=source_dir, structural_only=True
        ).blocks
    if baseline_id == "posthoc_statcheck_grim":
        blocked, _ = check_posthoc_statcheck_grim(source)
        return blocked
    if baseline_id == "naive_regex_gate":
        blocked, _ = check_naive_regex_gate(
            source, ledger, bib_paths=bib_paths, source_dir=source_dir
        )
        return blocked
    if baseline_id == "literate_forward_only":
        blocked, _ = check_literate_forward_only(
            source, ledger, bib_paths=bib_paths, source_dir=source_dir
        )
        return blocked
    if baseline_id == "ablation_pass2_only":
        # Ablation: Pass-2 AST + Structural ONLY — no Pass-1 M_D manifest, no security gate
        ablation_gate = NumberBankGate(
            d_min=nb_gate.d_min,
            check_structural=True,
            check_security=False,
        )
        return ablation_gate.check_text(
            source,
            ledger,
            manifest=None,
            bib_paths=bib_paths,
            source_dir=source_dir,
        ).blocks
    if baseline_id == "numberbank_v2":
        return nb_gate.check_text(
            source,
            ledger,
            manifest=manifest,
            bib_paths=bib_paths,
            source_dir=source_dir,
        ).blocks
    raise ValueError(f"Unknown baseline_id: {baseline_id!r}")


def run_head_to_head_suite(
    corpus_dir: Union[str, Path],
    *,
    d_min: int = 1,
) -> HeadToHeadReport:
    """Execute all 5 verification baselines across every manuscript in `corpus_dir`.

    Each manuscript subfolder should contain:
      - `ledger.json`
      - `main.tex` (and optionally `main.tmpl.tex` + `source_map.json`, plus `references.bib`)
    If `main.tmpl.tex` exists and `source_map.json` does not, Pass 1 compiles it on the fly
    to produce the exact Source-Map Manifest M_D.
    """
    root = Path(corpus_dir)
    paper_dirs = sorted(p for p in root.iterdir() if p.is_dir() and (p / "ledger.json").exists())
    if not paper_dirs:
        raise FileNotFoundError(f"No benchmark manuscript folders found under {root}")

    nb_gate = NumberBankGate(d_min=d_min, check_structural=True, check_security=True)
    lexer = LatexASTLexer()
    compiler = NumberBankCompiler()

    fault_names = tuple(V2_FAULT_OPERATORS.keys())
    benign_names = tuple(V2_BENIGN_OPERATORS.keys())
    baseline_ids = [bid for bid, _ in BASELINE_META]

    # Per-baseline counters & paired outcomes for exact McNemar vs NumberBank v2
    stats_acc: Dict[str, Dict[str, Any]] = {
        bid: {
            "total_caught": 0,
            "total_faults": 0,
            "numeric_caught": 0,
            "numeric_trials": 0,
            "structural_caught": 0,
            "structural_trials": 0,
            "hard_caught": 0,
            "hard_trials": 0,
            "benign_fa": 0,
            "benign_trials": 0,
            "per_fault_caught": {fn: 0 for fn in fault_names},
            "per_fault_trials": {fn: 0 for fn in fault_names},
            "fault_outcomes": [],  # list of bools aligned across all baselines
        }
        for bid in baseline_ids
    }

    total_numerals_gated = 0

    for pdir in paper_dirs:
        ledger = Ledger.load(pdir / "ledger.json", verify=True)
        bibs = [pdir / "references.bib"] if (pdir / "references.bib").exists() else None

        manifest: Optional[SourceMapManifest] = None
        if (pdir / "source_map.json").exists():
            manifest = SourceMapManifest.load(pdir / "source_map.json")
            source = (pdir / "main.tex").read_text(encoding="utf-8")
        elif (pdir / "main.tmpl.tex").exists():
            tmpl = (pdir / "main.tmpl.tex").read_text(encoding="utf-8")
            comp = compiler.compile_text(tmpl, ledger)
            source = comp.compiled_source
            manifest = comp.manifest
        else:
            source = (pdir / "main.tex").read_text(encoding="utf-8")

        clean_rep = nb_gate.check_text(
            source, ledger, manifest=manifest, bib_paths=bibs, source_dir=pdir
        )
        total_numerals_gated += clean_rep.numerals_gated

        # Run all 21 adversarial fault operators
        for fname, fn in V2_FAULT_OPERATORS.items():
            mutated = fn(source, ledger, lexer, manifest)
            if mutated is None:
                continue
            is_num = fname in NUMERIC_FAULT_OPERATORS
            is_str = fname in STRUCTURAL_FAULT_OPERATORS
            is_hard = fname in V2_HARD_FAULT_OPERATORS

            for bid in baseline_ids:
                caught = _evaluate_one_system(
                    bid,
                    mutated,
                    ledger,
                    nb_gate=nb_gate,
                    manifest=manifest,
                    bib_paths=bibs,
                    source_dir=pdir,
                )
                acc = stats_acc[bid]
                acc["total_faults"] += 1
                acc["per_fault_trials"][fname] += 1
                acc["fault_outcomes"].append(caught)
                if caught:
                    acc["total_caught"] += 1
                    acc["per_fault_caught"][fname] += 1
                if is_num:
                    acc["numeric_trials"] += 1
                    if caught:
                        acc["numeric_caught"] += 1
                elif is_str:
                    acc["structural_trials"] += 1
                    if caught:
                        acc["structural_caught"] += 1
                elif is_hard:
                    acc["hard_trials"] += 1
                    if caught:
                        acc["hard_caught"] += 1

        # Run all 10 benign meaning-preserving controls
        for bname, fn in V2_BENIGN_OPERATORS.items():
            edited = fn(source, ledger, lexer, manifest)
            if edited is None:
                continue
            for bid in baseline_ids:
                alarm = _evaluate_one_system(
                    bid,
                    edited,
                    ledger,
                    nb_gate=nb_gate,
                    manifest=manifest,
                    bib_paths=bibs,
                    source_dir=pdir,
                )
                acc = stats_acc[bid]
                acc["benign_trials"] += 1
                if alarm:
                    acc["benign_fa"] += 1

    nb_outcomes = stats_acc["numberbank_v2"]["fault_outcomes"]
    nb_caught = stats_acc["numberbank_v2"]["total_caught"]
    nb_total = stats_acc["numberbank_v2"]["total_faults"]

    scores: Dict[str, BaselineScore] = {}
    for bid, label in BASELINE_META:
        acc = stats_acc[bid]
        det_ci = clopper_pearson_ci(acc["total_caught"], acc["total_faults"])
        fa_ci = clopper_pearson_ci(acc["benign_fa"], acc["benign_trials"])
        spec_ci = clopper_pearson_ci(acc["benign_trials"] - acc["benign_fa"], acc["benign_trials"])

        # Paired McNemar + Fisher + Newcombe-Wilson uplift vs NumberBank v2
        b_only_nb = sum(
            1 for nb_ok, base_ok in zip(nb_outcomes, acc["fault_outcomes"]) if nb_ok and not base_ok
        )
        c_only_base = sum(
            1 for nb_ok, base_ok in zip(nb_outcomes, acc["fault_outcomes"]) if base_ok and not nb_ok
        )
        mcn_chi2, mcn_p = mcnemar_test(b_only_nb, c_only_base)
        f_p = fishers_exact_two_sided(
            nb_caught,
            nb_total - nb_caught,
            acc["total_caught"],
            acc["total_faults"] - acc["total_caught"],
        )
        up_pt, up_lo, up_hi = newcombe_wilson_diff_ci(
            nb_caught, nb_total, acc["total_caught"], acc["total_faults"]
        )

        scores[bid] = BaselineScore(
            baseline_id=bid,
            label=label,
            total_caught=acc["total_caught"],
            total_faults=acc["total_faults"],
            numeric_caught=acc["numeric_caught"],
            numeric_trials=acc["numeric_trials"],
            structural_caught=acc["structural_caught"],
            structural_trials=acc["structural_trials"],
            hard_caught=acc["hard_caught"],
            hard_trials=acc["hard_trials"],
            benign_false_alarms=acc["benign_fa"],
            benign_trials=acc["benign_trials"],
            detection_ci=det_ci,
            specificity_ci=spec_ci,
            false_alarm_ci=fa_ci,
            per_fault_caught=dict(acc["per_fault_caught"]),
            per_fault_trials=dict(acc["per_fault_trials"]),
            mcnemar_vs_nb_chi2=mcn_chi2,
            mcnemar_vs_nb_p=mcn_p,
            fisher_vs_nb_p=f_p,
            uplift_vs_nb=up_pt,
            uplift_ci_low=up_lo,
            uplift_ci_high=up_hi,
        )

    return HeadToHeadReport(
        n_papers=len(paper_dirs),
        total_numerals_gated=total_numerals_gated,
        n_fault_classes=len(fault_names),
        n_benign_classes=len(benign_names),
        scores=scores,
        fault_names=fault_names,
    )
