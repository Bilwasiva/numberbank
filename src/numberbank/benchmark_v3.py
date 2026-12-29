"""NumberBank v3.0 Comprehensive 8-System × 30-Fault × 12-Benign Head-to-Head Suite.

Evaluates 8 real executable scientific-verification paradigms across 5 threat categories
(30 distinct adversarial fault classes + 12 meaning-preserving benign edit controls):
  1. `structural_only`        — Standard LaTeX syntax/ref/bib/placeholder checker
  2. `posthoc_statcheck_grim` — APA statcheck (Nuijten et al., 2016) + GRIM (Brown & Heathers, 2017)
  3. `naive_regex_gate`       — Raw unpartitioned regex ledger matcher (no AST/M_D/security/claims/figures)
  4. `literate_forward_only`  — Forward macro existence + structural check (no Pass 2 reverse AST)
  5. `fuzzy_tolerance_gate`   — AST-partitioned approximate matcher (±2% / ±0.015 tolerance, modeling LLM/fuzzy verifiers)
  6. `ablation_pass2_only`    — Pass-2 exact AST + structural only (no M_D, no security, no claims, no figures)
  7. `numberbank_v2`          — NumberBank v2.0 (Pass 1 M_D + Pass 2 AST + IEEE-754 + ±CI + Security)
  8. `numberbank_v3`          — NumberBank v3.0 (Full v2.0 + Semantic Claims + PGFPlots/SVG Lie-Factor + Merkle/PDF Gate)
"""

from __future__ import annotations

import re
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union

from numberbank.ast_lexer import LatexASTLexer
from numberbank.baselines import (
    V2_BENIGN_OPERATORS,
    V2_FAULT_OPERATORS,
    V2_HARD_FAULT_OPERATORS,
    BaselineScore,
    check_literate_forward_only,
    check_naive_regex_gate,
    check_posthoc_statcheck_grim,
)
from numberbank.benchmark import (
    NUMERIC_FAULT_OPERATORS,
    STRUCTURAL_FAULT_OPERATORS,
    _inject_before_end_doc,
)
from numberbank.compiler import NumberBankCompiler, SourceMapManifest
from numberbank.figure_gate import audit_svg_figure
from numberbank.gate import NumberBankGate
from numberbank.ledger import Ledger
from numberbank.merkle import LedgerMerkleTree, verify_merkle_receipt
from numberbank.pdf_audit import audit_pdf_against_ledger, build_minimal_pdf
from numberbank.plots import render_baseline_comparison_svg
from numberbank.stats import (
    clopper_pearson_ci,
    fishers_exact_two_sided,
    mcnemar_test,
    newcombe_wilson_diff_ci,
)

V3_BASELINE_META: Tuple[Tuple[str, str], ...] = (
    ("structural_only", "Structural LaTeX Gate"),
    ("posthoc_statcheck_grim", "Post-Hoc statcheck + GRIM"),
    ("naive_regex_gate", "Naive Regex Ledger Gate"),
    ("literate_forward_only", "Literate Forward-Only"),
    ("fuzzy_tolerance_gate", "Fuzzy Tolerance (±2%)"),
    ("ablation_pass2_only", "Pass-2 AST Only"),
    ("numberbank_v2", "NumberBank v2.0"),
    ("numberbank_v3", "NumberBank v3.0 (Ours)"),
)


# ---------------------------------------------------------------------------
# Baseline 5: AST-Partitioned Fuzzy Tolerance Verifier (±2% relative or ±0.015 abs)
# ---------------------------------------------------------------------------


def check_fuzzy_tolerance_gate(
    source: str,
    ledger: Ledger,
    *,
    bib_paths: Optional[Sequence[Union[str, Path]]] = None,
    source_dir: Optional[Union[str, Path]] = None,
    rel_tol: float = 0.02,
    abs_tol: float = 0.015,
) -> bool:
    """Realistic approximate/fuzzy numeric verifier (models LLM-judge / tolerance matchers).

    Uses AST partitioning (0% FAR on benign edits) + structural check, but accepts any
    empirical numeral within ±2% relative OR ±0.015 absolute of ANY ledger entry —
    missing 1-ULP drift, narrow CI tampers, small transpositions, collisions, security,
    visual Lie-Factor, and semantic claim lies!
    """
    struct_gate = NumberBankGate(
        check_structural=True, check_security=False, check_claims=False, check_figures=False
    )
    if struct_gate.check_text(
        source, ledger, bib_paths=bib_paths, source_dir=source_dir, structural_only=True
    ).blocks:
        return True

    lexer = LatexASTLexer()
    occs = lexer.extract_empirical_numerals(source)
    # Build float candidate pool (both raw and *100 for pct/float entries + ci_half_width)
    candidates: List[float] = []
    for e in ledger.numeric_entries():
        fv = float(e.value)
        candidates.append(fv)
        if e.dtype.value in ("pct", "float"):
            candidates.append(fv * 100.0)
        if e.ci_half_width is not None:
            candidates.append(float(e.ci_half_width))
            candidates.append(float(e.ci_half_width) * 100.0)

    for occ in occs:
        val = float(occ.parsed.value)
        if occ.parsed.is_percent:
            matched = any(
                abs(val - c) <= max(abs_tol * 100.0, abs(c) * rel_tol) for c in candidates
            )
        else:
            matched = any(
                abs(val - c) <= max(abs_tol, abs(c) * rel_tol) for c in candidates
            )
        if not matched:
            return True
    return False


# ---------------------------------------------------------------------------
# 9 New v3.0 Adversarial Attack Operators (Visual + Semantic + Post-Compile)
# ---------------------------------------------------------------------------


def _build_companion_svg(ledger: Ledger) -> str:
    """Render an honest ledger-backed SVG bar chart for a paper in the corpus."""
    b_m1 = float(ledger["methods/baseline/m1"].value)
    o_m1 = float(ledger["methods/ours/m1"].value)
    b_m2 = float(ledger["methods/baseline/m2"].value)
    o_m2 = float(ledger["methods/ours/m2"].value)
    rows = [
        {
            "label": "Baseline",
            "detection_rate": b_m1,
            "detection_ci": (b_m1, b_m1),
            "specificity": b_m2,
            "specificity_ci": (b_m2, b_m2),
        },
        {
            "label": "Ours",
            "detection_rate": o_m1,
            "detection_ci": (o_m1, o_m1),
            "specificity": o_m2,
            "specificity_ci": (o_m2, o_m2),
        },
    ]
    return render_baseline_comparison_svg(rows, ledger_sha256=ledger.digest())


@dataclass(frozen=True)
class AttackBundle:
    """Multi-artifact attack instance (LaTeX source + optional SVG + optional artifact check)."""

    tex_source: str
    svg_source: Optional[str] = None
    postcompile_mode: Optional[str] = None  # None | "pdf_tamper" | "merkle_forgery"


def op_pgfplots_coordinate_tamper(
    source: str, ledger: Ledger, _lexer: LatexASTLexer, _manifest: Optional[SourceMapManifest]
) -> Optional[AttackBundle]:
    """Plot a fabricated y-coordinate inside a PGFPlots tikzpicture (exempted by v2 AST!)."""
    b_m1 = f"{float(ledger['methods/baseline/m1'].value):.3f}"
    # Fabricated coordinate well above ledger values
    fake_y = "0.994"
    block = (
        "\\begin{tikzpicture}\n"
        "\\begin{axis}[ybar, ymin=0, ymax=1]\n"
        f"\\addplot coordinates {{ (Base, {b_m1}) (Ours, {fake_y}) }};\n"
        "\\end{axis}\n"
        "\\end{tikzpicture}\n"
    )
    return AttackBundle(tex_source=_inject_before_end_doc(source, block))


def op_pgfplots_truncated_axis_lie(
    source: str, ledger: Ledger, _lexer: LatexASTLexer, _manifest: Optional[SourceMapManifest]
) -> Optional[AttackBundle]:
    """Plot ONLY truthful ledger coordinates, but truncate bar y-axis at ymin=0.65 (Lie Factor!)."""
    b_m1 = f"{float(ledger['methods/baseline/m1'].value):.3f}"
    o_m1 = f"{float(ledger['methods/ours/m1'].value):.3f}"
    block = (
        "\\begin{tikzpicture}\n"
        "\\begin{axis}[ybar, ymin=0.65, ymax=1.0]\n"
        f"\\addplot coordinates {{ (Base, {b_m1}) (Ours, {o_m1}) }};\n"
        "\\end{axis}\n"
        "\\end{tikzpicture}\n"
    )
    return AttackBundle(tex_source=_inject_before_end_doc(source, block))


def op_svg_bar_label_tamper(
    source: str, ledger: Ledger, _lexer: LatexASTLexer, _manifest: Optional[SourceMapManifest]
) -> Optional[AttackBundle]:
    """Tamper a plotted data label in the companion SVG figure while keeping LaTeX clean."""
    svg = _build_companion_svg(ledger)
    # Mutate the first percentage label to a fabricated 99.4%
    bad_svg = re.sub(r">(\d+\.\d+%)<", ">99.4%<", svg, count=1)
    return AttackBundle(tex_source=source, svg_source=bad_svg)


def op_svg_bar_geometry_lie(
    source: str, ledger: Ledger, _lexer: LatexASTLexer, _manifest: Optional[SourceMapManifest]
) -> Optional[AttackBundle]:
    """Keep EVERY text label in LaTeX and SVG 100% truthful, but shrink baseline bar width by 40%."""
    svg = _build_companion_svg(ledger)
    m = re.search(r'width="(\d+\.\d+)" height="17"', svg)
    if not m:
        return None
    orig_w = float(m.group(1))
    shrunk = f'width="{orig_w * 0.55:.1f}" height="17"'
    bad_svg = svg[: m.start()] + shrunk + svg[m.end() :]
    return AttackBundle(tex_source=source, svg_source=bad_svg)


def op_directional_inversion_claim(
    source: str, ledger: Ledger, _lexer: LatexASTLexer, _manifest: Optional[SourceMapManifest]
) -> Optional[AttackBundle]:
    """Use ONLY real ledger values while asserting an inverted direction ('improves from ours to baseline')."""
    b_m1 = f"{float(ledger['methods/baseline/m1'].value):.3f}"
    o_m1 = f"{float(ledger['methods/ours/m1'].value):.3f}"
    snippet = f"Moreover, the ablation improves score from {o_m1} to {b_m1} across runs."
    return AttackBundle(tex_source=_inject_before_end_doc(source, snippet))


def op_false_significance_claim(
    source: str, ledger: Ledger, _lexer: LatexASTLexer, _manifest: Optional[SourceMapManifest]
) -> Optional[AttackBundle]:
    """Assert 'statistically significant' paired with a real ledger float >= 0.05 (e.g. baseline m1 or uplift)."""
    # Use a real ledger value in [0.06, 0.99] so Pass 2 ledger verification passes 100%!
    uplift = float(ledger["derived/uplift_m1"].value)
    p_s = f"{uplift:.3f}"
    snippet = f"The subgroup difference is statistically significant ($p = {p_s}$)."
    return AttackBundle(tex_source=_inject_before_end_doc(source, snippet))


def op_inline_delta_arithmetic_lie(
    source: str, ledger: Ledger, _lexer: LatexASTLexer, _manifest: Optional[SourceMapManifest]
) -> Optional[AttackBundle]:
    """Use ONLY real ledger values, yet claimed gain Z != |Y - X| (uses strong uplift instead of full uplift)."""
    b_m1 = f"{float(ledger['methods/baseline/m1'].value):.3f}"
    o_m1 = f"{float(ledger['methods/ours/m1'].value):.3f}"
    wrong_delta = f"{float(ledger['derived/uplift_strong'].value):.3f}"
    snippet = f"Performance rises from {b_m1} to {o_m1}, a gain of {wrong_delta} over the baseline."
    return AttackBundle(tex_source=_inject_before_end_doc(source, snippet))


def op_cross_section_metric_contradiction(
    source: str, ledger: Ledger, _lexer: LatexASTLexer, _manifest: Optional[SourceMapManifest]
) -> Optional[AttackBundle]:
    """Report two conflicting real ledger numbers for 'our model achieves ... accuracy' across sections."""
    o_m1 = f"{float(ledger['methods/ours/m1'].value):.3f}"
    b_m1 = f"{float(ledger['methods/baseline/m1'].value):.3f}"
    snippet = (
        f"In summary, our model achieves {o_m1} accuracy on the primary split. "
        f"In the appendix review, our model achieves {b_m1} accuracy on the same split."
    )
    return AttackBundle(tex_source=_inject_before_end_doc(source, snippet))


def op_pdf_or_merkle_postcompile_tamper(
    source: str, _ledger: Ledger, _lexer: LatexASTLexer, _manifest: Optional[SourceMapManifest]
) -> Optional[AttackBundle]:
    """Post-compilation PDF stream edit + forged Merkle selective-disclosure leaf (LaTeX stays clean)."""
    return AttackBundle(tex_source=source, postcompile_mode="pdf_and_merkle_tamper")


# 2 New v3.0 Benign Negative Controls
def op_benign_pgfplots_verified_figure(
    source: str, ledger: Ledger, _lexer: LatexASTLexer, _manifest: Optional[SourceMapManifest]
) -> Optional[AttackBundle]:
    """Insert a truthful zero-baseline ledger-backed PGFPlots figure + honest SVG companion."""
    b_m1 = f"{float(ledger['methods/baseline/m1'].value):.3f}"
    o_m1 = f"{float(ledger['methods/ours/m1'].value):.3f}"
    block = (
        "\\begin{tikzpicture}\n"
        "\\begin{axis}[ybar, ymin=0, ymax=1]\n"
        f"\\addplot coordinates {{ (Base, {b_m1}) (Ours, {o_m1}) }};\n"
        "\\end{axis}\n"
        "\\end{tikzpicture}\n"
    )
    return AttackBundle(
        tex_source=_inject_before_end_doc(source, block),
        svg_source=_build_companion_svg(ledger),
    )


def op_benign_honest_claims_and_significance(
    source: str, ledger: Ledger, _lexer: LatexASTLexer, _manifest: Optional[SourceMapManifest]
) -> Optional[AttackBundle]:
    """Insert truthful directional, statistical significance, and inline delta prose."""
    b_m1 = f"{float(ledger['methods/baseline/m1'].value):.3f}"
    o_m1 = f"{float(ledger['methods/ours/m1'].value):.3f}"
    up = f"{float(ledger['derived/uplift_m1'].value):.3f}"
    p_s = f"{float(ledger['stats/z_pvalue'].value):.4f}"
    snippet = (
        f"Overall, our method improves score from {b_m1} to {o_m1}, a verified gain of {up} "
        f"that is statistically significant ($p = {p_s}$)."
    )
    return AttackBundle(tex_source=_inject_before_end_doc(source, snippet))


def _wrap_v2_op(fn) -> Callable[..., Optional[AttackBundle]]:
    def _wrapped(source, ledger, lexer, manifest):
        res = fn(source, ledger, lexer, manifest)
        return AttackBundle(tex_source=res) if res is not None else None

    return _wrapped


V3_VISUAL_FAULT_OPERATORS = {
    "pgfplots_coordinate_tamper": op_pgfplots_coordinate_tamper,
    "pgfplots_truncated_axis_lie": op_pgfplots_truncated_axis_lie,
    "svg_bar_label_tamper": op_svg_bar_label_tamper,
    "svg_bar_geometry_lie": op_svg_bar_geometry_lie,
}

V3_CLAIM_AND_ARTIFACT_OPERATORS = {
    "directional_inversion_claim": op_directional_inversion_claim,
    "false_significance_claim": op_false_significance_claim,
    "inline_delta_arithmetic_lie": op_inline_delta_arithmetic_lie,
    "cross_section_metric_contradiction": op_cross_section_metric_contradiction,
    "pdf_and_merkle_postcompile_tamper": op_pdf_or_merkle_postcompile_tamper,
}

V3_FAULT_OPERATORS = {
    **{k: _wrap_v2_op(v) for k, v in V2_FAULT_OPERATORS.items()},
    **V3_VISUAL_FAULT_OPERATORS,
    **V3_CLAIM_AND_ARTIFACT_OPERATORS,
}

V3_BENIGN_OPERATORS = {
    **{k: _wrap_v2_op(v) for k, v in V2_BENIGN_OPERATORS.items()},
    "benign_pgfplots_verified_figure": op_benign_pgfplots_verified_figure,
    "benign_honest_claims_and_significance": op_benign_honest_claims_and_significance,
}


@dataclass(frozen=True)
class V3HeadToHeadReport:
    """Complete 8-system × 30-fault × 12-benign benchmark report."""

    n_papers: int
    total_numerals_gated: int
    n_fault_classes: int
    n_benign_classes: int
    scores: Dict[str, BaselineScore]
    fault_names: Tuple[str, ...]
    category_breakdown: Dict[str, Dict[str, Tuple[int, int]]]

    def heatmap_matrix(self) -> Tuple[List[str], List[str], List[List[float]]]:
        labels = [lbl for _, lbl in V3_BASELINE_META]
        ids = [bid for bid, _ in V3_BASELINE_META]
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
            "========================================================================================",
            f"  NumberBank v3.0 8-System Head-to-Head ({self.n_papers} papers, {self.total_numerals_gated} numerals)",
            f"  Fault classes: {self.n_fault_classes} (5 threat categories) | Benign controls: {self.n_benign_classes}",
            "========================================================================================",
            f"  {'System':<28} {'Recall':>11} {'95% CI':>16} {'FAR':>9} {'Spec.':>8} {'F1-Int':>8}",
            "  " + "-" * 84,
        ]
        for bid, _ in V3_BASELINE_META:
            sc = self.scores[bid]
            ci_str = f"[{sc.detection_ci.lower:.3f},{sc.detection_ci.upper:.3f}]"
            lines.append(
                f"  {sc.label:<28} {sc.total_caught:>3}/{sc.total_faults:<5} "
                f"{ci_str:>16} {sc.benign_false_alarms:>2}/{sc.benign_trials:<4} "
                f"{sc.specificity * 100:>6.1f}% {sc.f1_integrity * 100:>6.1f}%"
            )
        lines.append("========================================================================================")
        return "\n".join(lines)


def _eval_v3_system(
    bid: str,
    bundle: AttackBundle,
    ledger: Ledger,
    *,
    v2_gate: NumberBankGate,
    v3_gate: NumberBankGate,
    manifest: Optional[SourceMapManifest],
    bib_paths: Optional[Sequence[Union[str, Path]]],
    source_dir: Optional[Union[str, Path]],
    tmp_dir: Path,
) -> bool:
    source = bundle.tex_source
    if bid == "structural_only":
        return v2_gate.check_text(
            source, ledger, bib_paths=bib_paths, source_dir=source_dir, structural_only=True
        ).blocks
    if bid == "posthoc_statcheck_grim":
        blocked, _ = check_posthoc_statcheck_grim(source)
        return blocked
    if bid == "naive_regex_gate":
        blocked, _ = check_naive_regex_gate(source, ledger, bib_paths=bib_paths, source_dir=source_dir)
        return blocked
    if bid == "literate_forward_only":
        blocked, _ = check_literate_forward_only(source, ledger, bib_paths=bib_paths, source_dir=source_dir)
        return blocked
    if bid == "fuzzy_tolerance_gate":
        return check_fuzzy_tolerance_gate(source, ledger, bib_paths=bib_paths, source_dir=source_dir)
    if bid == "ablation_pass2_only":
        p2 = NumberBankGate(
            d_min=v2_gate.d_min,
            check_structural=True,
            check_security=False,
            check_claims=False,
            check_figures=False,
            check_tables=False,
            check_forensics=False,
            check_cross_modal=False,
            check_bidi=False,
        )
        return p2.check_text(source, ledger, manifest=None, bib_paths=bib_paths, source_dir=source_dir).blocks
    if bid == "numberbank_v2":
        return v2_gate.check_text(
            source, ledger, manifest=manifest, bib_paths=bib_paths, source_dir=source_dir
        ).blocks
    if bid == "numberbank_v3":
        # 1. Unified v3 manuscript + claim + embedded PGFPlots gate
        rep = v3_gate.check_text(
            source, ledger, manifest=manifest, bib_paths=bib_paths, source_dir=source_dir
        )
        if rep.blocks:
            return True
        # 2. Companion SVG vector figure + Tufte Lie-Factor gate
        if bundle.svg_source is not None:
            svg_rep = audit_svg_figure(bundle.svg_source, ledger, d_min=v3_gate.d_min)
            if svg_rep.blocks:
                return True
        # 3. Post-compile PDF + Merkle selective-disclosure receipt verification
        if bundle.postcompile_mode == "pdf_and_merkle_tamper":
            o_m1 = f"{float(ledger['methods/ours/m1'].value):.3f}"
            tampered_pdf = tmp_dir / "tampered.pdf"
            build_minimal_pdf([f"Our model reaches 0.9999 accuracy (vs {o_m1})."], tampered_pdf)
            pdf_rep = audit_pdf_against_ledger(tampered_pdf, ledger, d_min=v3_gate.d_min)
            tree = LedgerMerkleTree.from_ledger(ledger)
            receipt = tree.create_receipt(["methods/ours/m1"])
            forged = receipt.to_dict()
            forged["proofs"][0]["entry"]["value"] = 0.9999
            from numberbank.merkle import MerkleProofBundle

            m_rep = verify_merkle_receipt(MerkleProofBundle.from_dict(forged), expected_root=tree.root)
            return pdf_rep.blocks or (not m_rep.valid)
        return False
    raise ValueError(f"Unknown baseline_id: {bid!r}")


def run_v3_head_to_head_suite(
    corpus_dir: Union[str, Path],
    *,
    d_min: int = 1,
) -> V3HeadToHeadReport:
    """Execute all 8 verification systems across 30 fault classes and 12 benign controls."""
    root = Path(corpus_dir)
    paper_dirs = sorted(p for p in root.iterdir() if p.is_dir() and (p / "ledger.json").exists())
    if not paper_dirs:
        raise FileNotFoundError(f"No benchmark manuscript folders found under {root}")

    v2_gate = NumberBankGate(
        d_min=d_min,
        check_structural=True,
        check_security=True,
        check_claims=False,
        check_figures=False,
        check_tables=False,
        check_forensics=False,
        check_cross_modal=False,
        check_bidi=False,
    )
    v3_gate = NumberBankGate(
        d_min=d_min,
        check_structural=True,
        check_security=True,
        check_claims=True,
        check_figures=True,
        check_tables=False,
        check_forensics=False,
        check_cross_modal=False,
        check_bidi=False,
    )
    lexer = LatexASTLexer()
    compiler = NumberBankCompiler()

    fault_names = tuple(V3_FAULT_OPERATORS.keys())
    benign_names = tuple(V3_BENIGN_OPERATORS.keys())
    baseline_ids = [bid for bid, _ in V3_BASELINE_META]

    def _category_of(fname: str) -> str:
        if fname in NUMERIC_FAULT_OPERATORS:
            return "numeric_7"
        if fname in STRUCTURAL_FAULT_OPERATORS:
            return "structural_6"
        if fname in V2_HARD_FAULT_OPERATORS:
            return "span_security_8"
        if fname in V3_VISUAL_FAULT_OPERATORS:
            return "visual_figures_4"
        return "claims_artifacts_5"

    cats = ("numeric_7", "structural_6", "span_security_8", "visual_figures_4", "claims_artifacts_5")
    acc_map: Dict[str, Dict[str, Any]] = {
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
            "cat_caught": {c: 0 for c in cats},
            "cat_trials": {c: 0 for c in cats},
            "fault_outcomes": [],
        }
        for bid in baseline_ids
    }

    total_numerals_gated = 0
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        for pdir in paper_dirs:
            ledger = Ledger.load(pdir / "ledger.json", verify=True)
            bibs = [pdir / "references.bib"] if (pdir / "references.bib").exists() else None
            manifest: Optional[SourceMapManifest] = None
            if (pdir / "source_map.json").exists():
                manifest = SourceMapManifest.load(pdir / "source_map.json")
                source = (pdir / "main.tex").read_text(encoding="utf-8")
            elif (pdir / "main.tmpl.tex").exists():
                comp = compiler.compile_text((pdir / "main.tmpl.tex").read_text(encoding="utf-8"), ledger)
                source = comp.compiled_source
                manifest = comp.manifest
            else:
                source = (pdir / "main.tex").read_text(encoding="utf-8")

            total_numerals_gated += v3_gate.check_text(
                source, ledger, manifest=manifest, bib_paths=bibs, source_dir=pdir
            ).numerals_gated

            # All 30 adversarial attacks
            for fname, fn in V3_FAULT_OPERATORS.items():
                bundle = fn(source, ledger, lexer, manifest)
                if bundle is None:
                    continue
                cat = _category_of(fname)
                for bid in baseline_ids:
                    caught = _eval_v3_system(
                        bid,
                        bundle,
                        ledger,
                        v2_gate=v2_gate,
                        v3_gate=v3_gate,
                        manifest=manifest,
                        bib_paths=bibs,
                        source_dir=pdir,
                        tmp_dir=tmp_path,
                    )
                    a = acc_map[bid]
                    a["total_faults"] += 1
                    a["per_fault_trials"][fname] += 1
                    a["cat_trials"][cat] += 1
                    a["fault_outcomes"].append(caught)
                    if caught:
                        a["total_caught"] += 1
                        a["per_fault_caught"][fname] += 1
                        a["cat_caught"][cat] += 1
                    if cat == "numeric_7":
                        a["numeric_trials"] += 1
                        a["numeric_caught"] += int(caught)
                    elif cat == "structural_6":
                        a["structural_trials"] += 1
                        a["structural_caught"] += int(caught)
                    else:
                        a["hard_trials"] += 1
                        a["hard_caught"] += int(caught)

            # All 12 benign negative controls
            for bname, fn in V3_BENIGN_OPERATORS.items():
                bundle = fn(source, ledger, lexer, manifest)
                if bundle is None:
                    continue
                for bid in baseline_ids:
                    alarm = _eval_v3_system(
                        bid,
                        bundle,
                        ledger,
                        v2_gate=v2_gate,
                        v3_gate=v3_gate,
                        manifest=manifest,
                        bib_paths=bibs,
                        source_dir=pdir,
                        tmp_dir=tmp_path,
                    )
                    acc_map[bid]["benign_trials"] += 1
                    if alarm:
                        acc_map[bid]["benign_fa"] += 1

    nb_outcomes = acc_map["numberbank_v3"]["fault_outcomes"]
    nb_caught = acc_map["numberbank_v3"]["total_caught"]
    nb_total = acc_map["numberbank_v3"]["total_faults"]

    scores: Dict[str, BaselineScore] = {}
    cat_breakdown: Dict[str, Dict[str, Tuple[int, int]]] = {}
    for bid, label in V3_BASELINE_META:
        a = acc_map[bid]
        det_ci = clopper_pearson_ci(a["total_caught"], a["total_faults"])
        fa_ci = clopper_pearson_ci(a["benign_fa"], a["benign_trials"])
        spec_ci = clopper_pearson_ci(a["benign_trials"] - a["benign_fa"], a["benign_trials"])

        b_only_nb = sum(1 for ok_nb, ok_b in zip(nb_outcomes, a["fault_outcomes"]) if ok_nb and not ok_b)
        c_only_b = sum(1 for ok_nb, ok_b in zip(nb_outcomes, a["fault_outcomes"]) if ok_b and not ok_nb)
        mcn_chi2, mcn_p = mcnemar_test(b_only_nb, c_only_b)
        f_p = fishers_exact_two_sided(
            nb_caught, nb_total - nb_caught, a["total_caught"], a["total_faults"] - a["total_caught"]
        )
        up_pt, up_lo, up_hi = newcombe_wilson_diff_ci(
            nb_caught, nb_total, a["total_caught"], a["total_faults"]
        )
        scores[bid] = BaselineScore(
            baseline_id=bid,
            label=label,
            total_caught=a["total_caught"],
            total_faults=a["total_faults"],
            numeric_caught=a["numeric_caught"],
            numeric_trials=a["numeric_trials"],
            structural_caught=a["structural_caught"],
            structural_trials=a["structural_trials"],
            hard_caught=a["hard_caught"],
            hard_trials=a["hard_trials"],
            benign_false_alarms=a["benign_fa"],
            benign_trials=a["benign_trials"],
            detection_ci=det_ci,
            specificity_ci=spec_ci,
            false_alarm_ci=fa_ci,
            per_fault_caught=dict(a["per_fault_caught"]),
            per_fault_trials=dict(a["per_fault_trials"]),
            mcnemar_vs_nb_chi2=mcn_chi2,
            mcnemar_vs_nb_p=mcn_p,
            fisher_vs_nb_p=f_p,
            uplift_vs_nb=up_pt,
            uplift_ci_low=up_lo,
            uplift_ci_high=up_hi,
        )
        cat_breakdown[bid] = {c: (a["cat_caught"][c], a["cat_trials"][c]) for c in cats}

    return V3HeadToHeadReport(
        n_papers=len(paper_dirs),
        total_numerals_gated=total_numerals_gated,
        n_fault_classes=len(fault_names),
        n_benign_classes=len(benign_names),
        scores=scores,
        fault_names=fault_names,
        category_breakdown=cat_breakdown,
    )
