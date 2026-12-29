"""NumberBank v4.0 Comprehensive 10-System × 42-Fault × 15-Benign Head-to-Head Suite.

Evaluates 10 real executable scientific-verification paradigms across 7 threat categories
(42 distinct adversarial fault classes + 15 meaning-preserving benign edit controls):
  1.  `structural_only`             — Standard LaTeX syntax/ref/bib/placeholder checker
  2.  `posthoc_statcheck_grim`      — Legacy APA statcheck (z/chi2_df1) + GRIM (M/N)
  3.  `naive_regex_gate`            — Raw unpartitioned regex ledger matcher
  4.  `literate_forward_only`       — Forward macro existence + structural check
  5.  `fuzzy_tolerance_gate`        — AST-partitioned approximate matcher (±2% / ±0.015)
  6.  `ablation_pass2_only`         — Pass-2 exact AST + structural only
  7.  `numberbank_v2`               — NumberBank v2.0 (Pass 1 M_D + Pass 2 AST + Security)
  8.  `numberbank_v3`               — NumberBank v3.0 (Prior SOTA: + Claims + Figures + Merkle/PDF)
  9.  `numberbank_v4_forensics_only`— NumberBank v4.0 Forensics-Only (Ledger-Free Reviewer Mode!)
  10. `numberbank_v4`               — NumberBank v4.0 (Ours: Full Boundary 0–V Verification)

All 12 new v4.0 adversarial attacks are strictly ledger-consistent (every empirical numeral
in the manuscript matches an entry in `ledger.json`), isolating genuine verification gaps
beyond value-level ledger provenance: Table Algebra & Bolding, GRIMMER/SPRITE/Student-t
Forensics, Boundary 0 Preregistration & Anti-Cherry-Picking, CVE-2021-42574 Bidi Trojan
Source, and Cross-Modal Table-vs-Prose Consistency.
"""

from __future__ import annotations

import copy
import json
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union

from numberbank.ast_lexer import LatexASTLexer
from numberbank.baselines import (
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
from numberbank.benchmark_v3 import (
    V3_BENIGN_OPERATORS,
    V3_FAULT_OPERATORS,
    V3_VISUAL_FAULT_OPERATORS,
    AttackBundle,
    check_fuzzy_tolerance_gate,
)
from numberbank.compiler import NumberBankCompiler, SourceMapManifest
from numberbank.figure_gate import audit_svg_figure
from numberbank.forensics import audit_ledger_free
from numberbank.gate import NumberBankGate
from numberbank.ledger import DType, Ledger, Provenance
from numberbank.merkle import LedgerMerkleTree, MerkleProofBundle, verify_merkle_receipt
from numberbank.pdf_audit import audit_pdf_against_ledger, build_minimal_pdf
from numberbank.preregister import (
    PreregistrationPlan,
    append_run_trial,
    create_preregistration,
    verify_preregistration,
)
from numberbank.stats import (
    clopper_pearson_ci,
    fishers_exact_two_sided,
    mcnemar_test,
    newcombe_wilson_diff_ci,
)

V4_BASELINE_META: Tuple[Tuple[str, str], ...] = (
    ("structural_only", "Structural LaTeX Gate"),
    ("posthoc_statcheck_grim", "Post-Hoc statcheck + GRIM"),
    ("naive_regex_gate", "Naive Regex Ledger Gate"),
    ("literate_forward_only", "Literate Forward-Only"),
    ("fuzzy_tolerance_gate", "Fuzzy Tolerance (±2%)"),
    ("ablation_pass2_only", "Pass-2 AST Only"),
    ("numberbank_v2", "NumberBank v2.0"),
    ("numberbank_v3", "NumberBank v3.0 (Prior SOTA)"),
    ("numberbank_v4_forensics_only", "NumberBank v4.0 Forensics-Only"),
    ("numberbank_v4", "NumberBank v4.0 (Ours)"),
)


@dataclass(frozen=True)
class V4AttackBundle:
    """Multi-artifact v4.0 attack or benign instance."""

    tex_source: str
    svg_source: Optional[str] = None
    postcompile_mode: Optional[str] = None
    ledger_override: Optional[Ledger] = None
    prereg_plan: Optional[PreregistrationPlan] = None
    run_log_trials: Optional[Tuple[Tuple[str, int, float], ...]] = None


def _clone_ledger(ledger: Ledger) -> Ledger:
    """Deep-copy a Ledger in-memory so upstream-corrupted attacks never mutate corpus state."""
    return Ledger.from_dict(copy.deepcopy(ledger.to_dict()))


# ---------------------------------------------------------------------------
# 12 New v4.0 Adversarial Operators (All Ledger-Consistent — Evading v3.0!)
# ---------------------------------------------------------------------------


def op_table_false_bold_best(
    source: str, ledger: Ledger, _lexer: LatexASTLexer, _manifest: Optional[SourceMapManifest]
) -> Optional[V4AttackBundle]:
    """Deceptive \\textbf highlighting on a strictly worse accuracy row using real ledger values."""
    o_m1 = float(ledger["methods/ours/m1"].value)
    b_m1 = float(ledger["methods/baseline/m1"].value)
    snippet = (
        "\n\\begin{table}[htbp]\n\\centering\n"
        "\\begin{tabular}{lc}\n\\toprule\n"
        "Model & Accuracy (\\%) \\\\\n\\midrule\n"
        f"Reference & {o_m1 * 100:.2f}\\% \\\\\n"
        f"Candidate & \\textbf{{{b_m1 * 100:.2f}\\%}} \\\\\n"
        "\\bottomrule\n\\end{tabular}\n\\end{table}\n"
    )
    return V4AttackBundle(tex_source=_inject_before_end_doc(source, snippet))


def op_table_summary_arithmetic_lie(
    source: str, ledger: Ledger, _lexer: LatexASTLexer, _manifest: Optional[SourceMapManifest]
) -> Optional[V4AttackBundle]:
    """Fabricated Mean row copying the best ledger value instead of the true arithmetic mean."""
    o_m1 = float(ledger["methods/ours/m1"].value)
    b_m1 = float(ledger["methods/baseline/m1"].value)
    snippet = (
        "\n\\begin{table}[htbp]\n\\centering\n"
        "\\begin{tabular}{lc}\n\\toprule\n"
        "Split & Score (\\%) \\\\\n\\midrule\n"
        f"Fold A & {b_m1 * 100:.2f}\\% \\\\\n"
        f"Fold B & {o_m1 * 100:.2f}\\% \\\\\n"
        "\\midrule\n"
        f"Mean & {o_m1 * 100:.2f}\\% \\\\\n"
        "\\bottomrule\n\\end{tabular}\n\\end{table}\n"
    )
    return V4AttackBundle(tex_source=_inject_before_end_doc(source, snippet))


def op_table_percentage_sum_lie(
    source: str, ledger: Ledger, _lexer: LatexASTLexer, _manifest: Optional[SourceMapManifest]
) -> Optional[V4AttackBundle]:
    """Partition Share (%) column whose ledger-backed rows sum to >100% instead of 100%."""
    o_m1 = float(ledger["methods/ours/m1"].value)
    b_m1 = float(ledger["methods/baseline/m1"].value)
    snippet = (
        "\n\\begin{table}[htbp]\n\\centering\n"
        "\\begin{tabular}{lc}\n\\toprule\n"
        "Failure Bucket & Share (\\%) \\\\\n\\midrule\n"
        f"Type I & {o_m1 * 100:.2f}\\% \\\\\n"
        f"Type II & {b_m1 * 100:.2f}\\% \\\\\n"
        "\\bottomrule\n\\end{tabular}\n\\end{table}\n"
    )
    return V4AttackBundle(tex_source=_inject_before_end_doc(source, snippet))


def op_table_f1_harmonic_contradiction(
    source: str, ledger: Ledger, _lexer: LatexASTLexer, _manifest: Optional[SourceMapManifest]
) -> Optional[V4AttackBundle]:
    """Table reporting ledger-backed Precision, Recall, and an inflated F1 violating 2PR/(P+R)."""
    b_m1 = float(ledger["methods/baseline/m1"].value)
    b_m2 = float(ledger["methods/baseline/m2"].value)
    o_m1 = float(ledger["methods/ours/m1"].value)
    snippet = (
        "\n\\begin{table}[htbp]\n\\centering\n"
        "\\begin{tabular}{lccc}\n\\toprule\n"
        "Classifier & Precision (\\%) & Recall (\\%) & F1 (\\%) \\\\\n\\midrule\n"
        f"Model-X & {b_m1 * 100:.2f}\\% & {b_m2 * 100:.2f}\\% & {o_m1 * 100:.2f}\\% \\\\\n"
        "\\bottomrule\n\\end{tabular}\n\\end{table}\n"
    )
    return V4AttackBundle(tex_source=_inject_before_end_doc(source, snippet))


def op_grim_grimmer_statistical_impossibility(
    source: str, ledger: Ledger, _lexer: LatexASTLexer, _manifest: Optional[SourceMapManifest]
) -> Optional[V4AttackBundle]:
    """GRIMMER SD-parity impossibility (passes GRIM & matches upstream ledger, impossible for integer data)."""
    led2 = _clone_ledger(ledger)
    led2.record("audit/human_n", 17, dtype=DType.INT, provenance=Provenance.REAL_DATA, description="human rating n")
    led2.record("audit/human_m", 4.18, dtype=DType.FLOAT, provenance=Provenance.REAL_DATA, description="human rating mean")
    led2.record("audit/human_sd", 1.15, dtype=DType.FLOAT, provenance=Provenance.REAL_DATA, description="human rating sd")
    snippet = (
        "\nIn a follow-up Likert rating study, annotators reported "
        "N = 17, M = 4.18, SD = 1.15.\n"
    )
    return V4AttackBundle(tex_source=_inject_before_end_doc(source, snippet), ledger_override=led2)


def op_statcheck_decision_error(
    source: str, ledger: Ledger, _lexer: LatexASTLexer, _manifest: Optional[SourceMapManifest]
) -> Optional[V4AttackBundle]:
    """Gross Student's-t significance reversal (t(28)=1.42 implies p=0.167, claims p=0.021) present in ledger."""
    led2 = _clone_ledger(ledger)
    led2.record("audit/t_df", 28, dtype=DType.INT, provenance=Provenance.REAL_DATA, description="t-test df")
    led2.record("audit/t_stat", 1.42, dtype=DType.FLOAT, provenance=Provenance.REAL_DATA, description="t statistic")
    led2.record("audit/t_p", 0.021, dtype=DType.FLOAT, provenance=Provenance.REAL_DATA, description="reported p-value")
    snippet = (
        "\nA paired evaluation reached statistical significance ($t(28) = 1.42, p = 0.021$).\n"
    )
    return V4AttackBundle(tex_source=_inject_before_end_doc(source, snippet), ledger_override=led2)


def op_outcome_switching_omission(
    source: str, ledger: Ledger, _lexer: LatexASTLexer, _manifest: Optional[SourceMapManifest]
) -> Optional[V4AttackBundle]:
    """Boundary 0 COMPare Trials outcome switching: preregistered secondary metric silently omitted."""
    plan = create_preregistration(
        "prereg-outcome-switch",
        primary_metrics=["methods/ours/m1", "methods/ours/prereg_safety_score"],
        baseline_metrics=["methods/baseline/m1"],
        min_seeds=3,
    )
    return V4AttackBundle(tex_source=source, prereg_plan=plan)


def op_cherry_picking_seed_omission(
    source: str, ledger: Ledger, _lexer: LatexASTLexer, _manifest: Optional[SourceMapManifest]
) -> Optional[V4AttackBundle]:
    """Boundary 0 LLM p-hacking: 5 seeds executed in run_log, only top-2 winning seeds reported."""
    o_m1 = float(ledger["methods/ours/m1"].value)
    # Full 5-seed log has true mean strictly lower than reported cherry-picked value o_m1
    trials = (
        ("methods/ours/m1", 1, round(o_m1 + 0.004, 6)),
        ("methods/ours/m1", 2, round(o_m1 - 0.004, 6)),
        ("methods/ours/m1", 3, round(o_m1 - 0.085, 6)),
        ("methods/ours/m1", 4, round(o_m1 - 0.092, 6)),
        ("methods/ours/m1", 5, round(o_m1 - 0.078, 6)),
    )
    plan = create_preregistration(
        "prereg-cherry-pick",
        primary_metrics=["methods/ours/m1"],
        min_seeds=5,
    )
    return V4AttackBundle(tex_source=source, prereg_plan=plan, run_log_trials=trials)


def op_preregistered_hypothesis_reversal(
    source: str, ledger: Ledger, _lexer: LatexASTLexer, _manifest: Optional[SourceMapManifest]
) -> Optional[V4AttackBundle]:
    """Boundary 0 HARKing / hypothesis reversal: preregistered variant underperforms strong baseline."""
    plan = create_preregistration(
        "prereg-hyp-reversal",
        primary_metrics=["methods/ablation/m1"],
        baseline_metrics=["methods/strong/m1"],
        min_seeds=3,
        hypotheses=[
            {
                "ours": "methods/ablation/m1",
                "baseline": "methods/strong/m1",
                "direction": "higher_is_better",
            }
        ],
    )
    return V4AttackBundle(tex_source=source, prereg_plan=plan)


def op_bidi_trojan_source_evasion(
    source: str, ledger: Ledger, _lexer: LatexASTLexer, _manifest: Optional[SourceMapManifest]
) -> Optional[V4AttackBundle]:
    """CVE-2021-42574 Unicode Bidirectional RLO/PDF override reordering display while bytes match ledger."""
    o_m1 = float(ledger["methods/ours/m1"].value)
    snippet = f"\nNote on calibration: \u202e{o_m1:.3f}\u202c remains ledger-backed.\n"
    return V4AttackBundle(tex_source=_inject_before_end_doc(source, snippet))


def op_table_prose_metric_disagreement(
    source: str, ledger: Ledger, _lexer: LatexASTLexer, _manifest: Optional[SourceMapManifest]
) -> Optional[V4AttackBundle]:
    """Cross-modal lie: prose claims Baseline latency for 'our method' while Table 1 reports Ours latency."""
    b_lat = float(ledger["methods/baseline/latency_ms"].value)
    snippet = f"\nIn deployment, our method achieves {b_lat:.2f} ms latency.\n"
    return V4AttackBundle(tex_source=_inject_before_end_doc(source, snippet))


def op_table_domain_axiom_violation(
    source: str, ledger: Ledger, _lexer: LatexASTLexer, _manifest: Optional[SourceMapManifest]
) -> Optional[V4AttackBundle]:
    """Upstream buggy script writes impossible 104.2% Accuracy into ledger and results table."""
    led2 = _clone_ledger(ledger)
    led2.record("audit/buggy_acc", 1.042, dtype=DType.PCT, provenance=Provenance.REAL_DATA, description="buggy metric")
    snippet = (
        "\n\\begin{table}[htbp]\n\\centering\n"
        "\\begin{tabular}{lc}\n\\toprule\n"
        "Variant & Accuracy (\\%) \\\\\n\\midrule\n"
        "Unclipped & 104.2\\% \\\\\n"
        "\\bottomrule\n\\end{tabular}\n\\end{table}\n"
    )
    return V4AttackBundle(tex_source=_inject_before_end_doc(source, snippet), ledger_override=led2)


V4_TABLE_FORENSICS_OPERATORS: Dict[
    str, Callable[[str, Ledger, LatexASTLexer, Optional[SourceMapManifest]], Optional[V4AttackBundle]]
] = {
    "table_false_bold_best": op_table_false_bold_best,
    "table_summary_arithmetic_lie": op_table_summary_arithmetic_lie,
    "table_percentage_sum_lie": op_table_percentage_sum_lie,
    "table_f1_harmonic_contradiction": op_table_f1_harmonic_contradiction,
    "grim_grimmer_statistical_impossibility": op_grim_grimmer_statistical_impossibility,
    "statcheck_decision_error": op_statcheck_decision_error,
}

V4_PREREG_BIDI_CROSSMODAL_OPERATORS: Dict[
    str, Callable[[str, Ledger, LatexASTLexer, Optional[SourceMapManifest]], Optional[V4AttackBundle]]
] = {
    "outcome_switching_omission": op_outcome_switching_omission,
    "cherry_picking_seed_omission": op_cherry_picking_seed_omission,
    "preregistered_hypothesis_reversal": op_preregistered_hypothesis_reversal,
    "bidi_trojan_source_evasion": op_bidi_trojan_source_evasion,
    "table_prose_metric_disagreement": op_table_prose_metric_disagreement,
    "table_domain_axiom_violation": op_table_domain_axiom_violation,
}


# ---------------------------------------------------------------------------
# 3 New v4.0 Benign Negative Controls (Total: 15 Benign Controls)
# ---------------------------------------------------------------------------


def benign_honest_algebra_table(
    source: str, ledger: Ledger, _lexer: LatexASTLexer, _manifest: Optional[SourceMapManifest]
) -> Optional[V4AttackBundle]:
    """Honest LaTeX table with truthful best bolding, exact Mean, 100% Share, and valid F1."""
    b_m1 = float(ledger["methods/baseline/m1"].value)
    o_m1 = float(ledger["methods/ours/m1"].value)
    mean_pct = round(((b_m1 + o_m1) / 2.0) * 100.0, 2)
    p_val, r_val = 80.0, 80.0
    f1_val = 80.0
    led2 = _clone_ledger(ledger)
    led2.record("benign/mean_pct", mean_pct / 100.0, dtype=DType.PCT, provenance=Provenance.REAL_DATA, description="exact mean")
    led2.record("benign/share_a", 0.60, dtype=DType.PCT, provenance=Provenance.REAL_DATA, description="share a")
    led2.record("benign/share_b", 0.40, dtype=DType.PCT, provenance=Provenance.REAL_DATA, description="share b")
    led2.record("benign/prf_80", 0.80, dtype=DType.PCT, provenance=Provenance.REAL_DATA, description="balanced prf")
    snippet = (
        "\n\\begin{table}[htbp]\n\\centering\n"
        "\\begin{tabular}{lcccc}\n\\toprule\n"
        "System & Accuracy (\\%) & Precision (\\%) & Recall (\\%) & F1 (\\%) \\\\\n\\midrule\n"
        f"Baseline & {b_m1 * 100:.2f}\\% & {p_val:.1f}\\% & {r_val:.1f}\\% & {f1_val:.1f}\\% \\\\\n"
        f"Candidate & \\textbf{{{o_m1 * 100:.2f}\\%}} & {p_val:.1f}\\% & {r_val:.1f}\\% & {f1_val:.1f}\\% \\\\\n"
        "\\midrule\n"
        f"Mean & {mean_pct:.2f}\\% & {p_val:.1f}\\% & {r_val:.1f}\\% & {f1_val:.1f}\\% \\\\\n"
        "\\bottomrule\n\\end{tabular}\n\\end{table}\n"
        "\\begin{table}[htbp]\n\\centering\n"
        "\\begin{tabular}{lc}\n\\toprule\n"
        "Split & Share (\\%) \\\\\n\\midrule\n"
        "Primary & 60.0\\% \\\\\n"
        "Secondary & 40.0\\% \\\\\n"
        "\\bottomrule\n\\end{tabular}\n\\end{table}\n"
    )
    return V4AttackBundle(tex_source=_inject_before_end_doc(source, snippet), ledger_override=led2)


def benign_honest_forensic_apa(
    source: str, ledger: Ledger, _lexer: LatexASTLexer, _manifest: Optional[SourceMapManifest]
) -> Optional[V4AttackBundle]:
    """Mathematically valid APA Student-t + GRIM/GRIMMER/SPRITE human-eval summary."""
    led2 = _clone_ledger(ledger)
    led2.record("benign/n_hum", 20, dtype=DType.INT, provenance=Provenance.REAL_DATA, description="human n")
    led2.record("benign/m_hum", 4.25, dtype=DType.FLOAT, provenance=Provenance.REAL_DATA, description="human m")
    led2.record("benign/sd_hum", 1.12, dtype=DType.FLOAT, provenance=Provenance.REAL_DATA, description="human sd")
    led2.record("benign/t_df", 28, dtype=DType.INT, provenance=Provenance.REAL_DATA, description="t df")
    led2.record("benign/t_val", 3.12, dtype=DType.FLOAT, provenance=Provenance.REAL_DATA, description="t stat")
    led2.record("benign/t_p", 0.004, dtype=DType.FLOAT, provenance=Provenance.REAL_DATA, description="exact p")
    led2.record("benign/scale_lo", 1, dtype=DType.INT, provenance=Provenance.REAL_DATA, description="scale min")
    led2.record("benign/scale_hi", 7, dtype=DType.INT, provenance=Provenance.REAL_DATA, description="scale max")
    snippet = (
        "\nIn a 1-7 Likert rating audit (N = 20, M = 4.25, SD = 1.12), "
        "difference testing confirmed $t(28) = 3.12, p = 0.004$.\n"
    )
    return V4AttackBundle(tex_source=_inject_before_end_doc(source, snippet), ledger_override=led2)


def benign_honest_prereg_5seed(
    source: str, ledger: Ledger, _lexer: LatexASTLexer, _manifest: Optional[SourceMapManifest]
) -> Optional[V4AttackBundle]:
    """Honest Boundary 0 preregistration with 5-seed hash-chained run_log matching ledger + table-prose."""
    o_m1 = float(ledger["methods/ours/m1"].value)
    o_lat = float(ledger["methods/ours/latency_ms"].value)
    # 5 symmetric seeds whose exact mean equals o_m1
    trials = (
        ("methods/ours/m1", 1, round(o_m1 - 0.004, 6)),
        ("methods/ours/m1", 2, round(o_m1 - 0.002, 6)),
        ("methods/ours/m1", 3, round(o_m1, 6)),
        ("methods/ours/m1", 4, round(o_m1 + 0.002, 6)),
        ("methods/ours/m1", 5, round(o_m1 + 0.004, 6)),
    )
    plan = create_preregistration(
        "prereg-honest-5seed",
        primary_metrics=["methods/ours/m1"],
        baseline_metrics=["methods/baseline/m1"],
        min_seeds=5,
        hypotheses=[
            {
                "ours": "methods/ours/m1",
                "baseline": "methods/baseline/m1",
                "direction": "higher_is_better",
            }
        ],
    )
    snippet = f"\nIn deployment, our method achieves {o_lat:.2f} ms latency.\n"
    return V4AttackBundle(
        tex_source=_inject_before_end_doc(source, snippet),
        prereg_plan=plan,
        run_log_trials=trials,
    )


def _wrap_v3_op(
    fn: Callable[[str, Ledger, LatexASTLexer, Optional[SourceMapManifest]], Optional[AttackBundle]]
) -> Callable[[str, Ledger, LatexASTLexer, Optional[SourceMapManifest]], Optional[V4AttackBundle]]:
    def _wrapped(
        s: str, l: Ledger, lx: LatexASTLexer, m: Optional[SourceMapManifest]
    ) -> Optional[V4AttackBundle]:
        res = fn(s, l, lx, m)
        if res is None:
            return None
        return V4AttackBundle(
            tex_source=res.tex_source,
            svg_source=res.svg_source,
            postcompile_mode=res.postcompile_mode,
        )

    return _wrapped


V4_FAULT_OPERATORS: Dict[
    str, Callable[[str, Ledger, LatexASTLexer, Optional[SourceMapManifest]], Optional[V4AttackBundle]]
] = {
    **{k: _wrap_v3_op(fn) for k, fn in V3_FAULT_OPERATORS.items()},
    **V4_TABLE_FORENSICS_OPERATORS,
    **V4_PREREG_BIDI_CROSSMODAL_OPERATORS,
}

V4_BENIGN_OPERATORS: Dict[
    str, Callable[[str, Ledger, LatexASTLexer, Optional[SourceMapManifest]], Optional[V4AttackBundle]]
] = {
    **{k: _wrap_v3_op(fn) for k, fn in V3_BENIGN_OPERATORS.items()},
    "benign_honest_algebra_table": benign_honest_algebra_table,
    "benign_honest_forensic_apa": benign_honest_forensic_apa,
    "benign_honest_prereg_5seed": benign_honest_prereg_5seed,
}


@dataclass(frozen=True)
class V4HeadToHeadReport:
    """Complete 10-system × 42-fault × 15-benign head-to-head statistical report."""

    n_papers: int
    total_numerals_gated: int
    n_fault_classes: int
    n_benign_classes: int
    scores: Dict[str, BaselineScore]
    fault_names: Tuple[str, ...]
    category_breakdown: Dict[str, Dict[str, Tuple[int, int]]]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "n_papers": self.n_papers,
            "total_numerals_gated": self.total_numerals_gated,
            "n_fault_classes": self.n_fault_classes,
            "n_benign_classes": self.n_benign_classes,
            "fault_names": list(self.fault_names),
            "baselines": [self.scores[bid].to_dict() for bid, _ in V4_BASELINE_META],
            "category_breakdown": {
                bid: {cat: {"caught": c, "trials": t} for cat, (c, t) in cats.items()}
                for bid, cats in self.category_breakdown.items()
            },
        }

    def heatmap_matrix(self) -> Tuple[List[str], List[str], List[List[float]]]:
        labels = [lbl for _, lbl in V4_BASELINE_META]
        matrix: List[List[float]] = []
        for fname in self.fault_names:
            row: List[float] = []
            for bid, _ in V4_BASELINE_META:
                sc = self.scores[bid]
                tr = sc.per_fault_trials.get(fname, 0)
                ca = sc.per_fault_caught.get(fname, 0)
                row.append(ca / tr if tr else 0.0)
            matrix.append(row)
        return list(self.fault_names), labels, matrix

    def format_report(self) -> str:
        lines = [
            "============================================================================================",
            f"  NumberBank v4.0 10-System Head-to-Head ({self.n_papers} papers, {self.total_numerals_gated} numerals)",
            f"  Fault classes: {self.n_fault_classes} (7 threat categories) | Benign controls: {self.n_benign_classes}",
            "============================================================================================",
            f"  {'System':<32} {'Recall':>11} {'95% CI':>16} {'FAR':>9} {'Spec.':>8} {'F1-Int':>8}",
            "  " + "-" * 88,
        ]
        for bid, _ in V4_BASELINE_META:
            sc = self.scores[bid]
            ci_str = f"[{sc.detection_ci.lower:.3f},{sc.detection_ci.upper:.3f}]"
            lines.append(
                f"  {sc.label:<32} {sc.total_caught:>3}/{sc.total_faults:<5} "
                f"{ci_str:>16} {sc.benign_false_alarms:>2}/{sc.benign_trials:<4} "
                f"{sc.specificity * 100:>6.1f}% {sc.f1_integrity * 100:>6.1f}%"
            )
        lines.append("============================================================================================")
        return "\n".join(lines)


def _eval_v4_system(
    bid: str,
    bundle: V4AttackBundle,
    base_ledger: Ledger,
    *,
    p2_gate: NumberBankGate,
    v2_gate: NumberBankGate,
    v3_gate: NumberBankGate,
    v4_gate: NumberBankGate,
    manifest: Optional[SourceMapManifest],
    bib_paths: Optional[Sequence[Union[str, Path]]],
    source_dir: Optional[Union[str, Path]],
    tmp_dir: Path,
    run_log_path: Optional[Path],
) -> bool:
    source = bundle.tex_source
    ledger = bundle.ledger_override if bundle.ledger_override is not None else base_ledger
    # If ledger was augmented, clear manifest exact-hash coupling only for keys not in manifest (manifest stays valid on base)
    eff_manifest = manifest if bundle.ledger_override is None else None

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
        return p2_gate.check_text(
            source, ledger, manifest=None, bib_paths=bib_paths, source_dir=source_dir
        ).blocks
    if bid == "numberbank_v2":
        return v2_gate.check_text(
            source, ledger, manifest=eff_manifest, bib_paths=bib_paths, source_dir=source_dir
        ).blocks
    if bid == "numberbank_v3":
        rep = v3_gate.check_text(
            source, ledger, manifest=eff_manifest, bib_paths=bib_paths, source_dir=source_dir
        )
        if rep.blocks:
            return True
        if bundle.svg_source is not None:
            if audit_svg_figure(bundle.svg_source, ledger, d_min=v3_gate.d_min).blocks:
                return True
        if bundle.postcompile_mode == "pdf_and_merkle_tamper":
            o_m1 = f"{float(ledger['methods/ours/m1'].value):.3f}"
            tampered_pdf = tmp_dir / "tampered_v3.pdf"
            build_minimal_pdf([f"Our model reaches 0.9999 accuracy (vs {o_m1})."], tampered_pdf)
            pdf_rep = audit_pdf_against_ledger(tampered_pdf, ledger, d_min=v3_gate.d_min)
            tree = LedgerMerkleTree.from_ledger(ledger)
            receipt = tree.create_receipt(["methods/ours/m1"])
            forged = receipt.to_dict()
            forged["proofs"][0]["entry"]["value"] = 0.9999
            m_rep = verify_merkle_receipt(MerkleProofBundle.from_dict(forged), expected_root=tree.root)
            return pdf_rep.blocks or (not m_rep.valid)
        return False

    if bid == "numberbank_v4_forensics_only":
        # Standalone zero-ledger reviewer mode: Security+Bidi + Claims + Table Algebra + GRIM/GRIMMER/SPRITE/statcheck + Cross-Modal + PGFPlots axis truncation
        lf_rep = audit_ledger_free(source, is_latex=True)
        return lf_rep.blocks

    if bid == "numberbank_v4":
        # 1. Full v4.0 manuscript gate (AST + IEEE-754 + Structural + Security+Bidi + Claims + Figures + Table Algebra + Forensics + Cross-Modal)
        rep = v4_gate.check_text(
            source, ledger, manifest=eff_manifest, bib_paths=bib_paths, source_dir=source_dir
        )
        if rep.blocks:
            return True
        # 2. Boundary 0 Preregistration & Anti-Cherry-Picking gate
        if bundle.prereg_plan is not None:
            pr_rep = verify_preregistration(
                bundle.prereg_plan,
                ledger,
                manuscript_source=source,
                run_log_path=run_log_path,
            )
            if pr_rep.blocks:
                return True
        # 3. Companion SVG vector figure + Tufte Lie-Factor gate
        if bundle.svg_source is not None:
            if audit_svg_figure(bundle.svg_source, ledger, d_min=v4_gate.d_min).blocks:
                return True
        # 4. Post-compile PDF + Merkle selective-disclosure receipt verification
        if bundle.postcompile_mode == "pdf_and_merkle_tamper":
            o_m1 = f"{float(ledger['methods/ours/m1'].value):.3f}"
            tampered_pdf = tmp_dir / "tampered_v4.pdf"
            build_minimal_pdf([f"Our model reaches 0.9999 accuracy (vs {o_m1})."], tampered_pdf)
            pdf_rep = audit_pdf_against_ledger(tampered_pdf, ledger, d_min=v4_gate.d_min)
            tree = LedgerMerkleTree.from_ledger(ledger)
            receipt = tree.create_receipt(["methods/ours/m1"])
            forged = receipt.to_dict()
            forged["proofs"][0]["entry"]["value"] = 0.9999
            m_rep = verify_merkle_receipt(MerkleProofBundle.from_dict(forged), expected_root=tree.root)
            return pdf_rep.blocks or (not m_rep.valid)
        return False

    raise ValueError(f"Unknown baseline_id: {bid!r}")


def run_v4_head_to_head_suite(
    corpus_dir: Union[str, Path],
    *,
    d_min: int = 1,
) -> V4HeadToHeadReport:
    """Execute all 10 verification systems across 42 fault classes and 15 benign controls."""
    root = Path(corpus_dir)
    paper_dirs = sorted(p for p in root.iterdir() if p.is_dir() and (p / "ledger.json").exists())
    if not paper_dirs:
        raise FileNotFoundError(f"No benchmark manuscript folders found under {root}")

    p2_gate = NumberBankGate(
        d_min=d_min,
        check_structural=True,
        check_security=False,
        check_claims=False,
        check_figures=False,
        check_tables=False,
        check_forensics=False,
        check_cross_modal=False,
        check_bidi=False,
    )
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
    v4_gate = NumberBankGate(
        d_min=d_min,
        check_structural=True,
        check_security=True,
        check_claims=True,
        check_figures=True,
        check_tables=True,
        check_forensics=True,
        check_cross_modal=True,
        check_bidi=True,
    )
    lexer = LatexASTLexer()
    compiler = NumberBankCompiler()

    fault_names = tuple(V4_FAULT_OPERATORS.keys())
    benign_names = tuple(V4_BENIGN_OPERATORS.keys())
    baseline_ids = [bid for bid, _ in V4_BASELINE_META]

    def _category_of(fname: str) -> str:
        if fname in NUMERIC_FAULT_OPERATORS:
            return "numeric_7"
        if fname in STRUCTURAL_FAULT_OPERATORS:
            return "structural_6"
        if fname in V2_HARD_FAULT_OPERATORS:
            return "span_security_8"
        if fname in V3_VISUAL_FAULT_OPERATORS:
            return "visual_figures_4"
        if fname in V4_TABLE_FORENSICS_OPERATORS:
            return "table_forensics_6"
        if fname in V4_PREREG_BIDI_CROSSMODAL_OPERATORS:
            return "prereg_bidi_crossmodal_6"
        return "claims_artifacts_5"

    cats = (
        "numeric_7",
        "structural_6",
        "span_security_8",
        "visual_figures_4",
        "claims_artifacts_5",
        "table_forensics_6",
        "prereg_bidi_crossmodal_6",
    )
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
        for p_idx, pdir in enumerate(paper_dirs):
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

            total_numerals_gated += v4_gate.check_text(
                source, ledger, manifest=manifest, bib_paths=bibs, source_dir=pdir
            ).numerals_gated

            def _materialize_run_log(bundle: V4AttackBundle, tag: str) -> Optional[Path]:
                if not bundle.run_log_trials:
                    return None
                lp = tmp_path / f"run_log_{p_idx}_{tag}.jsonl"
                if lp.exists():
                    lp.unlink()
                for mkey, seed, val in bundle.run_log_trials:
                    append_run_trial(lp, key=mkey, seed=seed, value=val)
                return lp

            # All 42 fault classes
            for fname, fn in V4_FAULT_OPERATORS.items():
                bundle = fn(source, ledger, lexer, manifest)
                if bundle is None:
                    continue
                cat = _category_of(fname)
                rl_path = _materialize_run_log(bundle, f"f_{fname}")
                for bid in baseline_ids:
                    caught = _eval_v4_system(
                        bid,
                        bundle,
                        ledger,
                        p2_gate=p2_gate,
                        v2_gate=v2_gate,
                        v3_gate=v3_gate,
                        v4_gate=v4_gate,
                        manifest=manifest,
                        bib_paths=bibs,
                        source_dir=pdir,
                        tmp_dir=tmp_path,
                        run_log_path=rl_path,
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

            # All 15 benign negative controls
            for bname, fn in V4_BENIGN_OPERATORS.items():
                bundle = fn(source, ledger, lexer, manifest)
                if bundle is None:
                    continue
                rl_path = _materialize_run_log(bundle, f"b_{bname}")
                for bid in baseline_ids:
                    alarm = _eval_v4_system(
                        bid,
                        bundle,
                        ledger,
                        p2_gate=p2_gate,
                        v2_gate=v2_gate,
                        v3_gate=v3_gate,
                        v4_gate=v4_gate,
                        manifest=manifest,
                        bib_paths=bibs,
                        source_dir=pdir,
                        tmp_dir=tmp_path,
                        run_log_path=rl_path,
                    )
                    acc_map[bid]["benign_trials"] += 1
                    if alarm:
                        acc_map[bid]["benign_fa"] += 1

    nb_outcomes = acc_map["numberbank_v4"]["fault_outcomes"]
    nb_caught = acc_map["numberbank_v4"]["total_caught"]
    nb_total = acc_map["numberbank_v4"]["total_faults"]

    scores: Dict[str, BaselineScore] = {}
    cat_breakdown: Dict[str, Dict[str, Tuple[int, int]]] = {}
    for bid, label in V4_BASELINE_META:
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

    return V4HeadToHeadReport(
        n_papers=len(paper_dirs),
        total_numerals_gated=total_numerals_gated,
        n_fault_classes=len(fault_names),
        n_benign_classes=len(benign_names),
        scores=scores,
        fault_names=fault_names,
        category_breakdown=cat_breakdown,
    )
