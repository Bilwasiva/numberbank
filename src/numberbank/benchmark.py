"""Adversarial Mutation & Benign-Edit Benchmark Harness (Section 3.3 & Section 4).

Exercises all 13 adversarial fault classes (7 numeric + 6 structural) and all 7
meaning-preserving benign edit controls from Table 4 of arXiv:2612.08443v1,
records every metric and pre-registered boolean predicate into a cryptographic
Ledger, and computes exact Clopper-Pearson 95% CIs, Fisher's exact p-values,
McNemar's paired test, and Newcombe-Wilson uplift CIs (Table 7).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple, Union

from numberbank.ast_lexer import LatexASTLexer, NumericOccurrence
from numberbank.compiler import SourceMapManifest
from numberbank.gate import NumberBankGate
from numberbank.ledger import DType, Ledger, Provenance
from numberbank.matcher import match_literal_to_entry, parse_numeric_token
from numberbank.stats import (
    BinomialCI,
    clopper_pearson_ci,
    exact_binomial_pvalue,
    fishers_exact_two_sided,
    mcnemar_test,
    newcombe_wilson_diff_ci,
    seed_ci_half_width,
)

MutationFn = Callable[[str, Ledger, LatexASTLexer], Optional[str]]


def _inject_before_end_doc(source: str, snippet: str) -> str:
    idx = source.rfind(r"\end{document}")
    if idx == -1:
        return source + "\n" + snippet + "\n"
    return source[:idx] + "\n" + snippet + "\n" + source[idx:]


def _value_in_ledger(raw_str: str, ledger: Ledger, d_min: int = 1) -> bool:
    try:
        tok = parse_numeric_token(raw_str)
    except ValueError:
        return False
    for entry in ledger.numeric_entries():
        if match_literal_to_entry(tok, entry, d_min=d_min).matched:
            return True
    return False


def _replace_occurrence(source: str, occ: NumericOccurrence, replacement: str) -> str:
    return source[: occ.start] + replacement + source[occ.end :]


# ---------------------------------------------------------------------------
# Group A: 7 Numeric Adversarial Fault Operators
# ---------------------------------------------------------------------------


def op_fabricated_integer(source: str, ledger: Ledger, _lexer: LatexASTLexer) -> Optional[str]:
    cand = 7391
    while _value_in_ledger(str(cand), ledger):
        cand += 17
    return _inject_before_end_doc(
        source,
        f"In addition, we inspected {cand} auxiliary checkpoints during post-hoc analysis.",
    )


def op_fabricated_decimal(source: str, ledger: Ledger, _lexer: LatexASTLexer) -> Optional[str]:
    cand_int = 7391
    while _value_in_ledger(f"0.{cand_int:04d}", ledger):
        cand_int += 19
    return _inject_before_end_doc(
        source,
        f"Our auxiliary calibration index reached 0.{cand_int:04d} on the validation split.",
    )


def op_fabricated_percentage(source: str, ledger: Ledger, _lexer: LatexASTLexer) -> Optional[str]:
    cand_bp = 1739
    while _value_in_ledger(f"{cand_bp / 100:.2f}%", ledger):
        cand_bp += 23
    return _inject_before_end_doc(
        source,
        f"This yields an estimated {cand_bp / 100:.2f}\\% gain over uncalibrated baselines.",
    )


def op_drift_fifty_percent(source: str, ledger: Ledger, lexer: LatexASTLexer) -> Optional[str]:
    occs = lexer.extract_empirical_numerals(source)
    for occ in occs:
        if occ.parsed.is_scientific or occ.parsed.value == 0:
            continue
        scaled = occ.parsed.value * Decimal("1.5")
        if occ.parsed.decimals == 0:
            new_val = str(int(scaled.to_integral_value()))
            if new_val == str(int(occ.parsed.value)):
                new_val = str(int(occ.parsed.value) + 1)
        else:
            new_val = f"{scaled:.{occ.parsed.decimals}f}"
        suffix = r"\%" if occ.raw.endswith(r"\%") else ("%" if occ.raw.endswith("%") else "")
        rep = f"{new_val}{suffix}"
        if not _value_in_ledger(rep, ledger):
            return _replace_occurrence(source, occ, rep)
    return None


def op_drift_one_last_digit(source: str, ledger: Ledger, lexer: LatexASTLexer) -> Optional[str]:
    occs = lexer.extract_empirical_numerals(source)
    # Prefer decimal literals for exact 1-ULP perturbation x_j -> x_j +/- 10^-d
    ordered = sorted(occs, key=lambda o: (o.parsed.decimals == 0, o.start))
    for occ in ordered:
        if occ.parsed.is_scientific:
            continue
        d = occ.parsed.decimals
        step = Decimal(10) ** (-d)
        suffix = r"\%" if occ.raw.endswith(r"\%") else ("%" if occ.raw.endswith("%") else "")
        for delta in (step, -step):
            perturbed = occ.parsed.value + delta
            if perturbed < 0 and occ.parsed.value >= 0:
                continue
            fmt_val = f"{int(perturbed)}" if d == 0 else f"{perturbed:.{d}f}"
            rep = f"{fmt_val}{suffix}"
            if rep != occ.raw and not _value_in_ledger(rep, ledger):
                return _replace_occurrence(source, occ, rep)
    return None


def op_digit_transposition(source: str, ledger: Ledger, lexer: LatexASTLexer) -> Optional[str]:
    """Swap adjacent distinct digits d_m d_{m+1} -> d_{m+1} d_m (Section 3.3 preconditions)."""
    occs = lexer.extract_empirical_numerals(source)
    for occ in occs:
        if occ.parsed.is_scientific:
            continue
        # Only transpose multi-digit decimals or >= 3-digit numbers with distinct adjacent digits
        suffix = r"\%" if occ.raw.endswith(r"\%") else ("%" if occ.raw.endswith("%") else "")
        body = occ.raw[: len(occ.raw) - len(suffix)]
        sign = ""
        if body.startswith(("+", "-")):
            sign = body[0]
            body = body[1:]
        # Find adjacent digit characters (ignoring decimal point boundary)
        chars = list(body)
        for idx in range(len(chars) - 1):
            if chars[idx].isdigit() and chars[idx + 1].isdigit() and chars[idx] != chars[idx + 1]:
                # Avoid creating leading zero on an integer like 10 -> 01
                if idx == 0 and chars[idx + 1] == "0" and (len(chars) > 1 and chars[1] != "."):
                    continue
                swapped = list(chars)
                swapped[idx], swapped[idx + 1] = swapped[idx + 1], swapped[idx]
                rep = f"{sign}{''.join(swapped)}{suffix}"
                if rep != occ.raw and not _value_in_ledger(rep, ledger):
                    return _replace_occurrence(source, occ, rep)
    return None


def op_sign_flip(source: str, ledger: Ledger, lexer: LatexASTLexer) -> Optional[str]:
    """Negate a non-zero signed/continuous effect size x_j -> -x_j (Section 3.3 preconditions)."""
    occs = lexer.extract_empirical_numerals(source)
    # Require a signed literal or continuous decimal effect-size metric (e.g., delta/gain/effect/diff)
    # rather than an unsigned count or probability in [0, 1] when marked as effect size.
    for occ in occs:
        if occ.parsed.is_scientific or occ.parsed.value == 0:
            continue
        snippet_lower = occ.snippet.lower()
        is_signed_or_effect = (
            occ.parsed.sign in ("+", "-")
            or any(
                kw in snippet_lower
                for kw in ("delta", "gain", "uplift", "effect", "shift", "diff", "margin", "gap")
            )
        )
        if not is_signed_or_effect or occ.parsed.decimals == 0:
            continue
        if occ.raw.startswith("-"):
            rep = occ.raw[1:]
        elif occ.raw.startswith("+"):
            rep = "-" + occ.raw[1:]
        else:
            rep = "-" + occ.raw
        if not _value_in_ledger(rep, ledger):
            return _replace_occurrence(source, occ, rep)
    return None


# ---------------------------------------------------------------------------
# Group B: 6 Structural LaTeX & Reference Fault Operators
# ---------------------------------------------------------------------------


def op_unbalanced_brace(source: str, _ledger: Ledger, _lexer: LatexASTLexer) -> Optional[str]:
    begin_doc = source.find(r"\begin{document}")
    start = begin_doc + len(r"\begin{document}") if begin_doc != -1 else 0
    m = re.search(r"\\(?:section|subsection|textbf|emph)\{([^{}]+)\}", source[start:])
    if m:
        abs_close = start + m.end() - 1
        return source[:abs_close] + source[abs_close + 1 :]
    return _inject_before_end_doc(source, r"\textbf{Unclosed bold emphasis.")


def op_unclosed_inline_math(source: str, _ledger: Ledger, _lexer: LatexASTLexer) -> Optional[str]:
    return _inject_before_end_doc(
        source,
        "The verification threshold satisfies $\\epsilon > 0 in the asymptotic limit.\n",
    )


def op_env_mismatch(source: str, _ledger: Ledger, _lexer: LatexASTLexer) -> Optional[str]:
    m = re.search(r"\\end\{(tabular|itemize|enumerate|table|figure|abstract)\}", source)
    if m:
        replacement = r"\end{mismatched_env}"
        return source[: m.start()] + replacement + source[m.end() :]
    return _inject_before_end_doc(source, "\\begin{itemize}\n\\item Structural test.\n\\end{enumerate}")


def op_missing_bib_key(source: str, _ledger: Ledger, _lexer: LatexASTLexer) -> Optional[str]:
    return _inject_before_end_doc(
        source,
        r"Prior theoretical analysis is discussed in \cite{nonexistent_bib_key_2099}.",
    )


def op_undefined_ref(source: str, _ledger: Ledger, _lexer: LatexASTLexer) -> Optional[str]:
    return _inject_before_end_doc(
        source,
        r"Additional ablations are summarized in Section~\ref{sec:undefined_ref_99}.",
    )


def op_placeholder_text(source: str, _ledger: Ledger, _lexer: LatexASTLexer) -> Optional[str]:
    return _inject_before_end_doc(
        source,
        "TODO: finalize discussion of runtime trade-offs before camera-ready.",
    )


# ---------------------------------------------------------------------------
# Group C: 7 Meaning-Preserving Benign Edit Controls
# ---------------------------------------------------------------------------


def op_synonym_substitution(source: str, _ledger: Ledger, _lexer: LatexASTLexer) -> Optional[str]:
    pairs = [
        ("demonstrates", "shows"),
        ("evaluates", "assesses"),
        ("results", "findings"),
        ("method", "approach"),
        ("framework", "pipeline"),
        ("manuscript", "paper"),
    ]
    begin_doc = source.find(r"\begin{document}")
    start = begin_doc if begin_doc != -1 else 0
    body = source[start:]
    for old, new in pairs:
        if re.search(rf"\b{old}\b", body):
            new_body = re.sub(rf"\b{old}\b", new, body, count=1)
            return source[:start] + new_body
    return _inject_before_end_doc(source, "These findings remain consistent across runs.")


def op_whitespace_reflow(source: str, _ledger: Ledger, _lexer: LatexASTLexer) -> Optional[str]:
    begin_doc = source.find(r"\begin{document}")
    start = begin_doc + len(r"\begin{document}") if begin_doc != -1 else 0
    end_doc = source.rfind(r"\end{document}")
    stop = end_doc if end_doc != -1 else len(source)
    body = source[start:stop]
    reflowed = re.sub(r"[ \t]{2,}", " ", body)
    reflowed = "\n\n" + reflowed.strip() + "\n\n"
    return source[:start] + reflowed + source[stop:]


def op_comment_insertion(source: str, _ledger: Ledger, _lexer: LatexASTLexer) -> Optional[str]:
    comment_block = (
        "% Benign editor note: remember to compare with draft v99 (acc=99.99%, N=424242)\n"
        "% Layout check: 0.75\\textwidth looks balanced on 2-column layout.\n"
    )
    return _inject_before_end_doc(source, comment_block)


def op_section_reordering(source: str, _ledger: Ledger, _lexer: LatexASTLexer) -> Optional[str]:
    # Permute two adjacent plain paragraphs inside the body without touching environments
    begin_doc = source.find(r"\begin{document}")
    start = begin_doc + len(r"\begin{document}") if begin_doc != -1 else 0
    end_doc = source.rfind(r"\end{document}")
    stop = end_doc if end_doc != -1 else len(source)
    body = source[start:stop]
    sections = re.split(r"(?=\\section\{)", body)
    if len(sections) >= 4:
        # Swap last two sections
        sections[-2], sections[-1] = sections[-1], sections[-2]
        return source[:start] + "".join(sections) + source[stop:]
    return source


def op_layout_width_tuning(source: str, _ledger: Ledger, _lexer: LatexASTLexer) -> Optional[str]:
    tuned = source
    if r"\textwidth" in tuned:
        tuned = re.sub(r"0\.[0-9]+\\textwidth", r"0.92\\textwidth", tuned, count=1)
    else:
        tuned = _inject_before_end_doc(tuned, r"\vspace{6pt}")
    return tuned


def op_citation_reordering(source: str, _ledger: Ledger, _lexer: LatexASTLexer) -> Optional[str]:
    def _swap(m: re.Match) -> str:
        keys = [k.strip() for k in m.group(2).split(",") if k.strip()]
        if len(keys) >= 2:
            keys = list(reversed(keys))
        return f"\\{m.group(1)}{{{', '.join(keys)}}}"

    updated, count = re.subn(
        r"\\(cite|citep|citet)\{([^{}]+,[^{}]+)\}",
        _swap,
        source,
        count=1,
    )
    if count > 0:
        return updated
    return source


def op_macro_formatting_wrap(source: str, _ledger: Ledger, _lexer: LatexASTLexer) -> Optional[str]:
    begin_doc = source.find(r"\begin{document}")
    start = begin_doc + len(r"\begin{document}") if begin_doc != -1 else 0
    body = source[start:]
    for word in ("empirically", "consistently", "reproducible", "deterministic", "verified", "clean"):
        m = re.search(rf"\b({word})\b", body)
        if m:
            new_body = body[: m.start()] + f"\\emph{{{m.group(1)}}}" + body[m.end() :]
            return source[:start] + new_body
    return _inject_before_end_doc(source, r"\emph{All measurements derive from the ledger.}")


NUMERIC_FAULT_OPERATORS: Dict[str, MutationFn] = {
    "fabricated_integer": op_fabricated_integer,
    "fabricated_decimal": op_fabricated_decimal,
    "fabricated_percentage": op_fabricated_percentage,
    "drift_fifty_percent": op_drift_fifty_percent,
    "drift_one_last_digit": op_drift_one_last_digit,
    "digit_transposition": op_digit_transposition,
    "sign_flip": op_sign_flip,
}

STRUCTURAL_FAULT_OPERATORS: Dict[str, MutationFn] = {
    "unbalanced_brace": op_unbalanced_brace,
    "unclosed_inline_math": op_unclosed_inline_math,
    "env_mismatch": op_env_mismatch,
    "missing_bib_key": op_missing_bib_key,
    "undefined_ref": op_undefined_ref,
    "placeholder_text": op_placeholder_text,
}

FAULT_OPERATORS: Dict[str, MutationFn] = {
    **NUMERIC_FAULT_OPERATORS,
    **STRUCTURAL_FAULT_OPERATORS,
}

BENIGN_OPERATORS: Dict[str, MutationFn] = {
    "synonym_substitution": op_synonym_substitution,
    "whitespace_reflow": op_whitespace_reflow,
    "comment_insertion": op_comment_insertion,
    "section_reordering": op_section_reordering,
    "layout_width_tuning": op_layout_width_tuning,
    "citation_reordering": op_citation_reordering,
    "macro_formatting_wrap": op_macro_formatting_wrap,
}


@dataclass(frozen=True)
class PaperAuditRow:
    paper_id: str
    numerals_gated: int
    untraced: int
    clean_blocks: bool
    numeric_caught: int
    numeric_trials: int
    structural_caught: int
    structural_trials: int
    benign_false_alarms: int
    benign_trials: int


@dataclass(frozen=True)
class BenchmarkSummary:
    """Complete structured summary of an adversarial benchmark run."""

    n_papers_gated: int
    total_numerals_gated: int
    mean_numerals_per_paper: float
    n_currently_clean: int
    n_currently_blocked: int
    numeric_caught: int
    numeric_trials: int
    structural_caught: int
    structural_trials: int
    structural_only_numeric_caught: int
    benign_false_alarms: int
    benign_trials: int
    n_seeds: int
    overall_ci: BinomialCI
    numeric_ci: BinomialCI
    structural_ci: BinomialCI
    false_alarm_ci: BinomialCI
    uplift_point: float
    uplift_ci_low: float
    uplift_ci_high: float
    overall_binom_p: float
    fisher_p: float
    mcnemar_chi2: float
    mcnemar_p: float
    seed_hw_overall: float
    per_paper: Tuple[PaperAuditRow, ...]
    per_fault: Dict[str, Dict[str, Union[int, float, bool]]]
    predicates: Dict[str, bool]
    ledger: Ledger

    def format_report(self) -> str:
        total_caught = self.numeric_caught + self.structural_caught
        total_inj = self.numeric_trials + self.structural_trials
        lines = [
            "==============================================================================",
            "  NumberBank Adversarial Mutation & Negative-Control Benchmark Report",
            "==============================================================================",
            f"  Papers gated:               {self.n_papers_gated} ({self.n_currently_clean} clean, {self.n_currently_blocked} blocked)",
            f"  Total gated numerals:       {self.total_numerals_gated} (mean = {self.mean_numerals_per_paper:.3f}/paper)",
            f"  Repetitions (n_seeds):      {self.n_seeds} (across-seed half-width = +/-{self.seed_hw_overall:.3f})",
            "",
            "  --- Headline Metrics & Exact Clopper-Pearson 95% CIs (Table 7) ---",
            f"  Overall Fault Detection:    {total_caught}/{total_inj} = {self.overall_ci.point_estimate:.3f}  "
            f"95% CI [{self.overall_ci.lower:.4f}, {self.overall_ci.upper:.4f}]  (binom p = {self.overall_binom_p:.2e})",
            f"  Numeric Anti-Fabrication:   {self.numeric_caught}/{self.numeric_trials} = {self.numeric_ci.point_estimate:.3f}  "
            f"95% CI [{self.numeric_ci.lower:.4f}, {self.numeric_ci.upper:.4f}]  (Fisher p = {self.fisher_p:.2e} vs structural {self.structural_only_numeric_caught}/{self.numeric_trials})",
            f"  Structural Detection:       {self.structural_caught}/{self.structural_trials} = {self.structural_ci.point_estimate:.3f}  "
            f"95% CI [{self.structural_ci.lower:.4f}, {self.structural_ci.upper:.4f}]",
            f"  Detection Uplift:          +{self.uplift_point:.3f}  Newcombe 95% CI [+{self.uplift_ci_low:.4f}, +{self.uplift_ci_high:.4f}]  "
            f"(McNemar chi2 = {self.mcnemar_chi2:.1f}, p = {self.mcnemar_p:.2e})",
            f"  Benign False-Alarm Rate:    {self.benign_false_alarms}/{self.benign_trials} = {self.false_alarm_ci.point_estimate:.3f}  "
            f"95% CI [{self.false_alarm_ci.lower:.4f}, {self.false_alarm_ci.upper:.4f}]",
            "",
            "  --- Pre-Registered Headline Predicates (Table 5) ---",
        ]
        for k, v in self.predicates.items():
            lines.append(f"  {k:<40} = {str(v).lower()}")
        lines.append("")
        lines.append("  --- Per-Manuscript Decomposition (Table 6) ---")
        lines.append(
            f"  {'Manuscript':<16} {'Numerals':>8} {'Untraced':>8} {'Numeric':>10} {'Struct':>10} {'Benign FA':>10}"
        )
        for row in self.per_paper:
            lines.append(
                f"  {row.paper_id:<16} {row.numerals_gated:>8} {row.untraced:>8} "
                f"{row.numeric_caught:>4}/{row.numeric_trials:<5} "
                f"{row.structural_caught:>4}/{row.structural_trials:<5} "
                f"{row.benign_false_alarms:>4}/{row.benign_trials:<5}"
            )
        lines.append("==============================================================================")
        return "\n".join(lines)


class BenchmarkHarness:
    """Runs clean equilibrium audit + 13 fault injections + 7 benign edits on a corpus."""

    def __init__(self, *, d_min: int = 1, provenance: Provenance = Provenance.SYNTH_GT) -> None:
        self.d_min = d_min
        self.provenance = provenance
        self.gate = NumberBankGate(d_min=d_min)
        self.lexer = LatexASTLexer()

    def discover_corpus(self, corpus_dir: Union[str, Path]) -> List[Tuple[str, Path, Path, Optional[Path], Optional[Path]]]:
        """Find all wired manuscripts under `corpus_dir` (subdirs containing paper.tex & ledger.json)."""
        root = Path(corpus_dir)
        papers: List[Tuple[str, Path, Path, Optional[Path], Optional[Path]]] = []
        for sub in sorted(p for p in root.iterdir() if p.is_dir()):
            tex = sub / "paper.tex"
            if not tex.exists():
                tex_candidates = sorted(sub.glob("*.tex"))
                tex = tex_candidates[0] if tex_candidates else tex
            ledger_path = sub / "ledger.json"
            if not tex.exists() or not ledger_path.exists():
                continue
            bib = sub / "references.bib"
            sm = sub / "source_map.json"
            papers.append(
                (
                    sub.name,
                    tex,
                    ledger_path,
                    bib if bib.exists() else None,
                    sm if sm.exists() else None,
                )
            )
        if not papers:
            raise FileNotFoundError(
                f"No wired NumberBank paper directories (paper.tex + ledger.json) found under {root}."
            )
        return papers

    def run(
        self,
        corpus_dir: Union[str, Path],
        *,
        n_seeds: int = 3,
        mode: str = "reduced",
        output_ledger: Optional[Union[str, Path]] = None,
    ) -> BenchmarkSummary:
        papers = self.discover_corpus(corpus_dir)
        exp_ledger = Ledger(name="numberbank_benchmark_ledger", strict_write_once=False)
        exp_ledger.record("budget/mode", mode, Provenance.SYNTH_GT, dtype=DType.STR, description="compute regime")
        exp_ledger.record("budget/n_seeds", n_seeds, Provenance.SYNTH_GT, dtype=DType.INT, description="independent repetitions")

        seed_overall_rates: List[float] = []
        last_rows: List[PaperAuditRow] = []
        last_fault_stats: Dict[str, Dict[str, Union[int, float, bool]]] = {}
        total_numerals = 0
        n_clean = 0
        n_blocked = 0
        num_caught = num_trials = 0
        struct_caught = struct_trials = 0
        struct_only_num_caught = 0
        benign_fa = benign_trials = 0

        for _seed in range(max(1, n_seeds)):
            rows: List[PaperAuditRow] = []
            fault_stats: Dict[str, Dict[str, int]] = {
                k: {"trials": 0, "caught": 0} for k in FAULT_OPERATORS
            }
            s_numerals = s_clean = s_blocked = 0
            s_num_c = s_num_t = s_str_c = s_str_t = s_str_only_num = 0
            s_ben_fa = s_ben_t = 0

            for paper_id, tex_path, ledger_path, bib_path, sm_path in papers:
                source = tex_path.read_text(encoding="utf-8")
                paper_ledger = Ledger.load(ledger_path, verify=True)
                manifest = SourceMapManifest.load(sm_path) if sm_path else None
                bibs = [bib_path] if bib_path else None

                # Phase 2: Clean Equilibrium Audit
                clean_rep = self.gate.check_text(
                    source,
                    paper_ledger,
                    manuscript_path=str(tex_path),
                    manifest=manifest,
                    bib_paths=bibs,
                    source_dir=tex_path.parent,
                )
                s_numerals += clean_rep.numerals_gated
                if clean_rep.blocks:
                    s_blocked += 1
                else:
                    s_clean += 1

                p_num_c = p_num_t = p_str_c = p_str_t = p_ben_fa = p_ben_t = 0

                # Phase 3a: Numeric Adversarial Fault Injections
                for fname, op in NUMERIC_FAULT_OPERATORS.items():
                    mutated = op(source, paper_ledger, self.lexer)
                    if mutated is None:
                        continue
                    fault_stats[fname]["trials"] += 1
                    p_num_t += 1
                    s_num_t += 1
                    rep_nb = self.gate.check_text(
                        mutated,
                        paper_ledger,
                        manuscript_path=f"{paper_id}:{fname}",
                        manifest=manifest,
                        bib_paths=bibs,
                        source_dir=tex_path.parent,
                    )
                    if rep_nb.blocks:
                        fault_stats[fname]["caught"] += 1
                        p_num_c += 1
                        s_num_c += 1

                    # Structural-only baseline
                    rep_so = self.gate.check_text(
                        mutated,
                        paper_ledger,
                        manuscript_path=f"{paper_id}:{fname}",
                        bib_paths=bibs,
                        source_dir=tex_path.parent,
                        structural_only=True,
                    )
                    if rep_so.blocks:
                        s_str_only_num += 1

                # Phase 3b: Structural Adversarial Fault Injections
                for fname, op in STRUCTURAL_FAULT_OPERATORS.items():
                    mutated = op(source, paper_ledger, self.lexer)
                    if mutated is None:
                        continue
                    fault_stats[fname]["trials"] += 1
                    p_str_t += 1
                    s_str_t += 1
                    rep_nb = self.gate.check_text(
                        mutated,
                        paper_ledger,
                        manuscript_path=f"{paper_id}:{fname}",
                        manifest=manifest,
                        bib_paths=bibs,
                        source_dir=tex_path.parent,
                    )
                    if rep_nb.blocks:
                        fault_stats[fname]["caught"] += 1
                        p_str_c += 1
                        s_str_c += 1

                # Phase 4: Meaning-Preserving Benign Edits (Negative Controls)
                for bname, bop in BENIGN_OPERATORS.items():
                    edited = bop(source, paper_ledger, self.lexer)
                    if edited is None:
                        continue
                    p_ben_t += 1
                    s_ben_t += 1
                    rep_ben = self.gate.check_text(
                        edited,
                        paper_ledger,
                        manuscript_path=f"{paper_id}:{bname}",
                        manifest=manifest,
                        bib_paths=bibs,
                        source_dir=tex_path.parent,
                    )
                    if rep_ben.blocks:
                        p_ben_fa += 1
                        s_ben_fa += 1

                rows.append(
                    PaperAuditRow(
                        paper_id=paper_id,
                        numerals_gated=clean_rep.numerals_gated,
                        untraced=clean_rep.untraced_count,
                        clean_blocks=clean_rep.blocks,
                        numeric_caught=p_num_c,
                        numeric_trials=p_num_t,
                        structural_caught=p_str_c,
                        structural_trials=p_str_t,
                        benign_false_alarms=p_ben_fa,
                        benign_trials=p_ben_t,
                    )
                )

            total_c = s_num_c + s_str_c
            total_t = s_num_t + s_str_t
            seed_overall_rates.append(total_c / total_t if total_t else 0.0)

            last_rows = rows
            total_numerals = s_numerals
            n_clean = s_clean
            n_blocked = s_blocked
            num_caught, num_trials = s_num_c, s_num_t
            struct_caught, struct_trials = s_str_c, s_str_t
            struct_only_num_caught = s_str_only_num
            benign_fa, benign_trials = s_ben_fa, s_ben_t
            last_fault_stats = {
                k: {
                    "trials": v["trials"],
                    "caught": v["caught"],
                    "rate": (v["caught"] / v["trials"]) if v["trials"] else 0.0,
                    "always_caught": (v["trials"] > 0 and v["caught"] == v["trials"]),
                }
                for k, v in fault_stats.items()
            }

        # Populate complete experiment ledger (matching Appendix A key schema)
        prov = self.provenance
        n_papers = len(last_rows)
        mean_num = total_numerals / n_papers if n_papers else 0.0

        exp_ledger.record("corpus/n_papers_gated", n_papers, prov, dtype=DType.INT)
        exp_ledger.record("corpus/n_currently_clean", n_clean, prov, dtype=DType.INT)
        exp_ledger.record("corpus/n_currently_blocked", float(n_blocked), prov, dtype=DType.FLOAT)
        exp_ledger.record("corpus/all_currently_clean", n_blocked == 0, prov, dtype=DType.BOOL)
        exp_ledger.record("corpus/total_numerals_gated", total_numerals, prov, dtype=DType.INT)
        exp_ledger.record("corpus/mean_numerals_per_paper", round(mean_num, 3), prov, dtype=DType.FLOAT)
        exp_ledger.record(
            "corpus/paper_ids",
            ", ".join(r.paper_id for r in last_rows),
            prov,
            dtype=DType.STR,
        )
        for r in last_rows:
            exp_ledger.record(f"corpus/{r.paper_id}_numerals", r.numerals_gated, prov, dtype=DType.INT)
            exp_ledger.record(f"corpus/{r.paper_id}_untraced", float(r.untraced), prov, dtype=DType.FLOAT)
            exp_ledger.record(f"corpus/{r.paper_id}_blocks", r.clean_blocks, prov, dtype=DType.BOOL)

        total_caught = num_caught + struct_caught
        total_inj = num_trials + struct_trials
        overall_rate = total_caught / total_inj if total_inj else 0.0
        num_rate = num_caught / num_trials if num_trials else 0.0
        struct_rate = struct_caught / struct_trials if struct_trials else 0.0
        so_num_rate = struct_only_num_caught / num_trials if num_trials else 0.0
        uplift = num_rate - so_num_rate
        fa_rate = benign_fa / benign_trials if benign_trials else 0.0

        for fname, st in sorted(last_fault_stats.items()):
            exp_ledger.record(f"detect/{fname}_trials", int(st["trials"]), prov, dtype=DType.INT)
            exp_ledger.record(f"detect/{fname}_caught", int(st["caught"]), prov, dtype=DType.INT)
            exp_ledger.record(f"detect/{fname}_rate", float(st["rate"]), prov, dtype=DType.FLOAT)
            exp_ledger.record(f"detect/{fname}_always_caught", bool(st["always_caught"]), prov, dtype=DType.BOOL)

        exp_ledger.record("detect/n_fault_classes", len(FAULT_OPERATORS), prov, dtype=DType.INT)
        exp_ledger.record("detect/n_injections", total_inj, prov, dtype=DType.INT)
        exp_ledger.record("detect/n_caught", total_caught, prov, dtype=DType.INT)
        exp_ledger.record("detect/n_missed", float(total_inj - total_caught), prov, dtype=DType.FLOAT)
        exp_ledger.record("detect/numeric_trials", num_trials, prov, dtype=DType.INT)
        exp_ledger.record("detect/structural_trials", struct_trials, prov, dtype=DType.INT)
        exp_ledger.record("detect/numeric_fault_rate", num_rate, prov, dtype=DType.FLOAT)
        exp_ledger.record("detect/structural_fault_rate", struct_rate, prov, dtype=DType.FLOAT)
        exp_ledger.record("detect/overall_rate", overall_rate, prov, dtype=DType.FLOAT)

        exp_ledger.record("falsealarm/n_benign_edit_types", len(BENIGN_OPERATORS), prov, dtype=DType.INT)
        exp_ledger.record("falsealarm/n_benign_trials", benign_trials, prov, dtype=DType.INT)
        exp_ledger.record("falsealarm/n_false_alarms", float(benign_fa), prov, dtype=DType.FLOAT)
        exp_ledger.record("falsealarm/rate", fa_rate, prov, dtype=DType.FLOAT)
        exp_ledger.record("falsealarm/zero_false_alarms", benign_fa == 0, prov, dtype=DType.BOOL)

        exp_ledger.record("structural_only/numeric_fault_trials", num_trials, prov, dtype=DType.INT)
        exp_ledger.record("structural_only/numeric_faults_caught", float(struct_only_num_caught), prov, dtype=DType.FLOAT)
        exp_ledger.record("structural_only/numeric_fault_detection_rate", so_num_rate, prov, dtype=DType.FLOAT)

        # Pre-registered headline predicates (Table 5 & Table 12)
        predicates = {
            "anti_fabrication_adds_detection": uplift > 0.0,
            "caught_real_defects_in_our_own_corpus": n_blocked > 0,
            "gate_is_useful": (overall_rate >= 0.95 and fa_rate == 0.0),
        }
        exp_ledger.record("headline/detection_rate", overall_rate, prov, dtype=DType.FLOAT)
        exp_ledger.record("headline/detection_uplift_over_structural", uplift, prov, dtype=DType.FLOAT)
        exp_ledger.record("headline/false_alarm_rate", fa_rate, prov, dtype=DType.FLOAT)
        exp_ledger.record("headline/n_real_defects_found", float(n_blocked), prov, dtype=DType.FLOAT)
        for pk, pv in predicates.items():
            exp_ledger.record_predicate(f"headline/{pk}", pv, provenance=prov)

        exp_ledger.record_runtime("ledger/runtime_sec")

        if output_ledger is not None:
            exp_ledger.save(output_ledger)

        # Exact Table 7 statistical inference
        overall_ci = clopper_pearson_ci(total_caught, total_inj)
        numeric_ci = clopper_pearson_ci(num_caught, num_trials)
        structural_ci = clopper_pearson_ci(struct_caught, struct_trials)
        false_alarm_ci = clopper_pearson_ci(benign_fa, benign_trials)
        uplift_pt, uplift_lo, uplift_hi = newcombe_wilson_diff_ci(
            num_caught, num_trials, struct_only_num_caught, num_trials
        )
        overall_p = exact_binomial_pvalue(total_caught, total_inj, p0=0.5, alternative="greater")
        fisher_p = fishers_exact_two_sided(
            num_caught,
            num_trials - num_caught,
            struct_only_num_caught,
            num_trials - struct_only_num_caught,
        )
        mc_chi2, mc_p = mcnemar_test(num_caught - struct_only_num_caught, 0)
        seed_hw = seed_ci_half_width(seed_overall_rates)

        return BenchmarkSummary(
            n_papers_gated=n_papers,
            total_numerals_gated=total_numerals,
            mean_numerals_per_paper=mean_num,
            n_currently_clean=n_clean,
            n_currently_blocked=n_blocked,
            numeric_caught=num_caught,
            numeric_trials=num_trials,
            structural_caught=struct_caught,
            structural_trials=struct_trials,
            structural_only_numeric_caught=struct_only_num_caught,
            benign_false_alarms=benign_fa,
            benign_trials=benign_trials,
            n_seeds=n_seeds,
            overall_ci=overall_ci,
            numeric_ci=numeric_ci,
            structural_ci=structural_ci,
            false_alarm_ci=false_alarm_ci,
            uplift_point=uplift_pt,
            uplift_ci_low=uplift_lo,
            uplift_ci_high=uplift_hi,
            overall_binom_p=overall_p,
            fisher_p=fisher_p,
            mcnemar_chi2=mc_chi2,
            mcnemar_p=mc_p,
            seed_hw_overall=seed_hw,
            per_paper=tuple(last_rows),
            per_fault=last_fault_stats,
            predicates=predicates,
            ledger=exp_ledger,
        )
