"""Unit tests for LaTeX AST Lexer (Definition 4), Structural Gate, Compiler, and Gate."""

import tempfile
import unittest
from pathlib import Path

from numberbank.ast_lexer import LatexASTLexer
from numberbank.compiler import CompilationError, NumberBankCompiler
from numberbank.gate import NumberBankGate
from numberbank.ledger import DType, Ledger, Provenance
from numberbank.structural import StructuralValidator


SAMPLE_TMPL = r"""\documentclass[11pt]{article}
\usepackage[margin=1in]{geometry}
\begin{document}
\title{Audit Test Paper}
\author{Alice Researcher, 43210}
\date{2026}
\begin{abstract}
% Draft comment with arbitrary numbers: 99.99% and 123456
Our model on CIFAR-10 with ResNet-50 achieves \nb[2]{metrics/acc} accuracy
(\nbpct[2]{metrics/f1} macro-F1, $p = 1.09 \times 10^{-18}$) on \nb{dataset/n} items \cite{pineau2021}.
\end{abstract}

\section{Results}\label{sec:res}
As shown in Table~\ref{tab:res} and Section 1, layout width $0.85\textwidth$ and \vspace{4pt}
are structural. Table cells remain strictly gated.
\begin{table}[htbp]
\centering
\caption{Results.}\label{tab:res}
\begin{tabular}{p{3.2cm}cc}
Model & Acc & F1 \\
\multicolumn{1}{l}{Baseline} & \nb[2]{baseline/acc} & \textcolor{blue}{\nbpct[2]{baseline/f1}} \\
Ours & \nb[2]{metrics/acc} & \textbf{\nbpct[2]{metrics/f1}} \\
\end{tabular}
\end{table}
\begin{thebibliography}{1}
\bibitem{pineau2021} Pineau et al., JMLR 2021.
\end{thebibliography}
\end{document}
"""


class TestASTStructuralCompilerGate(unittest.TestCase):
    def setUp(self) -> None:
        self.ledger = Ledger(name="unit_test")
        self.ledger.record("metrics/acc", 0.8084, Provenance.REAL_DATA, dtype=DType.FLOAT)
        self.ledger.record("metrics/f1", 0.8421, Provenance.REAL_DATA, dtype=DType.PCT)
        self.ledger.record("baseline/acc", 0.7442, Provenance.REAL_DATA, dtype=DType.FLOAT)
        self.ledger.record("baseline/f1", 0.7815, Provenance.REAL_DATA, dtype=DType.PCT)
        self.ledger.record("dataset/n", 10000, Provenance.REAL_DATA, dtype=DType.INT)
        self.ledger.record("stats/p", 1.0913e-18, Provenance.REAL_DATA, dtype=DType.FLOAT)

    def test_context_partitioning_exempts_struct_and_gates_emp(self) -> None:
        compiler = NumberBankCompiler()
        compiled = compiler.compile_text(SAMPLE_TMPL, self.ledger)
        lexer = LatexASTLexer()
        occs = lexer.extract_empirical_numerals(compiled.compiled_source)
        raws = [o.raw for o in occs]

        # Must extract empirical numerals including \textbf{} and \textcolor{blue}{} bodies
        self.assertIn("0.81", raws)
        self.assertIn(r"84.21\%", raws)
        self.assertIn("0.74", raws)
        self.assertIn(r"78.15\%", raws)
        self.assertIn("10000", raws)
        self.assertTrue(any(r"\times 10^{-18}" in r for r in raws))

        # Must exempt comments, preamble, author zip, CIFAR-10, ResNet-50, 0.85\textwidth, 4pt, p{3.2cm}, \multicolumn{1}, Section 1, bibitem 2021
        for forbidden in ("99.99%", "123456", "43210", "2026", "10", "50", "0.85", "4", "3.2", "1", "2021", "11"):
            self.assertNotIn(forbidden, raws)

        gate = NumberBankGate()
        rep = gate.check_text(compiled.compiled_source, self.ledger, manifest=compiled.manifest)
        self.assertTrue(rep.passed, rep.to_dict())
        self.assertEqual(rep.untraced_count, 0)
        self.assertEqual(rep.structural_fault_count, 0)

    def test_pass1_rejects_unknown_key(self) -> None:
        compiler = NumberBankCompiler()
        with self.assertRaises(CompilationError):
            compiler.compile_text(r"\begin{document} \nb{missing/key} \end{document}", self.ledger)

    def test_context_anchored_span_catches_value_collision(self) -> None:
        # Section 6 item 1: 0.74 exists in ledger (baseline/acc), yet substituting 0.74 into
        # the "Ours" bound span must be caught because M_D binds that span to metrics/acc!
        compiler = NumberBankCompiler()
        compiled = compiler.compile_text(SAMPLE_TMPL, self.ledger)
        mutated = compiled.compiled_source.replace("Ours & 0.81", "Ours & 0.74", 1)
        gate = NumberBankGate()
        rep = gate.check_text(mutated, self.ledger, manifest=compiled.manifest)
        self.assertTrue(rep.blocks)
        self.assertEqual(rep.untraced_count, 1)
        self.assertEqual(rep.untraced[0].bound_key, "metrics/acc")

    def test_all_six_structural_faults_detected(self) -> None:
        validator = StructuralValidator()
        base = r"""\begin{document}
\section{Intro}\label{sec:intro}
Ref Section~\ref{sec:intro} and cite \cite{k1}.
\begin{itemize}
\item Clean item with $a = b$.
\end{itemize}
\begin{thebibliography}{1}
\bibitem{k1} Key 1.
\end{thebibliography}
\end{document}"""
        self.assertEqual(validator.validate(base), [])

        cases = [
            ("unbalanced_brace", base.replace(r"\section{Intro}", r"\section{Intro")),
            ("unclosed_inline_math", base.replace(r"$a = b$", r"$a = b")),
            ("env_mismatch", base.replace(r"\end{itemize}", r"\end{enumerate}")),
            ("missing_bib_key", base.replace(r"\cite{k1}", r"\cite{missing_key}")),
            ("undefined_ref", base.replace(r"\ref{sec:intro}", r"\ref{sec:nope}")),
            ("placeholder_text", base.replace("Clean item", "TODO fix item")),
        ]
        for expected_type, broken in cases:
            faults = validator.validate(broken)
            types = {f.fault_type for f in faults}
            self.assertIn(expected_type, types, f"Expected {expected_type}, got {types}")

    def test_overleaf_macros_and_direct_template_gating(self) -> None:
        compiler = NumberBankCompiler()
        macros_tex = compiler.export_overleaf_macros(self.ledger)
        self.assertIn(r"\nb@define{metrics/acc}{0.808}", macros_tex)
        self.assertIn(r"\nb@definepct{metrics/f1}{84.21\%}", macros_tex)

        # Direct Pass 2 check on Overleaf .tex with unexpanded \nb{...} macros
        gate = NumberBankGate()
        rep = gate.check_text(SAMPLE_TMPL, self.ledger)
        self.assertTrue(rep.passed, rep.to_dict())

        # Adding an unknown \nb{fake/key} in Overleaf .tex must be blocked
        bad_ovl = SAMPLE_TMPL.replace(r"\nb[2]{metrics/acc}", r"\nb{fake/key}", 1)
        rep_bad = gate.check_text(bad_ovl, self.ledger)
        self.assertTrue(rep_bad.blocks)
        self.assertIn("fake/key", rep_bad.missing_macro_keys)

    def test_sarif_github_and_badge_outputs(self) -> None:
        compiler = NumberBankCompiler()
        compiled = compiler.compile_text(SAMPLE_TMPL, self.ledger)
        gate = NumberBankGate()
        rep = gate.check_text(compiled.compiled_source, self.ledger, manuscript_path="paper.tex")
        badge = rep.badge()
        self.assertEqual(badge.status, "VERIFIED")
        self.assertEqual(badge.to_dict()["color"], "brightgreen")

        mutated = compiled.compiled_source.replace("0.81 accuracy", "0.80 accuracy", 1)
        rep_fail = gate.check_text(mutated, self.ledger, manuscript_path="paper.tex")
        self.assertIn("::error file=paper.tex", rep_fail.format_github_annotations())
        self.assertIn("BLOCKED", rep_fail.format_markdown_summary())
        sarif = rep_fail.to_sarif()
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["results"]), 1)

        with tempfile.TemporaryDirectory() as tmp:
            bp = badge.save(Path(tmp) / "badge.json")
            self.assertTrue(bp.exists())


if __name__ == "__main__":
    unittest.main()
