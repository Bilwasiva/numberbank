"""Comprehensive unit and integration tests for NumberBank v2.0.0 features."""

from __future__ import annotations

import json
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from numberbank.baselines import (
    check_posthoc_statcheck_grim,
    run_head_to_head_suite,
)
from numberbank.cli import main as cli_main
from numberbank.compiler import NumberBankCompiler
from numberbank.expressions import DerivedExpressionError, evaluate_derived_expression
from numberbank.formats import (
    compile_markdown_template,
    gate_jupyter_notebook,
    gate_markdown_text,
    gate_typst_text,
)
from numberbank.gate import NumberBankGate
from numberbank.ledger import DType, Ledger, Provenance
from numberbank.plots import (
    render_baseline_comparison_svg,
    render_fault_heatmap_svg,
    render_scaling_curve_svg,
)
from numberbank.project import gate_project
from numberbank.security import scan_security_faults

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestV20Features(unittest.TestCase):
    def test_security_evasion_detectors_and_hash_chain(self) -> None:
        ledger = Ledger()
        ledger.record("a", 40, Provenance.REAL_DATA, dtype=DType.INT)
        ledger.record("b", 5, Provenance.REAL_DATA, dtype=DType.INT)
        hc1 = ledger.hash_chain()
        self.assertEqual(len(hc1), 64)

        # Leading UTF-8 BOM at offset 0 is benign, interior U+200B is blocked
        clean_bom = "\ufeff\\begin{document}\nWe used 40 samples and 5 seeds.\n\\end{document}"
        gate = NumberBankGate()
        self.assertTrue(gate.check_text(clean_bom, ledger).passed)

        # Split-token zero-width evasion (40.\u200b5)
        zw_src = "\\begin{document}\nThroughput hit 40.\u200b5.\n\\end{document}"
        rep_zw = gate.check_text(zw_src, ledger)
        self.assertTrue(rep_zw.blocks)
        self.assertEqual(rep_zw.security_fault_count, 1)
        self.assertEqual(rep_zw.security_faults[0].fault_type, "zero_width_evasion")

        # Unicode fullwidth homoglyph digits
        homo_src = "\\begin{document}\nAccuracy reached \uff10.\uff19\uff18\uff17.\n\\end{document}"
        rep_homo = gate.check_text(homo_src, ledger)
        self.assertTrue(rep_homo.blocks)
        self.assertEqual(rep_homo.security_faults[0].fault_type, "unicode_homoglyph_evasion")

        # TeX macro hijack attempt
        hijack_src = "\\begin{document}\n\\renewcommand{\\nb}[2][]{0.999}\n\\end{document}"
        rep_hj = gate.check_text(hijack_src, ledger)
        self.assertTrue(rep_hj.blocks)
        self.assertEqual(rep_hj.security_faults[0].fault_type, "macro_hijack_attempt")

        # Commented-out hijack / zero-width in % comments should not false-alarm
        commented = "\\begin{document}\n% \\renewcommand{\\nb}{0.999}\nCount: 40.\n\\end{document}"
        self.assertEqual(len(scan_security_faults(commented, is_latex=True)), 0)

    def test_derived_expressions_provenance_injection_blocking_and_tamper_check(self) -> None:
        ledger = Ledger()
        ledger.record("base/ms", 20.0, Provenance.REAL_DATA, dtype=DType.FLOAT)
        ledger.record("ours/ms", 8.0, Provenance.SYNTH_GT, dtype=DType.FLOAT)
        ledger.record("splits/s1", 100, Provenance.REAL_DATA, dtype=DType.INT)
        ledger.record("splits/s2", 250, Provenance.REAL_DATA, dtype=DType.INT)

        e_sp = ledger.define_derived("derived/speedup", "`base/ms` / `ours/ms`", dtype=DType.FLOAT)
        self.assertAlmostEqual(float(e_sp.value), 2.5, places=6)
        # Conservative provenance inheritance: SYNTH_GT dominates REAL_DATA
        self.assertEqual(e_sp.provenance, Provenance.SYNTH_GT)

        e_sum = ledger.define_derived("derived/total", 'sum_prefix("splits/")', dtype=DType.INT)
        self.assertEqual(e_sum.value, 350)
        self.assertEqual(e_sum.provenance, Provenance.REAL_DATA)
        self.assertTrue(ledger.verify_integrity().valid)

        # AST security: code injection, attribute access, division by zero must all raise
        for unsafe in (
            "__import__('os').system('echo bad')",
            "(1).__class__",
            "lambda x: x",
            "`base/ms` / 0",
            "key('missing/key')",
        ):
            with self.assertRaises(DerivedExpressionError):
                evaluate_derived_expression(unsafe, ledger)

        # Tampering with a derived entry even with recomputed valid SHA-256 must fail verify_integrity()
        ledger.record(
            "derived/speedup",
            9.99,
            Provenance.SYNTH_GT,
            dtype=DType.FLOAT,
            extra_meta={"derived_formula": "`base/ms` / `ours/ms`"},
            allow_overwrite=True,
        )
        rep = ledger.verify_integrity()
        self.assertFalse(rep.valid)
        self.assertEqual(len(rep.derived_discrepancies), 1)

    def test_siunitx_ml_identifiers_and_strict_ci_binding(self) -> None:
        ledger = Ledger()
        ledger.record("m/a", 0.8084, Provenance.REAL_DATA, dtype=DType.FLOAT, ci_half_width=0.0052)
        ledger.record("m/b", 0.7442, Provenance.REAL_DATA, dtype=DType.FLOAT, ci_half_width=0.0021)
        ledger.record("m/f1", 0.8421, Provenance.REAL_DATA, dtype=DType.PCT)
        ledger.record("m/chi2", 75.0, Provenance.REAL_DATA, dtype=DType.FLOAT)

        clean_tex = (
            "\\begin{document}\n"
            "In Experiment 1 on ETTh1-720 (NDCG@10, Pass@1, $O(1)$, $\\chi^2 = 75.0$, U+2060), "
            "model A reaches \\num[round-mode=places,round-precision=3]{0.808} $\\pm 0.005$ and "
            "\\qty[round-mode=places,round-precision=2]{84.21}{\\percent} F1.\n"
            "\\end{document}\n"
        )
        gate = NumberBankGate()
        rep_clean = gate.check_text(clean_tex, ledger)
        self.assertTrue(rep_clean.passed, rep_clean.to_dict())

        # Strict ± CI binding: replacing m/a's ±0.005 with m/b's ±0.002 MUST BLOCK!
        tampered_ci = clean_tex.replace(r"\pm 0.005", r"\pm 0.002")
        rep_tamper = gate.check_text(tampered_ci, ledger)
        self.assertTrue(rep_tamper.blocks)
        self.assertEqual(rep_tamper.untraced_count, 1)
        self.assertEqual(rep_tamper.untraced[0].bound_key, "m/a")

    def test_multiformat_markdown_jupyter_typst_and_junit_xml(self) -> None:
        ledger = Ledger()
        ledger.record("acc", 0.8942, Provenance.REAL_DATA, dtype=DType.FLOAT, ci_half_width=0.0041)
        ledger.record("f1", 0.8815, Provenance.REAL_DATA, dtype=DType.PCT)
        ledger.record("n", 4500, Provenance.REAL_DATA, dtype=DType.INT)

        # Quarto / Markdown
        md_tmpl = "---\ntitle: Demo\ndate: 2026-12-28\n---\n\n## 1. Results\nOn {{nb:n}} samples: {{nbci[3]:acc}} and {{nbpct[2]:f1}}.\n```python\nx = 99999\n```\n"
        md_out, n_exp = compile_markdown_template(md_tmpl, ledger)
        self.assertEqual(n_exp, 3)
        rep_md = gate_markdown_text(md_out, ledger)
        self.assertTrue(rep_md.passed, rep_md.to_dict())
        xml_pass = ET.fromstring(rep_md.to_junit_xml())
        self.assertEqual(xml_pass.attrib["failures"], "0")

        rep_md_bad = gate_markdown_text(md_out.replace("0.894", "0.950"), ledger)
        self.assertTrue(rep_md_bad.blocks)
        xml_fail = ET.fromstring(rep_md_bad.to_junit_xml())
        self.assertEqual(xml_fail.attrib["failures"], "1")

        # Jupyter Notebook
        nb = json.dumps({
            "cells": [
                {"cell_type": "code", "source": ["seed = 123456\n"]},
                {"cell_type": "markdown", "source": ["Evaluated on 4500 examples: 0.894 ± 0.004.\n"]},
            ]
        })
        self.assertTrue(gate_jupyter_notebook(nb, ledger).passed)
        self.assertTrue(gate_jupyter_notebook(nb.replace("0.894", "0.899"), ledger).blocks)

        # Typst
        typ = '// ignore 9999\n#set text(size: 11pt)\nOn 4500 items, accuracy is 0.894 ± 0.004 (#nb("acc")).\n'
        self.assertTrue(gate_typst_text(typ, ledger).passed)
        self.assertTrue(gate_typst_text(typ.replace("0.894", "0.\u200b950"), ledger).blocks)

        # Auto-dispatch via gate_project on disk
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "doc.qmd"
            p.write_text(md_out, encoding="utf-8")
            mf = gate_project(p, ledger)
            self.assertTrue(mf.passed)
            self.assertIn("<testsuite", mf.to_junit_xml())

    def test_svg_plots_valid_xml(self) -> None:
        s1 = render_baseline_comparison_svg(
            [{"label": "NumberBank v2.0", "detection_rate": 1.0, "detection_ci": (0.98, 1.0), "specificity": 1.0, "specificity_ci": (0.97, 1.0)}],
            ledger_sha256="abc123",
        )
        s2 = render_scaling_curve_svg(
            [{"n_keys": 10, "linear_ms": 10.0, "indexed_ms": 1.0, "speedup": 10.0}, {"n_keys": 1000, "linear_ms": 1000.0, "indexed_ms": 2.0, "speedup": 500.0}],
            ledger_sha256="abc123",
        )
        s3 = render_fault_heatmap_svg(["f1", "f2"], ["Base", "NumberBank v2.0"], [[0.0, 1.0], [1.0, 1.0]], ledger_sha256="abc123")
        for svg in (s1, s2, s3):
            root = ET.fromstring(svg)
            self.assertTrue(root.tag.endswith("svg"))
            self.assertIn("abc123", svg)

    def test_statcheck_grim_non_strawman_and_head_to_head_subset(self) -> None:
        # Prove posthoc_statcheck_grim is a faithful detector on APA/GRIM errors
        ok, _ = check_posthoc_statcheck_grim("Pilot: M = 4.05 (N = 40), z = 2.58, p = 0.0099.")
        self.assertFalse(ok)
        bad_apa, f_apa = check_posthoc_statcheck_grim("Reported z = 1.96, p = 0.0010.")
        self.assertTrue(bad_apa)
        self.assertTrue(any("statcheck" in x for x in f_apa))
        bad_grim, f_grim = check_posthoc_statcheck_grim("Pilot: M = 3.17 (N = 10).")
        self.assertTrue(bad_grim)
        self.assertTrue(any("GRIM" in x for x in f_grim))

        # Run 6-system head-to-head on 2 papers from extended_corpus (fast integration check)
        with tempfile.TemporaryDirectory() as tmp:
            import shutil

            sub = Path(tmp) / "mini_corpus"
            sub.mkdir()
            for name in ("p01_llm_eval", "p09_timeseries"):
                shutil.copytree(REPO_ROOT / "examples" / "extended_corpus" / name, sub / name)
            rep = run_head_to_head_suite(sub)
            nb = rep.scores["numberbank_v2"]
            p2 = rep.scores["ablation_pass2_only"]
            self.assertEqual(nb.total_caught, nb.total_faults)
            self.assertEqual(nb.benign_false_alarms, 0)
            self.assertGreater(nb.f1_integrity, p2.f1_integrity)

    def test_paper_v2_self_gated_and_v2_cli_commands(self) -> None:
        paper_v2 = REPO_ROOT / "paper_v2"
        self.assertEqual(cli_main(["verify-ledger", str(paper_v2 / "experiment_ledger.json")]), 0)
        self.assertEqual(cli_main(["verify-attestation", str(paper_v2 / "attestation.json")]), 0)

        with tempfile.TemporaryDirectory() as tmp:
            junit_out = Path(tmp) / "paper_v2.xml"
            rc = cli_main([
                "check",
                str(paper_v2 / "main.tex"),
                "--ledger", str(paper_v2 / "experiment_ledger.json"),
                "--sourcemap", str(paper_v2 / "source_map.json"),
                "--bib", str(paper_v2 / "references.bib"),
                "--junit-out", str(junit_out),
            ])
            self.assertEqual(rc, 0)
            self.assertEqual(ET.fromstring(junit_out.read_text(encoding="utf-8")).attrib["failures"], "0")

            # Test CLI `derive` and `plot`
            lpath = Path(tmp) / "l.json"
            self.assertEqual(cli_main(["record", "--ledger", str(lpath), "--key", "a", "--value", "10.0", "--provenance", "REAL_DATA"]), 0)
            self.assertEqual(cli_main(["record", "--ledger", str(lpath), "--key", "b", "--value", "4.0", "--provenance", "REAL_DATA"]), 0)
            self.assertEqual(cli_main(["derive", "--ledger", str(lpath), "--key", "c", "--formula", "`a` / `b`"]), 0)
            loaded = Ledger.load(lpath, verify=True)
            self.assertAlmostEqual(float(loaded["c"].value), 2.5, places=6)

            plot_dir = Path(tmp) / "plots"
            self.assertEqual(cli_main(["plot", str(paper_v2 / "experiment_results.json"), "--out-dir", str(plot_dir)]), 0)
            self.assertTrue((plot_dir / "baseline_comparison.svg").exists())
            self.assertTrue((plot_dir / "scaling_curve.svg").exists())
            self.assertTrue((plot_dir / "fault_heatmap.svg").exists())


if __name__ == "__main__":
    unittest.main()
