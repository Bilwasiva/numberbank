"""Comprehensive unit and integration test suite for NumberBank v4.0.0 breakthroughs.

Covers:
  1. Boundary 0 Preregistration, Hash-Chained run_log.jsonl & Anti-Cherry-Picking Gate
  2. LaTeX Table Algebra (false bolding, Mean/Total arithmetic, Share %, F1 harmonic, domain axioms, sweep-table exemption)
  3. Pure-Python Statistical Forensics (GRIM, GRIMMER parity, SPRITE bounds, exact t/F/chi2/r/z p-values & ledger-free auditor)
  4. Bidirectional Trojan Source (CVE-2021-42574) Security Detection
  5. Cross-Modal Table-Prose-Figure Graph & Companion Rebuttal Auditing
  6. All 5 New v4.0 CLI Subcommands (preregister, verify-prereg, forensics, check-rebuttal, compare-v4)
  7. End-to-End 6-Boundary Self-Verification of Flagship Manuscript `paper_v4/`
"""

from __future__ import annotations

import json
import math
import tempfile
import unittest
from pathlib import Path

from numberbank import (
    DType,
    Ledger,
    NumberBankGate,
    Provenance,
    __version__,
    append_run_trial,
    audit_companion_document,
    audit_ledger_free,
    audit_svg_file,
    check_grim,
    check_grimmer,
    check_sprite_bounds,
    create_preregistration,
    p_from_chi2,
    p_from_f,
    p_from_r,
    p_from_t,
    p_from_z,
    scan_cross_modal_faults,
    scan_forensic_faults,
    scan_security_faults,
    scan_table_algebra_faults,
    verify_attestation,
    verify_merkle_receipt,
    verify_preregistration,
    verify_run_log,
)
from numberbank.cli import main as cli_main
from numberbank.merkle import MerkleProofBundle
from numberbank.preregister import PreregistrationPlan

ROOT = Path(__file__).resolve().parent.parent


class TestBoundary0Preregistration(unittest.TestCase):
    def test_honest_prereg_and_attacks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            seeds = [0.808, 0.812, 0.815, 0.818, 0.820, 0.820, 0.822, 0.825, 0.828, 0.832]
            log_p = td / "run_log.jsonl"
            for i, val in enumerate(seeds, start=1):
                append_run_trial(log_p, key="m/ours", seed=i, value=val, config_id="c1")
            ok_chain, recs, _ = verify_run_log(log_p)
            self.assertTrue(ok_chain)
            self.assertEqual(len(recs), 10)

            plan = create_preregistration(
                "unit_prereg",
                primary_metrics=["m/ours"],
                baseline_metrics=["m/base"],
                min_seeds=5,
                hypotheses=[{"ours": "m/ours", "baseline": "m/base", "direction": "higher_is_better"}],
                output_path=td / "prereg.json",
            )
            led = Ledger(name="l")
            led.record("m/ours", 0.8200, Provenance.SYNTH_GT, dtype=DType.FLOAT, n_seeds=10)
            led.record("m/base", 0.7400, Provenance.SYNTH_GT, dtype=DType.FLOAT, n_seeds=10)
            ms = "\\begin{document}\nOurs 0.8200 vs Base 0.7400.\n\\end{document}\n"

            rep_ok = verify_preregistration(plan, led, manuscript_source=ms, run_log_path=log_p)
            self.assertTrue(rep_ok.passed, rep_ok.format_report())

            # Attack 1: commitment tamper
            td_dict = plan.to_dict()
            td_dict["min_seeds"] = 1
            rep_tamp = verify_preregistration(PreregistrationPlan.from_dict(td_dict), led)
            self.assertTrue(any(f.fault_type == "prereg_commitment_tampered" for f in rep_tamp.faults))

            # Attack 2: run-log deletion
            bad_log = td / "bad_log.jsonl"
            lines = log_p.read_text(encoding="utf-8").splitlines()
            bad_log.write_text("\n".join(lines[:1] + lines[2:]) + "\n", encoding="utf-8")
            self.assertFalse(verify_run_log(bad_log)[0])
            rep_del = verify_preregistration(plan, led, run_log_path=bad_log)
            self.assertTrue(any(f.fault_type == "run_log_chain_broken" for f in rep_del.faults))

            # Attack 3: cherry-picking top-3 seeds
            led_cp = Ledger(name="cp")
            led_cp.record("m/ours", 0.8283, Provenance.SYNTH_GT, dtype=DType.FLOAT, n_seeds=3)
            led_cp.record("m/base", 0.7400, Provenance.SYNTH_GT, dtype=DType.FLOAT, n_seeds=10)
            rep_cp = verify_preregistration(plan, led_cp, run_log_path=log_p)
            self.assertTrue(any(f.fault_type == "cherry_picking_seed_omission" for f in rep_cp.faults))

            # Attack 4: outcome switching (missing metric from manuscript)
            ms_omit = "\\begin{document}\nOurs 0.8200.\n\\end{document}\n"
            rep_om = verify_preregistration(plan, led, manuscript_source=ms_omit)
            self.assertTrue(any(f.fault_type == "outcome_switching_omission" for f in rep_om.faults))

            # Attack 5: hypothesis reversal without null disclosure
            led_rev = Ledger(name="rev")
            led_rev.record("m/ours", 0.7100, Provenance.SYNTH_GT, dtype=DType.FLOAT, n_seeds=10)
            led_rev.record("m/base", 0.7400, Provenance.SYNTH_GT, dtype=DType.FLOAT, n_seeds=10)
            rep_rev = verify_preregistration(plan, led_rev, manuscript_source="\\begin{document}\n0.7100 vs 0.7400.\n\\end{document}")
            self.assertTrue(any(f.fault_type == "preregistered_hypothesis_reversal" for f in rep_rev.faults))


class TestTableAlgebraVerifier(unittest.TestCase):
    def test_all_five_table_algebra_faults_and_clean_controls(self) -> None:
        # 1. False bolding on strictly worse Accuracy
        t_bold = (
            "\\begin{tabular}{lc}\\toprule\n"
            "Method & Accuracy (\\%) \\\\\\midrule\n"
            "Rival & 91.2\\% \\\\\n"
            "Ours & \\textbf{84.5\\%} \\\\\\bottomrule\\end{tabular}"
        )
        self.assertTrue(any(f.fault_type == "table_false_bold_best" for f in scan_table_algebra_faults(t_bold)))

        # 2. Mean row arithmetic lie
        t_mean = (
            "\\begin{tabular}{lc}\\toprule\n"
            "Fold & Score (\\%) \\\\\\midrule\n"
            "Fold A & 70.0\\% \\\\\nFold B & 90.0\\% \\\\\\midrule\n"
            "Mean & 88.5\\% \\\\\\bottomrule\\end{tabular}"
        )
        self.assertTrue(any(f.fault_type == "table_summary_arithmetic_lie" for f in scan_table_algebra_faults(t_mean)))

        # 3. Share (%) sum lie (2-row binary partition)
        t_share = (
            "\\begin{tabular}{lc}\\toprule\n"
            "Class & Share (\\%) \\\\\\midrule\n"
            "A & 72.0\\% \\\\\nB & 45.0\\% \\\\\\bottomrule\\end{tabular}"
        )
        self.assertTrue(any(f.fault_type == "table_percentage_sum_lie" for f in scan_table_algebra_faults(t_share)))

        # 4. Harmonic F1 contradiction
        t_f1 = (
            "\\begin{tabular}{lccc}\\toprule\n"
            "Model & Precision (\\%) & Recall (\\%) & F1 (\\%) \\\\\\midrule\n"
            "M1 & 60.0\\% & 60.0\\% & 78.5\\% \\\\\\bottomrule\\end{tabular}"
        )
        self.assertTrue(any(f.fault_type == "table_f1_harmonic_contradiction" for f in scan_table_algebra_faults(t_f1)))

        # 5. Domain axiom violation (Accuracy > 100%)
        t_dom = (
            "\\begin{tabular}{lc}\\toprule\n"
            "Model & Accuracy (\\%) \\\\\\midrule\n"
            "Broken & 104.2\\% \\\\\\bottomrule\\end{tabular}"
        )
        self.assertTrue(any(f.fault_type == "table_domain_axiom_violation" for f in scan_table_algebra_faults(t_dom)))

        # 6. Clean table + sweep-axis focal row exemption -> 0 faults
        t_clean = (
            "\\begin{tabular}{lcccc}\\toprule\n"
            "Model & Accuracy (\\%) & Precision (\\%) & Recall (\\%) & F1 (\\%) \\\\\\midrule\n"
            "Base & 70.0\\% & 80.0\\% & 80.0\\% & 80.0\\% \\\\\n"
            "Ours & \\textbf{90.0\\%} & 80.0\\% & 80.0\\% & 80.0\\% \\\\\\midrule\n"
            "Mean & 80.0\\% & 80.0\\% & 80.0\\% & 80.0\\% \\\\\\bottomrule\\end{tabular}\n"
            "\\begin{tabular}{lc}\\toprule\n"
            "Ledger Scale & Latency (ms) \\\\\\midrule\n"
            "10 keys & 0.10 \\\\\n\\textbf{5000 keys} & \\textbf{0.60} \\\\\\bottomrule\\end{tabular}"
        )
        self.assertEqual(scan_table_algebra_faults(t_clean), [])


class TestPurePythonForensicsAndBidi(unittest.TestCase):
    def test_exact_distributions_and_grim_grimmer_sprite(self) -> None:
        self.assertAlmostEqual(p_from_t(2.0484, 28), 0.05, delta=1e-3)
        self.assertAlmostEqual(p_from_chi2(3.8415, 1), 0.05, delta=1e-3)
        self.assertAlmostEqual(p_from_f(4.196, 1, 28), 0.05, delta=1e-3)
        self.assertAlmostEqual(p_from_z(1.96), 0.05, delta=1e-3)
        self.assertLess(p_from_r(0.45, 30), 0.02)

        # GRIM impossible
        self.assertFalse(check_grim("3.45", 14)[0])
        # GRIM passes (71/17=4.176 -> 4.18), GRIMMER catches SD parity impossibility!
        self.assertTrue(check_grim("4.18", 17)[0])
        self.assertFalse(check_grimmer("4.18", "1.15", 17)[0])
        # SPRITE impossible on 1-7 scale
        self.assertFalse(check_sprite_bounds(6.50, 2.85, 20, 1, 7)[0])
        # Honest control passes all three
        self.assertTrue(check_grim("4.25", 20)[0])
        self.assertTrue(check_grimmer("4.25", "1.12", 20)[0])
        self.assertTrue(check_sprite_bounds(4.25, 1.12, 20, 1, 7)[0])

        # Statcheck decision error caught by scanner
        bad_txt = "Evaluation was significant ($t(28) = 1.42, p = 0.021$)."
        flt = scan_forensic_faults(bad_txt)
        self.assertTrue(any(f.fault_type == "statcheck_decision_error" for f in flt))

    def test_bidi_trojan_source_and_cross_modal_rebuttal(self) -> None:
        bidi_src = "\\begin{document}\nScore: \u202e0.813\u202c.\n\\end{document}"
        sec = scan_security_faults(bidi_src)
        self.assertTrue(any(f.fault_type == "bidi_trojan_source_evasion" for f in sec))
        # Disabling check_bidi mirrors v3.0 behavior
        self.assertEqual(scan_security_faults(bidi_src, check_bidi=False), [])

        # Cross-modal Table vs Prose disagreement
        tex_xm = (
            "\\begin{document}\nIn deployment, our method achieves 38.93 ms latency.\n"
            "\\begin{table}\\begin{tabular}{lc}\\toprule\n"
            "Method & Latency (ms) \\\\\\midrule\nBaseline & 38.93 \\\\\nOurs & 22.55 \\\\\\bottomrule\n"
            "\\end{tabular}\\end{table}\n\\end{document}"
        )
        xm = scan_cross_modal_faults(tex_xm)
        self.assertTrue(xm.blocks)
        self.assertEqual(xm.faults[0].fault_type, "table_prose_metric_disagreement")

        # Companion rebuttal check
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            led = Ledger(name="r")
            led.record("ours/acc", 0.884, Provenance.REAL_DATA, dtype=DType.PCT)
            good_md = td / "rebuttal_ok.md"
            bad_md = td / "rebuttal_bad.md"
            good_md.write_text("Our model achieves 88.4% accuracy.", encoding="utf-8")
            bad_md.write_text("Our model achieves 96.5% accuracy.", encoding="utf-8")
            self.assertTrue(audit_companion_document(good_md, led).passed)
            self.assertTrue(audit_companion_document(bad_md, led).blocks)


class TestV4CLIAndFlagshipPaperSelfGate(unittest.TestCase):
    def test_version_and_new_cli_commands(self) -> None:
        self.assertEqual(__version__, "4.0.0")
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            led = Ledger(name="cli_v4")
            led.record("m/ours", 0.884, Provenance.REAL_DATA, dtype=DType.PCT)
            led.record("m/base", 0.791, Provenance.REAL_DATA, dtype=DType.PCT)
            led_p = td / "ledger.json"
            led.save(led_p)

            pre_p = td / "prereg.json"
            rc = cli_main([
                "preregister", "cli_study",
                "--metrics", "m/ours",
                "--baselines", "m/base",
                "--min-seeds", "3",
                "--hypothesis", "m/ours:m/base:higher_is_better",
                "-o", str(pre_p),
            ])
            self.assertEqual(rc, 0)
            self.assertEqual(cli_main(["verify-prereg", str(pre_p), "--ledger", str(led_p)]), 0)

            reb_ok = td / "rebuttal.md"
            reb_ok.write_text("Our method achieves 88.4% vs 79.1% baseline.", encoding="utf-8")
            self.assertEqual(cli_main(["check-rebuttal", str(reb_ok), "--ledger", str(led_p)]), 0)

            reb_bad = td / "rebuttal_bad.md"
            reb_bad.write_text("Our method achieves 97.3% accuracy.", encoding="utf-8")
            self.assertEqual(cli_main(["check-rebuttal", str(reb_bad), "--ledger", str(led_p)]), 1)

            self.assertEqual(cli_main(["forensics", str(ROOT / "paper_v4/main.tex")]), 0)

    def test_paper_v4_self_gated_across_all_six_boundaries(self) -> None:
        p4 = ROOT / "paper_v4"
        led = Ledger.load(p4 / "experiment_ledger.json", verify=True)
        gate = NumberBankGate()
        rep = gate.check_file(
            p4 / "main.tex",
            led,
            sourcemap_path=p4 / "source_map.json",
            bib_paths=[p4 / "references.bib"],
        )
        self.assertTrue(rep.passed, f"paper_v4 gate failed: {rep.to_dict()}")
        self.assertGreaterEqual(rep.numerals_gated, 300)

        pr = verify_preregistration(
            p4 / "prereg.json",
            led,
            manuscript_source=(p4 / "main.tex").read_text(encoding="utf-8"),
        )
        self.assertTrue(pr.passed, pr.format_report())
        self.assertTrue(verify_attestation(p4 / "attestation.json").valid)
        self.assertTrue(audit_svg_file(p4 / "figures/v4_baseline_comparison.svg", led).passed)
        m_rep = verify_merkle_receipt(
            MerkleProofBundle.load(p4 / "merkle_receipt.json"),
            expected_root=led.merkle_root(),
        )
        self.assertTrue(m_rep.valid)
        self.assertTrue(
            audit_ledger_free((p4 / "main.tex").read_text(encoding="utf-8"), is_latex=True).passed
        )


if __name__ == "__main__":
    unittest.main()
