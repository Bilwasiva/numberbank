"""Unit tests for Table 7 exact statistics, full 5-paper benchmark, CLI, and 60s demo."""

import io
import json
import tempfile
import unittest
from pathlib import Path

from numberbank.benchmark import BenchmarkHarness
from numberbank.cli import main as cli_main
from numberbank.demo import run_demo
from numberbank.stats import (
    clopper_pearson_ci,
    exact_binomial_pvalue,
    fishers_exact_two_sided,
    mcnemar_test,
    newcombe_wilson_diff_ci,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestStatsBenchmarkCLI(unittest.TestCase):
    def test_table7_exact_statistics_match_paper(self) -> None:
        ci_all = clopper_pearson_ci(62, 62)
        self.assertAlmostEqual(ci_all.lower, 0.9422, places=4)
        self.assertAlmostEqual(ci_all.upper, 1.0000, places=4)

        ci_num = clopper_pearson_ci(32, 32)
        self.assertAlmostEqual(ci_num.lower, 0.8911, places=4)

        ci_str = clopper_pearson_ci(30, 30)
        self.assertAlmostEqual(ci_str.lower, 0.8843, places=4)

        ci_fa = clopper_pearson_ci(0, 35)
        self.assertAlmostEqual(ci_fa.lower, 0.0000, places=4)
        self.assertAlmostEqual(ci_fa.upper, 0.1000, places=4)

        p_binom = exact_binomial_pvalue(62, 62, p0=0.5, alternative="greater")
        self.assertAlmostEqual(p_binom, 2.1684e-19, delta=1e-21)

        p_fisher = fishers_exact_two_sided(32, 0, 0, 32)
        self.assertAlmostEqual(p_fisher, 1.0913e-18, delta=1e-20)

        chi2, p_mc = mcnemar_test(32, 0)
        self.assertAlmostEqual(chi2, 32.0, places=6)
        self.assertAlmostEqual(p_mc, 1.5417e-8, delta=1e-10)

        diff, lo, hi = newcombe_wilson_diff_ci(32, 32, 0, 32)
        self.assertAlmostEqual(diff, 1.0, places=6)
        self.assertGreater(lo, 0.84)
        self.assertAlmostEqual(hi, 1.0, places=6)

    def test_five_paper_benchmark_reproduces_paper_invariants(self) -> None:
        corpus = REPO_ROOT / "examples" / "benchmark_corpus"
        harness = BenchmarkHarness()
        with tempfile.TemporaryDirectory() as tmp:
            out_ledger = Path(tmp) / "bench_ledger.json"
            summary = harness.run(corpus, n_seeds=3, output_ledger=out_ledger)
            self.assertEqual(summary.n_papers_gated, 5)
            self.assertEqual(summary.total_numerals_gated, 404)
            self.assertAlmostEqual(summary.mean_numerals_per_paper, 80.800, places=3)
            self.assertEqual(summary.n_currently_clean, 5)
            self.assertEqual(summary.n_currently_blocked, 0)
            self.assertEqual(summary.numeric_trials, 32)
            self.assertEqual(summary.numeric_caught, 32)
            self.assertEqual(summary.structural_trials, 30)
            self.assertEqual(summary.structural_caught, 30)
            self.assertEqual(summary.structural_only_numeric_caught, 0)
            self.assertEqual(summary.benign_trials, 35)
            self.assertEqual(summary.benign_false_alarms, 0)
            self.assertEqual(summary.per_fault["digit_transposition"]["trials"], 4)
            self.assertEqual(summary.per_fault["sign_flip"]["trials"], 3)
            self.assertTrue(summary.predicates["anti_fabrication_adds_detection"])
            self.assertFalse(summary.predicates["caught_real_defects_in_our_own_corpus"])
            self.assertTrue(summary.predicates["gate_is_useful"])
            self.assertTrue(summary.ledger.verify_integrity().valid)
            self.assertGreaterEqual(len(summary.ledger), 100)

    def test_60s_demo_passes_all_six_scenes(self) -> None:
        buf = io.StringIO()
        ok = run_demo(pace_seconds=0.0, use_color=False, stream=buf)
        self.assertTrue(ok)
        out = buf.getvalue()
        self.assertIn("ALL 6 SCENES VERIFIED", out)
        self.assertIn("rounding_drift_1ulp", out)
        self.assertIn("digit_transposition", out)

    def test_cli_end_to_end_workflow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "paper_proj"
            self.assertEqual(cli_main(["init", "--dir", str(proj)]), 0)
            ledger_p = proj / "ledger.json"
            self.assertEqual(cli_main(["verify-ledger", str(ledger_p)]), 0)
            self.assertEqual(
                cli_main(
                    [
                        "record",
                        "--ledger",
                        str(ledger_p),
                        "--key",
                        "metrics/f1",
                        "--value",
                        "0.8421",
                        "--dtype",
                        "pct",
                        "--provenance",
                        "REAL_DATA",
                    ]
                ),
                0,
            )
            # Invalid provenance rejected with exit code 2
            self.assertEqual(
                cli_main(
                    [
                        "record",
                        "--ledger",
                        str(ledger_p),
                        "--key",
                        "bad/key",
                        "--value",
                        "0.99",
                        "--provenance",
                        "LLM_GUESS",
                    ]
                ),
                2,
            )
            tmpl = proj / "paper.tmpl.tex"
            tmpl.write_text(
                r"\begin{document} Accuracy \nb[2]{metrics/accuracy} and \nbpct[2]{metrics/f1}. \end{document}",
                encoding="utf-8",
            )
            built = proj / "paper.tex"
            sm = proj / "source_map.json"
            badge = proj / "badge.json"
            self.assertEqual(
                cli_main(
                    [
                        "compile",
                        str(tmpl),
                        "--ledger",
                        str(ledger_p),
                        "-o",
                        str(built),
                        "--sourcemap",
                        str(sm),
                    ]
                ),
                0,
            )
            self.assertEqual(
                cli_main(
                    [
                        "check",
                        str(built),
                        "--ledger",
                        str(ledger_p),
                        "--sourcemap",
                        str(sm),
                        "--badge",
                        str(badge),
                    ]
                ),
                0,
            )
            badge_data = json.loads(badge.read_text(encoding="utf-8"))
            self.assertEqual(badge_data["audit"]["status"], "VERIFIED")

            # Inject 1-ULP drift -> CLI returns exit code 1 (blocks CI!)
            built.write_text(
                built.read_text(encoding="utf-8").replace("0.81", "0.80"), encoding="utf-8"
            )
            self.assertEqual(
                cli_main(["check", str(built), "--ledger", str(ledger_p), "--sourcemap", str(sm)]),
                1,
            )


if __name__ == "__main__":
    unittest.main()
