"""Comprehensive unit and integration tests for NumberBank v3.0 features.

Covers:
  - RFC-6962 binary Merkle tree & selective-disclosure provenance receipts
  - Vector figure & Tufte Lie-Factor visual distortion gate (PGFPlots + SVG)
  - Deterministic semantic claim verifier (all 4 fault classes + clean prose)
  - Zero-dependency pure-Python compiled PDF auditor (synthetic + real arXiv PDF)
  - Deterministic quick-fix auto-remediator & safe refusal on unbacked fabrications
  - ML ecosystem hooks (LedgerSession, W&B, MLflow, PyTorch Lightning CSV)
  - 8-system × 30-fault × 12-benign benchmark engine & real v2 corpus self-discovery
  - All 6 new v3.0 CLI commands & paper_v3 self-gating
"""

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from numberbank import (
    DType,
    Ledger,
    LedgerSession,
    NumberBankCompiler,
    NumberBankGate,
    Provenance,
    audit_pgfplots_in_latex,
    audit_pdf_against_ledger,
    audit_repository,
    audit_svg_figure,
    audit_svg_file,
    autofix_manuscript,
    build_minimal_pdf,
    extract_pdf_text,
    import_lightning_csv,
    import_mlflow_run,
    import_wandb_summary,
    ledger_from_verified_receipt,
    run_v3_head_to_head_suite,
    scan_claim_faults,
    verify_merkle_receipt,
)
from numberbank.cli import main as cli_main
from numberbank.plots import render_baseline_comparison_svg

REPO_ROOT = Path(__file__).resolve().parents[1]
REAL_ARXIV_PDF = Path(
    "/home/antigravity/upload/bc0d0b7d-72f2-45e3-9347-376880df04e3/2612.08443v1.pdf"
)


class TestNumberBankV3Features(unittest.TestCase):
    def test_merkle_selective_disclosure_and_forgeries(self) -> None:
        ledger = Ledger(name="merkle_test")
        for i in range(40):
            ledger.record(f"private/secret_{i}", round(0.1111 + i * 0.013, 4), Provenance.REAL_DATA)
        ledger.record("public/acc", 0.8421, Provenance.REAL_DATA, dtype=DType.FLOAT)
        ledger.record("public/f1", 0.8765, Provenance.REAL_DATA, dtype=DType.PCT)
        ledger.record("public/n", 10000, Provenance.REAL_DATA, dtype=DType.INT)

        root = ledger.merkle_root()
        self.assertEqual(len(root), 64)

        with tempfile.TemporaryDirectory() as tmp:
            receipt_path = Path(tmp) / "receipt.json"
            bundle = ledger.create_merkle_receipt(
                keys=["public/acc", "public/f1", "public/n"],
                output_path=receipt_path,
            )
            self.assertEqual(bundle.total_leaf_count, 43)
            self.assertEqual(bundle.disclosed_count, 3)

            vres = verify_merkle_receipt(receipt_path, expected_root=root)
            self.assertTrue(vres.valid, vres.message)
            self.assertEqual(vres.hidden_leaf_count, 40)

            # Gate a manuscript using ONLY the verified selective-disclosure receipt
            partial = ledger_from_verified_receipt(receipt_path, expected_root=root)
            self.assertEqual(len(partial), 3)
            gate = NumberBankGate()
            clean_tex = (
                "\\begin{document}\n"
                "Our model achieves 0.8421 accuracy and 87.65\\% F1 across 10000 examples.\n"
                "\\end{document}\n"
            )
            self.assertFalse(gate.check_text(clean_tex, partial).blocks)

            leaked_or_fake_tex = (
                "\\begin{document}\n"
                "Our model achieves 0.9999 accuracy across 10000 examples.\n"
                "\\end{document}\n"
            )
            self.assertTrue(gate.check_text(leaked_or_fake_tex, partial).blocks)

            # 4 cryptographic forgeries must all fail verification
            raw = json.loads(receipt_path.read_text(encoding="utf-8"))

            # Forgery 1: tamper disclosed value
            f1 = json.loads(json.dumps(raw))
            f1["proofs"][0]["entry"]["value"] = 0.9999
            p1 = Path(tmp) / "f1.json"
            p1.write_text(json.dumps(f1), encoding="utf-8")
            self.assertFalse(verify_merkle_receipt(p1, expected_root=root).valid)

            # Forgery 2: tamper Merkle sibling hash
            f2 = json.loads(json.dumps(raw))
            f2["proofs"][0]["path"][0]["sibling_hash"] = "0" * 64
            p2 = Path(tmp) / "f2.json"
            p2.write_text(json.dumps(f2), encoding="utf-8")
            self.assertFalse(verify_merkle_receipt(p2, expected_root=root).valid)

            # Forgery 3: wrong expected root
            self.assertFalse(verify_merkle_receipt(receipt_path, expected_root="f" * 64).valid)

            # Forgery 4: tamper entry_hash
            f4 = json.loads(json.dumps(raw))
            f4["proofs"][0]["entry"]["entry_hash"] = "a" * 64
            p4 = Path(tmp) / "f4.json"
            p4.write_text(json.dumps(f4), encoding="utf-8")
            self.assertFalse(verify_merkle_receipt(p4, expected_root=root).valid)

    def test_figure_gate_pgfplots_and_svg_lie_factor(self) -> None:
        ledger = Ledger(name="fig_test")
        ledger.record("models/base/acc", 0.74, Provenance.REAL_DATA)
        ledger.record("models/ours/acc", 0.81, Provenance.REAL_DATA)
        ledger.record("models/base/spec", 1.0, Provenance.REAL_DATA)
        ledger.record("models/ours/spec", 1.0, Provenance.REAL_DATA)

        clean_pgf = (
            "\\begin{tikzpicture}\n"
            "\\begin{axis}[ybar, ymin=0, ymax=1]\n"
            "\\addplot coordinates {(Base, 0.74) (Ours, 0.81)};\n"
            "\\end{axis}\n"
            "\\end{tikzpicture}\n"
        )
        rep_clean = audit_pgfplots_in_latex(clean_pgf, ledger)
        self.assertTrue(rep_clean.passed, rep_clean.faults)
        self.assertEqual(rep_clean.plotted_values_checked, 2)

        tampered_pgf = clean_pgf.replace("0.81", "0.93")
        rep_tamper = audit_pgfplots_in_latex(tampered_pgf, ledger)
        self.assertFalse(rep_tamper.passed)
        self.assertTrue(any(f.fault_type == "pgfplots_coordinate_tamper" for f in rep_tamper.faults))

        truncated_pgf = clean_pgf.replace("ymin=0", "ymin=0.5")
        rep_trunc = audit_pgfplots_in_latex(truncated_pgf, ledger)
        self.assertFalse(rep_trunc.passed)
        self.assertTrue(any(f.fault_type == "pgfplots_truncated_axis_lie" for f in rep_trunc.faults))

        # SVG audit: truthful render vs geometry shrink vs label tamper vs hash mismatch
        rows = [
            {
                "label": "Baseline",
                "detection_rate": 0.74,
                "detection_ci": (0.70, 0.78),
                "specificity": 1.0,
                "specificity_ci": (0.98, 1.0),
            },
            {
                "label": "Ours",
                "detection_rate": 0.81,
                "detection_ci": (0.77, 0.85),
                "specificity": 1.0,
                "specificity_ci": (0.98, 1.0),
            },
        ]
        svg_src = render_baseline_comparison_svg(rows, ledger_sha256=ledger.digest())
        svg_clean = audit_svg_figure(svg_src, ledger)
        self.assertTrue(svg_clean.passed, svg_clean.faults)
        self.assertLess(svg_clean.max_lie_factor_deviation, 0.02)

        # Geometry lie: shrink the first bar width by 30% while keeping truthful text label!
        import re
        m_bar = re.search(r'(<rect x="215" y="[0-9.]+" width=")([0-9.]+)(" height="17")', svg_src)
        self.assertIsNotNone(m_bar)
        shrunk_w = f"{float(m_bar.group(2)) * 0.70:.1f}"
        svg_lie = svg_src[: m_bar.start(2)] + shrunk_w + svg_src[m_bar.end(2) :]
        rep_lie = audit_svg_figure(svg_lie, ledger)
        self.assertFalse(rep_lie.passed)
        self.assertTrue(any(f.fault_type == "svg_bar_geometry_lie" for f in rep_lie.faults))

        # Bar label tamper
        svg_label_tamper = svg_src.replace("81.0%", "96.5%")
        rep_lbl = audit_svg_figure(svg_label_tamper, ledger)
        self.assertFalse(rep_lbl.passed)
        self.assertTrue(any(f.fault_type == "svg_bar_label_tamper" for f in rep_lbl.faults))

        # Stale ledger SHA-256 comment
        svg_stale = svg_src.replace(ledger.digest()[:16], "0000000000000000")
        rep_stale = audit_svg_figure(svg_stale, ledger)
        self.assertFalse(rep_stale.passed)
        self.assertTrue(any(f.fault_type == "svg_stale_ledger_hash" for f in rep_stale.faults))

        # Real publication SVG self-audit
        p3_svg = REPO_ROOT / "paper_v3" / "figures" / "v3_baseline_comparison.svg"
        p3_led = Ledger.load(REPO_ROOT / "paper_v3" / "experiment_ledger.json")
        rep_real_svg = audit_svg_file(p3_svg, p3_led)
        self.assertTrue(rep_real_svg.passed, rep_real_svg.faults)

    def test_semantic_claim_verifier_all_four_classes(self) -> None:
        clean_src = (
            "\\begin{document}\n"
            "\\section{Abstract}\n"
            "Our method achieves 0.81 accuracy, improving accuracy from 0.74 to 0.81 "
            "(a gain of 0.07) and reducing latency from 18.60 ms to 12.40 ms (speedup 1.50).\n"
            "The uplift is statistically significant ($p = 0.002$), whereas the ablation "
            "difference is not statistically significant ($p = 0.41$).\n"
            "\\section{Results}\n"
            "In evaluation, our method achieves 0.81 accuracy.\n"
            "\\end{document}\n"
        )
        self.assertEqual(scan_claim_faults(clean_src), [])

        # 1. Directional inversion
        f1 = scan_claim_faults(
            "\\begin{document}\nOur method improves accuracy from 0.81 to 0.74.\n\\end{document}\n"
        )
        self.assertTrue(any(x.fault_type == "directional_inversion_claim" for x in f1))

        # 2. False significance claim
        f2 = scan_claim_faults(
            "\\begin{document}\nThe difference is statistically significant ($p = 0.142$).\n\\end{document}\n"
        )
        self.assertTrue(any(x.fault_type == "false_significance_claim" for x in f2))

        # 3. Inline delta arithmetic lie
        f3 = scan_claim_faults(
            "\\begin{document}\nOur method improves accuracy from 0.74 to 0.81, a gain of 0.19.\n\\end{document}\n"
        )
        self.assertTrue(any(x.fault_type == "inline_delta_arithmetic_lie" for x in f3))

        # 4. Cross-section metric contradiction
        f4 = scan_claim_faults(
            "\\begin{document}\n"
            "\\section{Abstract}\nOur model achieves 0.81 accuracy on the benchmark.\n"
            "\\section{Conclusion}\nOur model achieves 0.74 accuracy on the benchmark.\n"
            "\\end{document}\n"
        )
        self.assertTrue(any(x.fault_type == "cross_section_metric_contradiction" for x in f4))

    def test_pure_python_pdf_auditor_and_real_arxiv_pdf(self) -> None:
        ledger = Ledger(name="pdf_test")
        ledger.record("metrics/acc", 0.8084, Provenance.REAL_DATA)
        ledger.record("metrics/f1", 0.8421, Provenance.REAL_DATA, dtype=DType.PCT)
        ledger.record("dataset/n", 10000, Provenance.REAL_DATA, dtype=DType.INT)

        with tempfile.TemporaryDirectory() as tmp:
            clean_pdf = Path(tmp) / "clean.pdf"
            build_minimal_pdf(
                [
                    "NumberBank Verification Summary",
                    "Accuracy: 0.81 across 10000 test examples.",
                    "Macro-F1: 84.21%",
                ],
                clean_pdf,
            )
            rep_ok = audit_pdf_against_ledger(
                clean_pdf,
                ledger,
                expected_keys=["metrics/acc", "metrics/f1", "dataset/n"],
            )
            self.assertTrue(rep_ok.passed, rep_ok.to_dict())

            tampered_pdf = Path(tmp) / "tampered.pdf"
            build_minimal_pdf(
                [
                    "NumberBank Verification Summary",
                    "Accuracy: 0.95 across 10000 test examples.",
                    "Macro-F1: 84.21%",
                ],
                tampered_pdf,
            )
            rep_bad = audit_pdf_against_ledger(
                tampered_pdf,
                ledger,
                expected_keys=["metrics/acc", "metrics/f1", "dataset/n"],
            )
            self.assertFalse(rep_bad.passed)

        # Real published arXiv PDF audit (when attached in workspace)
        if REAL_ARXIV_PDF.is_file():
            ext = extract_pdf_text(REAL_ARXIV_PDF)
            self.assertGreater(len(ext.text), 50000)
            p1_ledger = Ledger(name="arxiv_p1")
            p1_ledger.record("p1/numerals", 404, Provenance.REAL_DATA, dtype=DType.INT)
            p1_ledger.record("p1/mean", 80.8, Provenance.REAL_DATA)
            p1_ledger.record("p1/overall", 62, Provenance.REAL_DATA, dtype=DType.INT)
            p1_ledger.record("p1/benign", 35, Provenance.REAL_DATA, dtype=DType.INT)
            rep_arxiv = audit_pdf_against_ledger(
                REAL_ARXIV_PDF,
                p1_ledger,
                expected_keys=["p1/numerals", "p1/mean", "p1/overall", "p1/benign"],
                strict_untraced=False,
            )
            self.assertTrue(rep_arxiv.passed, rep_arxiv.to_dict())

    def test_autofix_remediation_and_safe_fabrication_refusal(self) -> None:
        ledger = Ledger(name="fix_test")
        ledger.record("metrics/acc", 0.8084, Provenance.REAL_DATA)
        ledger.record("metrics/f1", 0.8421, Provenance.REAL_DATA, dtype=DType.PCT)
        ledger.record("metrics/base", 0.7442, Provenance.REAL_DATA)

        compiler = NumberBankCompiler()
        tmpl = (
            "\\begin{document}\n"
            "Our model achieves \\nb[2]{metrics/acc} accuracy and \\nbpct[2]{metrics/f1} F1 "
            "(baseline: \\nb[2]{metrics/base}).\n"
            "\\end{document}\n"
        )
        compiled = compiler.compile_text(tmpl, ledger)
        gate = NumberBankGate()

        # 1. Inject 1-ULP drift + digit transposition -> autofix repairs cleanly to PASS
        drifted = compiled.compiled_source.replace("0.81", "0.80").replace("84.21\\%", "82.41\\%")
        self.assertTrue(gate.check_text(drifted, ledger, manifest=compiled.manifest).blocks)

        res = autofix_manuscript(drifted, ledger, manifest=compiled.manifest)
        self.assertTrue(res.fully_resolved, res.format_summary())
        self.assertEqual(len(res.patches), 2)
        self.assertFalse(gate.check_text(res.fixed_source, ledger, manifest=compiled.manifest).blocks)

        # 2. Unbacked fabrication must be safely refused (never hallucinated!)
        fab = compiled.compiled_source.replace("baseline: 0.74", "baseline: 0.74 and speedup 4.91")
        res_fab = autofix_manuscript(fab, ledger)
        self.assertFalse(res_fab.fully_resolved)
        self.assertGreaterEqual(len(res_fab.unfixable), 1)

        # 3. Macro upgrade mode (--to-macro)
        res_macro = autofix_manuscript(drifted, ledger, manifest=compiled.manifest, to_macro=True)
        self.assertIn("\\nb[2]{metrics/acc}", res_macro.fixed_source)

    def test_ml_integrations_session_wandb_mlflow_lightning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            # LedgerSession
            sess_led = tdir / "session_ledger.json"
            sess_macros = tdir / "macros.tex"
            sess_att = tdir / "att.json"
            sess_merkle = tdir / "merkle.json"
            with LedgerSession(
                sess_led,
                name="sess_demo",
                export_macros=sess_macros,
                attest_out=sess_att,
                merkle_receipt_out=sess_merkle,
            ) as sess:
                sess.record("eval/acc", 0.9123, Provenance.REAL_DATA)
                sess.record("eval/base", 0.8510, Provenance.REAL_DATA)
                sess.derive("eval/gain", "`eval/acc` - `eval/base`")

            loaded = Ledger.load(sess_led, verify=True)
            self.assertIn("eval/gain", loaded)
            self.assertIn("ledger/runtime_sec", loaded)
            self.assertTrue(sess_macros.is_file())
            self.assertTrue(sess_att.is_file())
            self.assertTrue(verify_merkle_receipt(sess_merkle).valid)

            # W&B summary importer
            wb_path = tdir / "wandb-summary.json"
            wb_path.write_text(
                json.dumps({"val/acc": 0.8842, "_runtime": 12.3, "nested": {"f1": 0.8711}}),
                encoding="utf-8",
            )
            l_wb = Ledger(name="wb")
            wb_entries = import_wandb_summary(wb_path, l_wb, Provenance.REAL_DATA)
            self.assertEqual(len(wb_entries), 2)
            self.assertTrue(l_wb.verify_integrity().valid)

            # MLflow local run importer
            ml_dir = tdir / "mlflow_run"
            (ml_dir / "metrics").mkdir(parents=True)
            (ml_dir / "metrics" / "val_acc").write_text(
                "1700000001 0.810 0\n1700000002 0.854 1\n", encoding="utf-8"
            )
            (ml_dir / "metrics" / "val_loss").write_text(
                "1700000001 0.512 0\n1700000002 0.341 1\n", encoding="utf-8"
            )
            l_ml = Ledger(name="ml")
            ml_entries = import_mlflow_run(ml_dir, l_ml, Provenance.REAL_DATA)
            self.assertEqual(len(ml_entries), 2)
            self.assertAlmostEqual(l_ml["mlflow/val_acc"].value, 0.854)
            self.assertAlmostEqual(l_ml["mlflow/val_loss"].value, 0.341)

            # PyTorch Lightning CSVLogger importer
            pl_csv = tdir / "metrics.csv"
            pl_csv.write_text(
                "epoch,step,train_loss,val_acc\n"
                "0,10,0.65,\n"
                "0,10,,0.782\n"
                "1,20,0.42,\n"
                "1,20,,0.861\n",
                encoding="utf-8",
            )
            l_pl = Ledger(name="pl")
            pl_entries = import_lightning_csv(pl_csv, l_pl, Provenance.REAL_DATA)
            self.assertGreaterEqual(len(pl_entries), 2)
            self.assertAlmostEqual(l_pl["lightning/val_acc"].value, 0.861)

    def test_v3_benchmark_subset_and_real_v2_self_discovery(self) -> None:
        # 1. Verify v3_corpus passes 15/15 and frozen v2 extended_corpus catches 3 real contradictions
        v3_rep = audit_repository(REPO_ROOT / "examples" / "v3_corpus")
        self.assertEqual(v3_rep.n_wired_clean, 15)
        self.assertEqual(v3_rep.n_wired_blocked, 0)

        v2_rep = audit_repository(REPO_ROOT / "examples" / "extended_corpus")
        self.assertEqual(v2_rep.n_wired_blocked, 3)
        blocked_ids = {p.paper_id for p in v2_rep.papers if p.status == "BLOCKED"}
        self.assertEqual(blocked_ids, {"p04_graph_gnn", "p08_diff_privacy", "p13_molecular"})

        # 2. Fast 2-paper subset run of the 8-system × 30-fault × 12-benign benchmark
        with tempfile.TemporaryDirectory() as tmp:
            sub_dir = Path(tmp) / "sub_corpus"
            sub_dir.mkdir()
            for pname in ("p01_llm_eval", "p02_vision_seg"):
                shutil.copytree(REPO_ROOT / "examples" / "v3_corpus" / pname, sub_dir / pname)

            rep = run_v3_head_to_head_suite(sub_dir)
            self.assertEqual(rep.n_papers, 2)
            self.assertEqual(rep.n_fault_classes, 30)
            self.assertEqual(rep.n_benign_classes, 12)
            s_v3 = rep.scores["numberbank_v3"]
            s_v2 = rep.scores["numberbank_v2"]
            s_fz = rep.scores["fuzzy_tolerance_gate"]
            self.assertEqual(s_v3.total_caught, 60)
            self.assertEqual(s_v3.benign_false_alarms, 0)
            self.assertAlmostEqual(s_v3.f1_integrity, 1.0)
            self.assertLess(s_v2.total_caught, s_v3.total_caught)
            self.assertLess(s_fz.total_caught, s_v2.total_caught)

    def test_v3_cli_commands_and_paper_v3_self_gate(self) -> None:
        # Self-gate paper_v3 via CLI
        self.assertEqual(cli_main(["verify-ledger", str(REPO_ROOT / "paper_v3" / "experiment_ledger.json")]), 0)
        self.assertEqual(cli_main(["verify-attestation", str(REPO_ROOT / "paper_v3" / "attestation.json")]), 0)
        self.assertEqual(cli_main(["verify-proof", str(REPO_ROOT / "paper_v3" / "merkle_receipt.json")]), 0)
        self.assertEqual(
            cli_main(
                [
                    "check-figure",
                    str(REPO_ROOT / "paper_v3" / "figures" / "v3_baseline_comparison.svg"),
                    "--ledger",
                    str(REPO_ROOT / "paper_v3" / "experiment_ledger.json"),
                ]
            ),
            0,
        )
        self.assertEqual(
            cli_main(
                [
                    "check",
                    str(REPO_ROOT / "paper_v3" / "main.tex"),
                    "--ledger",
                    str(REPO_ROOT / "paper_v3" / "experiment_ledger.json"),
                    "--sourcemap",
                    str(REPO_ROOT / "paper_v3" / "source_map.json"),
                    "--bib",
                    str(REPO_ROOT / "paper_v3" / "references.bib"),
                    "--merkle-receipt",
                    str(REPO_ROOT / "paper_v3" / "merkle_receipt.json"),
                ]
            ),
            0,
        )

        # CLI merkle-prove + check --merkle-receipt + check-pdf + fix --apply + import --wandb
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            wb = tdir / "wandb-summary.json"
            wb.write_text(json.dumps({"acc": 0.8084, "f1": 0.8421}), encoding="utf-8")
            led = tdir / "ledger.json"
            self.assertEqual(
                cli_main(["import", str(wb), "--ledger", str(led), "--provenance", "REAL_DATA", "--wandb"]),
                0,
            )

            receipt = tdir / "receipt.json"
            self.assertEqual(
                cli_main(["merkle-prove", "--ledger", str(led), "--keys", "wandb/acc", "-o", str(receipt)]),
                0,
            )
            self.assertEqual(cli_main(["verify-proof", str(receipt)]), 0)

            tex = tdir / "paper.tex"
            tex.write_text("\\begin{document}\nAccuracy is 0.81.\n\\end{document}\n", encoding="utf-8")
            self.assertEqual(cli_main(["check", str(tex), "--merkle-receipt", str(receipt)]), 0)

            # Inject 1-ULP drift -> fix --apply -> re-check PASS
            tex.write_text("\\begin{document}\nAccuracy is 0.80.\n\\end{document}\n", encoding="utf-8")
            self.assertEqual(cli_main(["check", str(tex), "--ledger", str(led)]), 1)
            self.assertEqual(cli_main(["fix", str(tex), "--ledger", str(led), "--apply", "--diff"]), 0)
            self.assertEqual(cli_main(["check", str(tex), "--ledger", str(led)]), 0)

            # check-pdf CLI
            pdf = tdir / "paper.pdf"
            build_minimal_pdf(["Accuracy is 0.81 on evaluation."], pdf)
            self.assertEqual(
                cli_main(["check-pdf", str(pdf), "--ledger", str(led), "--expected-keys", "wandb/acc"]),
                0,
            )


if __name__ == "__main__":
    unittest.main()
