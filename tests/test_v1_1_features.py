"""Comprehensive unit & integration tests for all NumberBank v1.1.0 features & optimizations."""

import json
import os
import tempfile
import unittest
from pathlib import Path

from numberbank.attestation import create_attestation, diff_ledgers, verify_attestation
from numberbank.cli import main as cli_main
from numberbank.compiler import NumberBankCompiler
from numberbank.config import _minimal_toml_loads, load_config
from numberbank.gate import NumberBankGate
from numberbank.importers import import_csv_metrics, import_json_metrics, record_dict
from numberbank.ledger import DType, Ledger, Provenance
from numberbank.matcher import (
    LedgerMatcherIndex,
    match_ci_to_entry,
    match_literal_to_entry,
    parse_numeric_token,
)
from numberbank.migrate import audit_repository, migrate_manuscript
from numberbank.project import discover_project_files, gate_project
from numberbank.tables import generate_booktabs_table, generate_provenance_table

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestV11Features(unittest.TestCase):
    def test_indexed_matcher_exact_equivalence_with_linear_scan(self) -> None:
        ledger = Ledger(name="equiv_test")
        for i in range(120):
            ledger.record(f"int/i_{i}", i * 13 - 50, Provenance.SYNTH_GT, dtype=DType.INT)
            ledger.record(f"flt/f_{i}", round(-1.25 + i * 0.0317, 4), Provenance.SYNTH_GT, dtype=DType.FLOAT)
            ledger.record(f"pct/p_{i}", round(0.0512 + i * 0.0073, 4), Provenance.SYNTH_GT, dtype=DType.PCT)
        ledger.record("sci/p", 1.0913e-18, Provenance.SYNTH_GT, dtype=DType.FLOAT)

        entries = ledger.numeric_entries()
        idx = LedgerMatcherIndex(entries, d_min=1)

        probes = [
            "-50", "0", "13", "999999",
            "-1.25", "-1.2500", "0.0180", "0.9999", "0.1234",
            r"5.12\%", "5.1%", r"99.99\%", "5.12",
            "1.09e-18", "1.10e-18",
        ]
        for raw in probes:
            tok = parse_numeric_token(raw)
            linear_hit = any(match_literal_to_entry(tok, e, d_min=1).matched for e in entries)
            index_hit = idx.find_match(tok) is not None
            self.assertEqual(
                index_hit,
                linear_hit,
                f"Indexed vs linear mismatch on literal {raw!r}: index={index_hit}, linear={linear_hit}",
            )

    def test_pm_confidence_interval_verification_and_tamper_blocking(self) -> None:
        ledger = Ledger(name="ci_test")
        ledger.record("metrics/acc", 0.8084, Provenance.REAL_DATA, dtype=DType.FLOAT, ci_half_width=0.0042)
        ledger.record("metrics/f1", 0.8421, Provenance.REAL_DATA, dtype=DType.PCT, ci_half_width=0.0031)

        # Direct match_ci_to_entry
        self.assertTrue(match_ci_to_entry(parse_numeric_token("0.004"), ledger["metrics/acc"]).matched)
        self.assertFalse(match_ci_to_entry(parse_numeric_token("0.009"), ledger["metrics/acc"]).matched)

        # Pass 1 \nbci compilation passes Pass 2 cleanly
        tmpl = r"\begin{document} Acc is $\nbci[3]{metrics/acc}$ and F1 is $\nbci[2]{metrics/f1}$. \end{document}"
        compiler = NumberBankCompiler()
        compiled = compiler.compile_text(tmpl, ledger)
        gate = NumberBankGate()
        rep = gate.check_text(compiled.compiled_source, ledger, manifest=compiled.manifest)
        self.assertTrue(rep.passed, rep.to_dict())

        # Faked CI half-width after \pm MUST be blocked
        faked_ci = compiled.compiled_source.replace("0.004", "0.009")
        rep_bad_ci = gate.check_text(faked_ci, ledger, manifest=compiled.manifest)
        self.assertTrue(rep_bad_ci.blocks)

        # Standalone unbacked 0.004 without \pm MUST STILL be blocked
        standalone = r"\begin{document} Random unbacked value 0.004 appears here. \end{document}"
        rep_standalone = gate.check_text(standalone, ledger)
        self.assertTrue(rep_standalone.blocks)

    def test_multifile_project_resolution_cycle_protection_and_error_location(self) -> None:
        root_tex = REPO_ROOT / "examples" / "multifile_paper" / "main.tex"
        ledger = Ledger.load(REPO_ROOT / "examples" / "multifile_paper" / "ledger.json")

        graph = discover_project_files(root_tex, recursive=True)
        self.assertEqual(len(graph.tex_files), 4)
        self.assertIn("tab:multifile_main", graph.defined_labels)
        self.assertIn("pineau2021", graph.defined_bib_keys)

        rep = gate_project(root_tex, ledger, recursive=True)
        self.assertTrue(rep.passed, rep.to_dict())
        self.assertEqual(rep.numerals_gated, 11)
        self.assertEqual(rep.badge().status, "VERIFIED")

        # Cycle protection + child-file untraced error pinpointing
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            (t / "a.tex").write_text(r"\begin{document} \input{b} \end{document}", encoding="utf-8")
            (t / "b.tex").write_text(r"\input{a} Hallucinated gain 91.23\%.", encoding="utf-8")
            cyc_graph = discover_project_files(t / "a.tex", recursive=True)
            self.assertEqual(len(cyc_graph.tex_files), 2)
            cyc_rep = gate_project(t / "a.tex", ledger, recursive=True)
            self.assertTrue(cyc_rep.blocks)
            self.assertEqual(cyc_rep.untraced_count, 1)
            self.assertTrue(cyc_rep.files[1].manuscript_path.endswith("b.tex"))
            self.assertIn("b.tex", cyc_rep.format_github_annotations())

    def test_numberbank_toml_config_and_py310_fallback_parser(self) -> None:
        sample_toml = """
        # Comment line
        [numberbank]
        manuscript = "main.tex"
        ledger = "ledger.json"
        bib = ["a.bib", "b.bib"]
        d_min = 2
        recursive = true
        check_structural = false
        extra_exempt_commands = ["mybox", "customrule"]
        """
        parsed_fallback = _minimal_toml_loads(sample_toml)
        self.assertEqual(parsed_fallback["numberbank"]["manuscript"], "main.tex")
        self.assertEqual(parsed_fallback["numberbank"]["bib"], ["a.bib", "b.bib"])
        self.assertEqual(parsed_fallback["numberbank"]["d_min"], 2)
        self.assertIs(parsed_fallback["numberbank"]["check_structural"], False)

        cfg = load_config(REPO_ROOT / "examples" / "multifile_paper" / "numberbank.toml")
        self.assertEqual(cfg.manuscript, "main.tex")
        self.assertTrue(cfg.recursive)

        # Zero-flag `numberbank check` inside directory with numberbank.toml
        old_cwd = os.getcwd()
        try:
            os.chdir(REPO_ROOT / "examples" / "multifile_paper")
            self.assertEqual(cli_main(["check"]), 0)
        finally:
            os.chdir(old_cwd)

    def test_migrate_manuscript_and_audit_repository(self) -> None:
        ledger = Ledger(name="mig_test")
        ledger.record("metrics/acc", 0.8084, Provenance.REAL_DATA, dtype=DType.FLOAT)
        ledger.record("metrics/f1", 0.8421, Provenance.REAL_DATA, dtype=DType.PCT)
        ledger.record("dataset/n", 10000, Provenance.REAL_DATA, dtype=DType.INT)

        draft = r"""\begin{document}
Our model gets 0.81 accuracy and 84.21\% F1 on 10000 test items.
In conclusion we truncated it to 0.80 accuracy.
\end{document}"""
        res = migrate_manuscript(draft, ledger, filename="draft.tex")
        self.assertEqual(len(res.replacements), 3)
        self.assertIn(r"\nb[2]{metrics/acc}", res.migrated_source)
        self.assertIn(r"\nbpct[2]{metrics/f1}", res.migrated_source)
        self.assertIn(r"\nb{dataset/n}", res.migrated_source)
        self.assertEqual(len(res.issues), 1)
        self.assertEqual(res.issues[0].diagnosis.category, "rounding_drift_1ulp")
        self.assertIn("--- a/draft.tex", res.unified_diff)

        # Audit repository on mixed wired + unwired workspace
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p_wired = root / "p1_wired"
            p_wired.mkdir()
            ledger.save(p_wired / "ledger.json")
            (p_wired / "main.tex").write_text(r"\begin{document} Acc 0.81. \end{document}", encoding="utf-8")

            p_unwired = root / "p2_unwired"
            p_unwired.mkdir()
            (p_unwired / "paper.tex").write_text(
                r"\begin{document} TODO finish section with 0.99 score. \end{document}", encoding="utf-8"
            )

            rep = audit_repository(root)
            self.assertEqual(rep.n_repo, 2)
            self.assertEqual(rep.n_wired, 1)
            self.assertEqual(rep.n_wired_clean, 1)
            self.assertEqual(rep.papers[1].status, "UNWIRED_HYGIENE_ISSUES")
            self.assertEqual(rep.papers[1].placeholder_count, 1)

    def test_booktabs_and_provenance_table_generators_self_gate(self) -> None:
        ledger = Ledger.load(REPO_ROOT / "examples" / "multifile_paper" / "ledger.json")
        tbl_tex = generate_booktabs_table(
            ledger, prefix="models", decimals=3, pct_decimals=2, bold_best=True, include_ci=True
        )
        # Higher accuracy (0.808), lower latency (12.400), higher macro_f1 (84.21%) must all be bolded!
        self.assertIn(r"\mathbf{0.808 \pm 0.004}", tbl_tex)
        self.assertIn(r"\mathbf{12.400 \pm 0.250}", tbl_tex)
        self.assertIn(r"\mathbf{84.21 \pm 0.31\%}", tbl_tex)

        # The generated expanded table itself must PASS NumberBankGate with 0 untraced numerals!
        wrapped = "\\begin{document}\n" + tbl_tex + "\n\\end{document}\n"
        gate = NumberBankGate()
        rep = gate.check_text(wrapped, ledger)
        self.assertTrue(rep.passed, rep.to_dict())

        prov_tex = generate_provenance_table(ledger)
        self.assertIn("models/ours/accuracy", prov_tex)
        self.assertIn("SYNTH\\_GT", prov_tex)

    def test_importers_csv_multiseed_json_jsonl_huggingface_and_dict(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ledger = Ledger(name="import_test")

            # 1. Multi-seed wide CSV -> mean +/- 95% CI
            csv_p = t / "seeds.csv"
            csv_p.write_text(
                "model,seed,accuracy,f1\n"
                "ours,1,0.80,84.0%\n"
                "ours,2,0.82,85.0%\n"
                "ours,3,0.84,86.0%\n",
                encoding="utf-8",
            )
            import_csv_metrics(csv_p, ledger, Provenance.REAL_DATA, prefix="models", aggregate_seeds=True)
            self.assertAlmostEqual(float(ledger["models/ours/accuracy"].value), 0.82, places=6)
            assert ledger["models/ours/accuracy"].ci_half_width is not None
            self.assertGreater(ledger["models/ours/accuracy"].ci_half_width, 0.0)
            self.assertEqual(ledger["models/ours/f1"].dtype, DType.PCT)

            # 2. Hugging Face trainer_state.json
            hf_p = t / "trainer_state.json"
            hf_p.write_text(
                json.dumps(
                    {
                        "epoch": 3.0,
                        "log_history": [
                            {"loss": 0.55, "step": 100},
                            {"eval_accuracy": 0.9125, "eval_loss": 0.214, "step": 200},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            import_json_metrics(hf_p, ledger, Provenance.REAL_DATA, prefix="hf")
            self.assertAlmostEqual(float(ledger["hf/eval_accuracy"].value), 0.9125, places=6)

            # 3. JSONL seed aggregation
            jl_p = t / "runs.jsonl"
            jl_p.write_text('{"score": 0.70}\n{"score": 0.74}\n', encoding="utf-8")
            import_json_metrics(jl_p, ledger, Provenance.SYNTH_GT, prefix="jl", aggregate_jsonl=True)
            self.assertAlmostEqual(float(ledger["jl/score"].value), 0.72, places=6)

            # 4. Python dict helper
            record_dict(ledger, {"eval": {"nested_n": 256, "seeds": [0.9, 0.92]}}, Provenance.REAL_DATA)
            self.assertEqual(ledger["eval/nested_n"].value, 256)
            self.assertAlmostEqual(float(ledger["eval/seeds"].value), 0.91, places=6)

    def test_boundary1_attestation_and_ledger_diff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            script = t / "train.py"
            data = t / "data.csv"
            script.write_text("print('run')\n", encoding="utf-8")
            data.write_text("x,y\n1,2\n", encoding="utf-8")

            l1 = Ledger(name="run_v1")
            l1.record("metrics/acc", 0.7942, Provenance.REAL_DATA, dtype=DType.FLOAT)
            l1.record("metrics/old_only", 10, Provenance.REAL_DATA, dtype=DType.INT)
            lp1 = l1.save(t / "ledger_v1.json")

            att_p = t / "attestation.json"
            create_attestation(lp1, scripts=[script], datasets=[data], output_path=att_p, command="python train.py")
            v_ok = verify_attestation(att_p)
            self.assertTrue(v_ok.valid, v_ok.message)

            # Tamper with script -> attestation verification MUST FAIL!
            script.write_text("print('tampered')\n", encoding="utf-8")
            v_fail = verify_attestation(att_p)
            self.assertFalse(v_fail.valid)
            self.assertTrue(any("train.py" in f for f in v_fail.mismatched_files))

            # Ledger diff v1 -> v2
            l2 = Ledger(name="run_v2")
            l2.record("metrics/acc", 0.8084, Provenance.REAL_DATA, dtype=DType.FLOAT)
            l2.record("metrics/new_key", 42, Provenance.REAL_DATA, dtype=DType.INT)
            diff = diff_ledgers(l1, l2)
            self.assertTrue(diff.has_changes)
            self.assertEqual(diff.added, ("metrics/new_key",))
            self.assertEqual(diff.removed, ("metrics/old_only",))
            self.assertEqual(len(diff.changed), 1)
            self.assertAlmostEqual(diff.changed[0].delta or 0.0, 0.0142, places=6)
            self.assertIn("+0.0142", diff.format_markdown())

    def test_v11_cli_commands_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            csv_p = t / "metrics.csv"
            csv_p.write_text("key,value,dtype\nmodels/base/acc,0.74,float\nmodels/ours/acc,0.81,float\n", encoding="utf-8")
            l1_p = t / "l1.json"
            l2_p = t / "l2.json"

            self.assertEqual(
                cli_main(["import", str(csv_p), "--ledger", str(l1_p), "--provenance", "SYNTH_GT"]), 0
            )
            self.assertEqual(
                cli_main(["import", str(csv_p), "--ledger", str(l2_p), "--provenance", "SYNTH_GT"]), 0
            )
            self.assertEqual(
                cli_main(["record", "--ledger", str(l2_p), "--key", "models/ours/acc", "--value", "0.85", "--provenance", "SYNTH_GT", "--overwrite"]),
                0,
            )
            self.assertEqual(cli_main(["diff-ledger", str(l1_p), str(l2_p), "--format", "json"]), 0)
            self.assertEqual(cli_main(["table", "--ledger", str(l1_p), "--prefix", "models"]), 0)
            self.assertEqual(cli_main(["provenance-table", "--ledger", str(l1_p)]), 0)
            self.assertEqual(
                cli_main(["attest", "--ledger", str(l1_p), "--script", str(csv_p), "-o", str(t / "att.json")]),
                0,
            )
            self.assertEqual(cli_main(["verify-attestation", str(t / "att.json")]), 0)
            self.assertEqual(
                cli_main(
                    [
                        "watch",
                        str(REPO_ROOT / "examples" / "multifile_paper" / "main.tex"),
                        "--ledger",
                        str(REPO_ROOT / "examples" / "multifile_paper" / "ledger.json"),
                        "--once",
                    ]
                ),
                0,
            )
            self.assertEqual(cli_main(["perf", "--keys", "200", "--queries", "50"]), 0)
            self.assertEqual(cli_main(["version"]), 0)


if __name__ == "__main__":
    unittest.main()
