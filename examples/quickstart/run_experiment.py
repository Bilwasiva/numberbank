"""Quickstart experiment script showing how to record measurements with NumberBank."""

from pathlib import Path
from numberbank import DType, Ledger, NumberBankCompiler, NumberBankGate, Provenance


def main() -> None:
    root = Path(__file__).parent
    ledger = Ledger(name="quickstart_ml_paper")

    # Record measurements directly from experiment execution (Boundary I)
    ledger.record(
        "metrics/accuracy",
        0.8084,
        Provenance.SYNTH_GT,
        dtype=DType.FLOAT,
        ci_half_width=0.0042,
        description="Test set accuracy across 5 seeds",
    )
    ledger.record(
        "metrics/macro_f1",
        0.8421,
        Provenance.SYNTH_GT,
        dtype=DType.PCT,
        ci_half_width=0.0031,
        description="Macro-F1 score on held-out test set",
    )
    ledger.record(
        "metrics/uplift",
        0.0642,
        Provenance.SYNTH_GT,
        dtype=DType.FLOAT,
        description="Accuracy gain over baseline",
    )
    ledger.record(
        "baseline/accuracy",
        0.7442,
        Provenance.SYNTH_GT,
        dtype=DType.FLOAT,
        description="Baseline model test accuracy",
    )
    ledger.record(
        "baseline/macro_f1",
        0.7815,
        Provenance.SYNTH_GT,
        dtype=DType.PCT,
        description="Baseline model macro-F1",
    )
    ledger.record(
        "dataset/n_samples",
        10000,
        Provenance.SYNTH_GT,
        dtype=DType.INT,
        description="Evaluation split size",
    )

    ledger.save(root / "ledger.json")

    compiler = NumberBankCompiler()
    compiler.compile_file(
        root / "paper.tmpl.tex",
        ledger,
        root / "paper.tex",
        sourcemap_path=root / "source_map.json",
    )

    # Also refresh Overleaf starter macros
    overleaf_dir = root.parent / "overleaf_template"
    compiler.export_overleaf_macros(ledger, overleaf_dir / "numberbank_macros.tex")

    gate = NumberBankGate()
    report = gate.check_file(
        root / "paper.tex",
        ledger,
        sourcemap_path=root / "source_map.json",
        bib_paths=[root / "references.bib"],
    )
    assert report.passed, f"Expected clean quickstart build, got: {report.to_dict()}"
    print(f"Quickstart built & verified: {report.numerals_gated}/{report.numerals_gated} numerals clean.")


if __name__ == "__main__":
    main()
