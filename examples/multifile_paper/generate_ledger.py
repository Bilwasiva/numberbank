"""Generate cryptographic ledger.json for the multi-file LaTeX example project."""

from pathlib import Path
from numberbank import DType, Ledger, Provenance


def main() -> None:
    root = Path(__file__).parent
    ledger = Ledger(name="multifile_conference_paper")
    ledger.record("models/baseline/accuracy", 0.7442, Provenance.SYNTH_GT, dtype=DType.FLOAT, ci_half_width=0.0045, description="Baseline test accuracy")
    ledger.record("models/baseline/macro_f1", 0.7815, Provenance.SYNTH_GT, dtype=DType.PCT, ci_half_width=0.0038, description="Baseline macro-F1")
    ledger.record("models/baseline/latency_ms", 18.60, Provenance.SYNTH_GT, dtype=DType.FLOAT, ci_half_width=0.40, description="Baseline inference latency (ms)")
    ledger.record("models/ours/accuracy", 0.8084, Provenance.SYNTH_GT, dtype=DType.FLOAT, ci_half_width=0.0042, description="Ours test accuracy")
    ledger.record("models/ours/macro_f1", 0.8421, Provenance.SYNTH_GT, dtype=DType.PCT, ci_half_width=0.0031, description="Ours macro-F1")
    ledger.record("models/ours/latency_ms", 12.40, Provenance.SYNTH_GT, dtype=DType.FLOAT, ci_half_width=0.25, description="Ours inference latency (ms)")
    ledger.record("metrics/uplift", 0.0642, Provenance.SYNTH_GT, dtype=DType.FLOAT, description="Accuracy gain over baseline")
    ledger.record("dataset/n_samples", 10000, Provenance.SYNTH_GT, dtype=DType.INT, description="Evaluation split size")
    ledger.save(root / "ledger.json")
    print(f"Saved {root / 'ledger.json'} ({len(ledger)} entries, sha256={ledger.digest()[:12]}...)")


if __name__ == "__main__":
    main()
