# Contributing to NumberBank

Thank you for helping make scientific publishing more verifiable!

## Development Setup

NumberBank has **zero third-party runtime dependencies** and supports Python 3.10+.

```bash
git clone https://github.com/Bilwasiva/numberbank.git
cd numberbank
python3 -m pip install -e .
```

## Running Tests, Live Demo & Benchmark

```bash
# Full unit & integration suite
python3 -m unittest discover -s tests -v

# 60-second live demo (fast verification)
numberbank demo --fast

# 5-manuscript, 13-fault + 7-benign adversarial benchmark
numberbank benchmark examples/benchmark_corpus --seeds 3
```

## Design Principles

1. **Zero Runtime Dependencies:** Keep core `src/numberbank/` strictly Python standard library so CI runners and PhD labs install it in < 2 seconds with zero version conflicts.
2. **Soundness & Completeness First:** Every LaTeX AST rule change must preserve Proposition 1 (zero false alarms on benign layout/comment/citation/prose edits) and Proposition 2 (100% detection across all 13 fault classes).
3. **Provenance Discipline:** Never commit unverified numbers or synthetic benchmarks mislabeled as `REAL_DATA`. Tag every benchmark ledger honestly (`REAL_DATA`, `SYNTH_GT`, or `SIMULATED`).

## Submitting a Pull Request

1. Open an issue or branch off `main`.
2. Add unit tests covering any new LaTeX macro, edge case, or fault operator.
3. Ensure `python3 -m unittest discover -s tests -v` and `numberbank benchmark examples/benchmark_corpus` pass cleanly.
