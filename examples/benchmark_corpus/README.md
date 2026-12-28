# Synthetic Ground-Truth Benchmark Corpus (`SYNTH_GT`)

This 5-manuscript corpus (`dynafront`, `dynafront_gda`, `interp4disc`, `ttcl_replay`, `judge`)
is a deterministic **`SYNTH_GT`** reproduction benchmark constructed to match the exact
surface area (**404 gated numerals**, mean **80.800/paper**), eligibility preconditions
(**4 `digit_transposition` trials**, **3 `sign_flip` trials**), **62 adversarial fault injections**,
and **35 meaning-preserving benign edit controls** specified in Tables 4–13 of `arXiv:2612.08443v1`.

Run the complete benchmark locally in < 2 seconds:

```bash
numberbank benchmark examples/benchmark_corpus --seeds 3 --output-ledger benchmark_ledger.json
```

To benchmark your own real research corpus, point `numberbank benchmark` at your repository
directory with `--provenance REAL_DATA`.
