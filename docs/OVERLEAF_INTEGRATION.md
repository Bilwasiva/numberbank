# Overleaf + GitHub Actions Integration Guide

NumberBank works seamlessly with **Overleaf** (including free and institutional Overleaf plans) without requiring any custom TeX compiler on Overleaf servers.

## Two-Minute Setup

### Step 1: Record experiment metrics in your training/evaluation script

```python
from numberbank import Ledger, Provenance, DType

ledger = Ledger(name="my_neurips_paper")
ledger.record("metrics/accuracy", 0.8084, Provenance.REAL_DATA, dtype=DType.FLOAT, ci_half_width=0.0042)
ledger.record("metrics/macro_f1", 0.8421, Provenance.REAL_DATA, dtype=DType.PCT, ci_half_width=0.0031)
ledger.record("dataset/test_size", 10000, Provenance.REAL_DATA, dtype=DType.INT)
ledger.save("results/ledger.json")
```

### Step 2: Export pure-LaTeX Overleaf macros

```bash
numberbank export-macros --ledger results/ledger.json -o paper/numberbank_macros.tex
```

This generates pure TeX commands (`\nb{key}`, `\nbpct{key}`, `\nbci{key}`). Any typo or missing key triggers an immediate LaTeX `\PackageError` inside Overleaf.

### Step 3: Write your manuscript in Overleaf

In your `main.tex` preamble:

```latex
\input{numberbank_macros}
```

In prose or tables:

```latex
Our model reaches \nb{metrics/accuracy} accuracy (\nbpct{metrics/macro_f1} macro-F1,
95\% CI $\nbci{metrics/accuracy}$) across \nb{dataset/test_size} test samples.
```

### Step 4: Enforce Reverse AST Gating via Overleaf GitHub Sync

1. In Overleaf, open **Menu → Sync → GitHub** and link your repository.
2. Copy [`.github/workflows/numberbank-example.yml`](../.github/workflows/numberbank-example.yml) into your repo as `.github/workflows/numberbank.yml`.
3. Every time a co-author or LLM assistant pushes edits from Overleaf:
   - **Boundary I** verifies `results/ledger.json` SHA-256 cryptographic integrity.
   - **Boundary II** parses the full LaTeX AST and blocks the build if ANY free-hand unbacked number, 1-ULP rounding drift, digit transposition, broken reference, or `TODO`/`TBD` placeholder slipped into the `.tex` draft.
   - A **Tier-2 Reviewer Audit Badge** (`numberbank_badge.json`) is generated automatically for your repository README and camera-ready artifact submission.

## Ready-to-Upload Overleaf Starter Template

See [`examples/overleaf_template/`](../examples/overleaf_template/) for a complete starter project you can upload directly to Overleaf.
