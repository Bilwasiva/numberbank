# NumberBank: Mechanised Integrity Gates for LaTeX Research Papers

[![CI](https://github.com/Bilwasiva/numberbank/actions/workflows/ci.yml/badge.svg)](https://github.com/Bilwasiva/numberbank/actions/workflows/ci.yml)
[![Live 60s Demo](https://img.shields.io/badge/Live%20Demo-Try%20in%20Browser-0ea5e9)](https://bilwasiva.github.io/numberbank/)
[![NeurIPS 2026 Workshop](https://img.shields.io/badge/NeurIPS%202026-AI--Native%20Academia-blueviolet)](https://neurips.cc/virtual/2026/166251)
[![arXiv:2612.08443](https://img.shields.io/badge/arXiv-2612.08443-b31b1b.svg)](https://arxiv.org/abs/2612.08443)
[![OpenReview](https://img.shields.io/badge/OpenReview-dSQdgdwXWh-8c1b13)](https://openreview.net/forum?id=dSQdgdwXWh)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](pyproject.toml)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20Runtime-brightgreen.svg)](pyproject.toml)

> **A build-blocking compiler gate for scientific papers.**
> Every empirical numeral in your LaTeX/Overleaf manuscript must trace deterministically to a cryptographic experiment ledger under exact IEEE-754 round-half-to-even semantics — or the build fails.
>
> **[▶ Try the 60-Second Interactive Live Demo in Your Browser](https://bilwasiva.github.io/numberbank/)** · **[📄 Read the Paper (arXiv:2612.08443)](https://arxiv.org/abs/2612.08443)**

---

## Why NumberBank?

LLM drafting assistants, rushed camera-ready edits, and re-run experiments introduce silent numeric defects that `pdflatex` and `chktex` **never** catch:

| Failure Mode | Standard LaTeX Compiler | NumberBank Gate |
| :--- | :---: | :---: |
| LLM hallucinates `+23.7%` latency reduction in abstract | Blind (0/32) | **Blocked (32/32)** |
| Silent 1-ULP rounding drift (`0.8084` → `0.80` instead of IEEE-754 `0.81`) | Blind (0/5) | **Blocked (5/5)** |
| Digit transposition in Table 1 (`84.21%` → `82.41%`) | Blind (0/4) | **Blocked (4/4)** |
| Stale abstract numbers after re-running experiments | Blind (0/5) | **Blocked (5/5)** |
| Structural LaTeX faults (braces, math, refs, missing bib, `TODO`/`TBD`) | Caught (30/30) | **Blocked (30/30)** |
| Benign edits (`%` comments with numbers, `0.92\textwidth`, citation reorder, `\emph{}`) | Pass | **0 False Alarms (0/35)** |

**Empirical results from [arXiv:2612.08443](https://arxiv.org/abs/2612.08443)** (5 wired manuscripts, 404 gated numerals):
- **Overall fault detection:** `62/62 = 1.000` (exact Clopper-Pearson 95% CI `[0.9422, 1.0000]`, $p = 2.17 \times 10^{-19}$)
- **Numeric anti-fabrication uplift over structural checking:** `+1.000` (`32/32` vs. `0/32`, Fisher's exact $p = 1.09 \times 10^{-18}$, McNemar $\chi^2 = 32.0$, $p = 1.54 \times 10^{-8}$)
- **Meaning-preserving benign edits false-alarm rate:** `0/35 = 0.000` (exact Clopper-Pearson 95% CI `[0.0000, 0.1000]`)

---

## 60-Second Live Demo

Install with **zero runtime dependencies** and watch NumberBank catch fabricated metrics, 1-ULP rounding drift, digit transposition, and span collisions live:

```bash
pip install git+https://github.com/Bilwasiva/numberbank.git
numberbank demo
```

Or run the full 5-manuscript, 13-fault + 7-benign adversarial benchmark suite in under 2 seconds:

```bash
numberbank benchmark examples/benchmark_corpus --seeds 3
```

---

## Quickstart (3 Steps — Works with Local LaTeX & Overleaf)

### 1. Record measurements from your experiment script (Boundary I)

```python
from numberbank import Ledger, Provenance, DType

ledger = Ledger(name="my_paper", forbid_llm_env=True)
ledger.record("metrics/accuracy", 0.8084, Provenance.REAL_DATA, dtype=DType.FLOAT, ci_half_width=0.0042)
ledger.record("metrics/macro_f1", 0.8421, Provenance.REAL_DATA, dtype=DType.PCT, ci_half_width=0.0031)
ledger.record("dataset/n_samples", 10000, Provenance.REAL_DATA, dtype=DType.INT)
ledger.save("results/ledger.json")
```

Every call to `ledger.record()` enforces mandatory provenance (`REAL_DATA`, `SYNTH_GT`, or `SIMULATED`), rejects invalid classes immediately, captures runtime telemetry, and seals every entry with a tamper-evident **SHA-256 digest**.

### 2. Bind numerals into your manuscript (Pass 1 — Local Template or Overleaf)

**Option A — Overleaf (Zero Custom Compiler Required):**
```bash
numberbank export-macros --ledger results/ledger.json -o paper/numberbank_macros.tex
```
Then add `\input{numberbank_macros}` to your Overleaf preamble and write `\nb{metrics/accuracy}`, `\nbpct{metrics/macro_f1}`, or `$\nbci{metrics/accuracy}$`. See [`docs/OVERLEAF_INTEGRATION.md`](docs/OVERLEAF_INTEGRATION.md) and [`examples/overleaf_template/`](examples/overleaf_template/).

**Option B — Local Template Compilation + Source-Map Manifest ($\mathcal{M}_D$):**
```bash
numberbank compile paper/main.tmpl.tex --ledger results/ledger.json -o paper/main.tex --sourcemap paper/source_map.json
```

### 3. Enforce the Reverse AST Anti-Fabrication Gate (Pass 2 — CLI & GitHub Action)

**CLI:**
```bash
numberbank check paper/main.tex \
  --ledger results/ledger.json \
  --sourcemap paper/source_map.json \
  --bib paper/references.bib \
  --badge results/numberbank_badge.json
```

**GitHub Action (Drop-in 6 Lines for Any Paper Repo or Overleaf Git Sync):**
```yaml
- uses: Bilwasiva/numberbank@v1
  with:
    manuscript: paper/main.tex
    ledger: results/ledger.json
    bib: paper/references.bib
    comment-pr: "true"
    generate-badge: "true"
```

When a PR introduces a hallucinated metric, 1-ULP rounding drift, or stale abstract number, the GitHub Action annotates the exact `.tex` line, posts a structured audit table on the PR, emits SARIF 2.1.0, and **blocks the merge**. Clean builds automatically emit a cryptographic **Tier-2 Reviewer Audit Badge** (`Ledger-Verified Numerals`).

---

## Formal Specification Implemented

NumberBank implements every formal definition and proposition in [`arXiv:2612.08443v1`](https://arxiv.org/abs/2612.08443):

1. **Definition 1 (`numberbank.ledger`)** — Cryptographic Measurement Ledger $\mathcal{L}$ of strictly typed 6-tuples $\langle k_m, v_m, \tau_m, c_m, \sigma_m, \eta_m \rangle$ with JSON & SQLite persistence and SHA-256 integrity verification.
2. **Definition 2 (`numberbank.compiler` & `numberbank.ast_lexer`)** — Two-pass verification: Pass 1 forward macro expansion with context-anchored Source-Map Manifest $\mathcal{M}_D$, and Pass 2 full LaTeX AST lexing (`Eq. 2`).
3. **Definition 3 (`numberbank.matcher`)** — Exact IEEE-754 `ROUND_HALF_EVEN` canonical numeric equivalence (`Eq. 3`) using arbitrary-precision `decimal.Decimal`, eliminating binary floating-point artifacts.
4. **Definition 4 (`numberbank.ast_lexer`)** — Syntactic context partitioning into Exempted Structural Context ($\mathcal{C}_{\text{struct}}$) vs. Strictly Gated Empirical Context ($\mathcal{C}_{\text{emp}}$), guaranteeing **Proposition 1** (zero false alarms on meaning-preserving edits).
5. **Structural Gate & Adversarial Harness (`numberbank.structural`, `numberbank.benchmark`, `numberbank.stats`)** — All 13 adversarial fault operators (7 numeric + 6 structural), all 7 benign edit controls, structural-only baseline, exact Clopper-Pearson 95% CIs, Fisher's exact test, McNemar $\chi^2$, and Newcombe-Wilson uplift CIs.

---

## CLI Reference

| Command | Purpose |
| :--- | :--- |
| `numberbank init` | Scaffold `ledger.json`, `numberbank_macros.tex`, and `.github/workflows/numberbank.yml` |
| `numberbank record` | Record a provenance-tagged metric from CLI/bash pipelines |
| `numberbank compile` | Pass 1: expand `\nb{k}` macros and emit `source_map.json` |
| `numberbank export-macros` | Export pure-LaTeX `numberbank_macros.tex` for Overleaf |
| `numberbank check` | Pass 2: run AST + IEEE-754 + structural gate (`text`, `json`, `github`, `sarif`) |
| `numberbank verify-ledger` | Verify Boundary I SHA-256 hashes of a JSON or SQLite ledger |
| `numberbank demo` | Run the 60-second live terminal demo |
| `numberbank benchmark` | Run the 13-fault + 7-benign adversarial mutation benchmark suite |

---

## Citation

If you use NumberBank in your lab, paper, or conference review workflow, please cite:

```bibtex
@inproceedings{mallick2026numberbank,
  title     = {Mechanised Integrity Gates for Machine-Generated Papers: An Anti-Fabrication Validator and What It Caught},
  author    = {Basu Mallick, Bilwasiva},
  booktitle = {NeurIPS 2026 Workshop on AI-Native Academia: Authorship, Peer Review, and Conference Governance under AI},
  year      = {2026},
  eprint    = {2612.08443},
  archivePrefix = {arXiv},
  primaryClass  = {cs.AI},
  url       = {https://arxiv.org/abs/2612.08443}
}
```

---

## License

MIT License — see [`LICENSE`](LICENSE).
