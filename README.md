# NumberBank: Mechanised Integrity Gates for LaTeX Research Papers

[![CI](https://github.com/Bilwasiva/numberbank/actions/workflows/ci.yml/badge.svg)](https://github.com/Bilwasiva/numberbank/actions/workflows/ci.yml)
[![Live 60s Demo](https://img.shields.io/badge/Live%20Demo-Try%20in%20Browser-0ea5e9)](https://bilwasiva.github.io/numberbank/)
[![Release](https://img.shields.io/github/v/release/Bilwasiva/numberbank)](https://github.com/Bilwasiva/numberbank/releases/latest)
[![NeurIPS 2026 Workshop](https://img.shields.io/badge/NeurIPS%202026-AI--Native%20Academia-blueviolet)](https://neurips.cc/virtual/2026/166251)
[![arXiv:2612.08443](https://img.shields.io/badge/arXiv-2612.08443-b31b1b.svg)](https://arxiv.org/abs/2612.08443)
[![OpenReview](https://img.shields.io/badge/OpenReview-dSQdgdwXWh-8c1b13)](https://openreview.net/forum?id=dSQdgdwXWh)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](pyproject.toml)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20Runtime-brightgreen.svg)](pyproject.toml)

> **A build-blocking compiler gate for scientific papers.**
> Every empirical numeral (and `±` 95% confidence interval) in your single- or multi-file LaTeX/Overleaf manuscript must trace deterministically to a cryptographic experiment ledger under exact IEEE-754 round-half-to-even semantics — or compilation is blocked.
>
> **[▶ Try the 4-Tab Interactive Live Workbench in Your Browser](https://bilwasiva.github.io/numberbank/)** · **[📄 Read the Paper (arXiv:2612.08443)](https://arxiv.org/abs/2612.08443)**

---

## Why NumberBank?

LLM drafting assistants, rushed camera-ready edits, and rebuttal re-runs introduce silent numeric defects that `pdflatex` and `chktex` **never** catch:

| Failure Mode | Standard LaTeX Compiler | NumberBank Gate |
| :--- | :---: | :---: |
| LLM hallucinates `+23.7%` latency reduction in abstract | Blind (0/32) | **Blocked (32/32)** |
| Silent 1-ULP rounding drift (`0.8084` → `0.80` instead of IEEE-754 `0.81`) | Blind (0/5) | **Blocked (5/5)** |
| Digit transposition in Table 1 (`84.21%` → `82.41%`) | Blind (0/4) | **Blocked (4/4)** |
| Stale abstract numbers after re-running experiments | Blind (0/5) | **Blocked (5/5)** |
| Faked or drifted `±` confidence interval half-widths | Blind | **Blocked** |
| Structural LaTeX faults (braces, math, cross-file refs, missing bib, `TODO`/`TBD`) | Caught (30/30) | **Blocked (30/30)** |
| Benign edits (`%` comments with numbers, `0.92\textwidth`, citation reorder, `\emph{}`) | Pass | **0 False Alarms (0/35)** |

**Verified empirical results ([arXiv:2612.08443](https://arxiv.org/abs/2612.08443)):**
- **Overall fault detection:** `62/62 = 1.000` (exact Clopper-Pearson 95% CI `[0.9422, 1.0000]`, $p = 2.17 \times 10^{-19}$)
- **Numeric anti-fabrication uplift over structural checking:** `+1.000` (`32/32` vs. `0/32`, Fisher's exact $p = 1.09 \times 10^{-18}$, McNemar $\chi^2 = 32.0$, $p = 1.54 \times 10^{-8}$)
- **Benign edit false-alarm rate:** `0/35 = 0.000` (exact Clopper-Pearson 95% CI `[0.0000, 0.1000]`)
- **Indexed Matcher Throughput (`v1.1.0`):** **~54× faster** than linear scan on 1,000-key ledgers via O(1) bucketed `LedgerMatcherIndex` (`numberbank perf`).

---

## 60-Second Live Demo

```bash
pip install git+https://github.com/Bilwasiva/numberbank.git
numberbank demo
```

Or open the **[Interactive 4-Tab Browser Workbench](https://bilwasiva.github.io/numberbank/)** with zero installation (Live 60s Gate, Auto-Migrator, Booktabs/Ledger Diff Studio, and Exact Clopper-Pearson Calculator).

---

## Full End-to-End Researcher Workflow (`v1.1.0`)

### 1. Capture metrics directly from Python, CSV, JSON, or Hugging Face logs (Boundary I)

```python
from numberbank import Ledger, Provenance, DType, record_dict

ledger = Ledger(name="my_paper", forbid_llm_env=True)
ledger.record("models/ours/accuracy", 0.8084, Provenance.REAL_DATA, dtype=DType.FLOAT, ci_half_width=0.0042)
ledger.record("models/ours/macro_f1", 0.8421, Provenance.REAL_DATA, dtype=DType.PCT, ci_half_width=0.0031)
ledger.record("dataset/n_samples", 10000, Provenance.REAL_DATA, dtype=DType.INT)
ledger.save("results/ledger.json", sqlite_path="results/ledger.db")
```

Or import directly from multi-seed CSVs, Hugging Face `trainer_state.json`, W&B, or MLflow exports:
```bash
# Auto-computes mean +/- exact 95% CI across repeated seed rows!
numberbank import results/seeds.csv --ledger results/ledger.json --provenance REAL_DATA --prefix models --aggregate-seeds
```

Seal **Boundary I** (script + dataset + `git HEAD` + ledger SHA-256) into a verifiable attestation bundle:
```bash
numberbank attest --ledger results/ledger.json --script train.py --data data/test.csv -o results/attestation.json
```

### 2. Auto-Migrate Existing Drafts & Generate Publication-Ready Tables

Already have a hand-typed LaTeX draft? Migrate it into keyed `\nb{key}` macros (and catch pre-existing rounding drift immediately):
```bash
numberbank migrate paper/draft.tex --ledger results/ledger.json -o paper/main.tmpl.tex --diff
```

Auto-generate publication-ready `booktabs` tables (best-in-column automatically bolded + `±` 95% CI) and **Appendix A Provenance Audit tables**:
```bash
numberbank table --ledger results/ledger.json --prefix models --ci -o paper/tables/main_table.tex
numberbank provenance-table --ledger results/ledger.json -o paper/tables/appendix_provenance.tex
```

For **Overleaf** (zero custom compiler needed):
```bash
numberbank export-macros --ledger results/ledger.json -o paper/numberbank_macros.tex
```
See [`docs/OVERLEAF_INTEGRATION.md`](docs/OVERLEAF_INTEGRATION.md) and [`examples/overleaf_template/`](examples/overleaf_template/).

### 3. Gate Single- or Multi-File Papers Locally, in Live Watch Mode, or in GitHub Actions (Boundary II)

**Multi-File Paper (`\input`/`\include`/`\subfile` with cross-file `\label`/`\ref` resolution):**
```bash
numberbank check paper/main.tex --ledger results/ledger.json --recursive --badge results/badge.json
# Or with numberbank.toml configured, simply:
numberbank check
# Or live-watch while writing in VS Code / Vim:
numberbank watch paper/main.tex --ledger results/ledger.json
```

**Drop-In GitHub Action (LaTeX & Overleaf GitHub Sync):**
```yaml
- uses: Bilwasiva/numberbank@v1
  with:
    manuscript: paper/main.tex
    ledger: results/ledger.json
    bib: paper/references.bib
    attestation: results/attestation.json   # optional Boundary I check
    recursive: "true"
    comment-pr: "true"
    generate-badge: "true"
```

**Rebuttal Re-Runs & Workspace Audits:**
```bash
# Exact delta table between two experiment runs
numberbank diff-ledger results/ledger_v1.json results/ledger_v2.json --format markdown

# Stage I + II audit across an entire multi-paper lab repository
numberbank audit-repo examples/benchmark_corpus
```

---

## Complete CLI Reference (18 Commands)

| Command | Purpose |
| :--- | :--- |
| `numberbank init` | Scaffold `numberbank.toml`, `ledger.json`, `numberbank_macros.tex`, and GitHub Action |
| `numberbank record` | Record a provenance-tagged scalar measurement (`REAL_DATA`/`SYNTH_GT`/`SIMULATED`) |
| `numberbank import` | Import CSV/TSV/JSON/JSONL/HuggingFace logs (with `--aggregate-seeds` 95% CI) |
| `numberbank compile` | Pass 1: expand `\nb{k}`/`\nbpct{k}`/`\nbci{k}` macros and emit Source-Map Manifest $\mathcal{M}_D$ |
| `numberbank export-macros` | Export pure-LaTeX `numberbank_macros.tex` for Overleaf |
| `numberbank check` | Pass 2: recursive multi-file AST + IEEE-754 + `±`CI + structural gate (`text`/`json`/`github`/`sarif`) |
| `numberbank watch` | Live file watcher re-gating your paper in ~2 ms on every save |
| `numberbank migrate` | Rewrite hand-typed numerals in an existing `.tex` draft into `\nb{k}` macros + unified diff |
| `numberbank audit-repo` | Stage I + II workspace audit across wired and unwired paper directories |
| `numberbank table` | Generate `booktabs` LaTeX table with automatic best-in-column bolding & `±` CIs |
| `numberbank provenance-table` | Generate Appendix A Provenance Audit LaTeX table with SHA-256 hashes |
| `numberbank attest` | Create Boundary I cryptographic attestation sealing ledger + scripts + datasets + git HEAD |
| `numberbank verify-attestation` | Verify Boundary I attestation bundle against local files |
| `numberbank diff-ledger` | Compare two experiment ledgers with exact numeric deltas and relative % change |
| `numberbank verify-ledger` | Verify SHA-256 cryptographic integrity of a JSON or SQLite ledger |
| `numberbank demo` | Run the 60-second live terminal demo |
| `numberbank benchmark` | Run the 13-fault + 7-benign adversarial mutation benchmark suite |
| `numberbank perf` | Run `LedgerMatcherIndex` throughput micro-benchmark vs. linear scan |

---

## Citation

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

## License

MIT License — see [`LICENSE`](LICENSE).
