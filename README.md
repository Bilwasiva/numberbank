<div align="center">

# NumberBank v2.0

**Cryptographic Provenance, Derived-Metric Verification, and Adversarially Hardened Integrity Gates Across Scientific Authoring Pipelines**

[![CI](https://github.com/Bilwasiva/numberbank/actions/workflows/ci.yml/badge.svg)](https://github.com/Bilwasiva/numberbank/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Bilwasiva/numberbank?color=0f766e)](https://github.com/Bilwasiva/numberbank/releases/latest)
[![Python 3.10–3.13](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue)](#installation)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20(pure%20stdlib)-brightgreen)](#installation)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![arXiv:2612.08443](https://img.shields.io/badge/arXiv-2612.08443-b31b1b.svg)](https://arxiv.org/abs/2612.08443)
[![Live 5-Tab Demo](https://img.shields.io/badge/Live%20Demo-Interactive%20Workbench-2563eb)](https://bilwasiva.github.io/numberbank/)

*Companion software & extended v2.0 benchmark for **"Mechanised Integrity Gates for Machine-Generated Papers: An Anti-Fabrication Validator and What It Caught"***
**Bilwasiva Basu Mallick** — Fisher College of Business, The Ohio State University ([NeurIPS 2026 Workshop on AI-Native Academia](https://openreview.net/forum?id=dSQdgdwXWh))

</div>

---

## Why NumberBank?

LLM-assisted writing pipelines and frantic camera-ready edits silently introduce **fabricated metrics**, **1-ULP rounding drift** (`0.8084` typed as `0.80`), **digit transpositions** (`84.21%` → `82.41%`), **narrowed `±` confidence intervals**, **swapped table cells**, and **unverified mental arithmetic** ("a 1.50× speedup"). Post-hoc screeners like `statcheck` and `GRIM` cannot verify continuous ML metrics, and naive regex scanners drown authors in false alarms on `Table 1`, `11pt`, `CIFAR-10`, and code blocks.

**NumberBank v2.0** makes untraced empirical numerals a **compile-time build error** with **zero runtime dependencies** across **LaTeX (`siunitx` + multi-file Overleaf), Markdown/Quarto (`.md`/`.qmd`), Jupyter Notebooks (`.ipynb`), and Typst (`.typ`)**:

1. **Boundary I — Cryptographic Measurement Ledger (`Ledger` + `attest`):** Write-once SHA-256 ledger (JSON + SQLite + ordered hash chain) with mandatory provenance (`REAL_DATA`, `SYNTH_GT`, `SIMULATED`), **safe AST-evaluated derived algebraic metrics** (`numberbank derive`, `\nbexpr{key}`), and Boundary I attestation bundles hashing your training scripts, datasets, and git `HEAD`.
2. **Pass 1 — Forward Keyed Resolution & Context-Anchored Source-Map (`compile` + `export-macros`):** Expands `\nb{key}`, `\nbpct{key}`, `\nbci{key}`, `\nbexpr{key}` (or Overleaf `numberbank_macros.tex`) via exact `Decimal` IEEE-754 `ROUND_HALF_EVEN` and emits a context-anchored manifest $\mathcal{M}_D$ catching single-cell collisions and multi-row table swaps.
3. **Pass 2 — Multi-Format Two-Tier AST Gate + $O(1)$ Indexed Matcher + Security Gate (`check`):** Partitions structural tokens ($\mathcal{C}_{\text{struct}}$) from empirical numerals ($\mathcal{C}_{\text{emp}}$), enforces exact IEEE-754 matching with strict `±` CI binding at up to **7,484× speedup** (`LedgerMatcherIndex`), blocks **zero-width split-token smuggling (`U+200B`)**, **Unicode numeric homoglyphs (`０.９８７`)**, and **TeX macro hijacking (`\renewcommand{\nb}`)**, and emits GitHub annotations, PR summaries, SARIF 2.1.0, **JUnit XML**, and cryptographic Tier-2 audit badges.

---

## Live 60-Second Interactive Demo

Try all 5 interactive tabs directly in your browser (no install required):
👉 **[https://bilwasiva.github.io/numberbank/](https://bilwasiva.github.io/numberbank/)**

Or run the terminal 60-second demo locally:
```bash
pip install git+https://github.com/Bilwasiva/numberbank.git
numberbank demo
```

---

## v2.0 Head-to-Head Benchmark Results (15 Papers • 1,125 Numerals • 21 Faults × 10 Benign Controls)

Every number below is executed by [`scripts/run_v2_experiments.py`](scripts/run_v2_experiments.py), cryptographically recorded in [`paper_v2/experiment_ledger.json`](paper_v2/experiment_ledger.json) (Boundary I attested in [`paper_v2/attestation.json`](paper_v2/attestation.json)), and self-gated on our expanded main-track paper [`paper_v2/main.tex`](paper_v2/main.tex) (**206/206 verified numerals, 0 untraced, 0 structural, 0 security faults**):

| Verification System | Fault Recall (315 trials) | Exact 95% CI | Benign FAR (150 trials) | Specificity | **F1-Integrity** |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Structural LaTeX Gate | 90 / 315 (28.6%) | [23.7%, 33.9%] | 0 / 150 (0.0%) | 100.0% | 44.4% |
| Post-Hoc `statcheck` + `GRIM` | 0 / 315 (0.0%) | [0.0%, 1.2%] | 0 / 150 (0.0%) | 100.0% | 0.0% |
| Naive Regex Ledger Gate | 315 / 315 *(vacuous)* | [98.8%, 100.0%] | **150 / 150 (100.0%)** | **0.0%** | **0.0%** |
| Literate Forward-Only (`\nb` only) | 90 / 315 (28.6%) | [23.7%, 33.9%] | 0 / 150 (0.0%) | 100.0% | 44.4% |
| Pass-2 AST Only *(No $\mathcal{M}_D$, No Security)* | 240 / 315 (76.2%) | [71.1%, 80.8%] | 0 / 150 (0.0%) | 100.0% | 86.5% |
| **NumberBank v2.0 (Ours)** | **315 / 315 (100.0%)** | **[98.8%, 100.0%]** | **0 / 150 (0.0%)** | **100.0%** | **100.0%** |

- **vs. Pass-2 AST Only ablation:** **+13.5 pp F1-Integrity** (McNemar $\chi^2 = 75.0$, $p = 4.71 \times 10^{-18}$; Fisher $p = 3.53 \times 10^{-25}$).
- **Scaling (`LedgerMatcherIndex` vs. linear scan, 400 queries):** **2.25 ms vs. 16,871.2 ms** at 5,000 ledger keys (**7,484.3× speedup**, **0 exact equivalence mismatches**).
- **50-Paper Workspace Hygiene Audit:** **3,755 gated numerals** audited in **0.715 s** (**14.3 ms/paper**), cleanly isolating 5/5 corrupted manuscripts.
- **Boundary I/II Security & Multi-Format Study:** **8/8 (100%)** tamper & adversarial evasion attacks intercepted; **3/3** clean pass and **3/3** mutated block across **Quarto (`.qmd`)**, **Jupyter (`.ipynb`)**, and **Typst (`.typ`)**.
- **Paper 1 Exact Reproduction (`examples/benchmark_corpus/`):** **404 gated numerals**, **62/62 (100%)** faults caught, **0/35 (0%)** benign false alarms (Fisher $p = 1.09 \times 10^{-18}$).

<p align="center">
  <img src="paper_v2/figures/baseline_comparison.svg" alt="6-System Head-to-Head Verification Comparison" width="92%" /><br/>
  <img src="paper_v2/figures/scaling_curve.svg" alt="LedgerMatcherIndex Scaling Curve" width="92%" /><br/>
  <img src="paper_v2/figures/fault_heatmap.svg" alt="21-Fault x 6-System Detection Heatmap" width="92%" />
</p>

---

## Installation & 30-Second Quickstart

NumberBank has **zero third-party runtime dependencies** (Python 3.10–3.13 standard library only):

```bash
pip install git+https://github.com/Bilwasiva/numberbank.git
```

### 1. Record measurements & derived metrics from Python
```python
from numberbank import Ledger, Provenance, DType

ledger = Ledger(forbid_llm_env=True)
ledger.record_repeated("models/ours/acc", [0.805, 0.809, 0.811, 0.807, 0.810], Provenance.REAL_DATA)
ledger.record("models/base/acc", 0.7442, Provenance.REAL_DATA)
ledger.define_derived("derived/acc_uplift", "`models/ours/acc` - `models/base/acc`", dtype=DType.FLOAT)
ledger.save("ledger.json")
```

### 2. Compile & Gate LaTeX, `siunitx`, Overleaf, Quarto, Jupyter, or Typst
```bash
# Scaffold config, ledger, Overleaf macros & GitHub Action
numberbank init

# Pass 1: expand \nb / \nbpct / \nbci / \nbexpr + emit Source-Map Manifest
numberbank compile paper.tmpl.tex --ledger ledger.json -o paper.tex --sourcemap source_map.json

# Pass 2: verify every numeral, ±CI, structure, and adversarial security (supports .tex/.md/.qmd/.ipynb/.typ)
numberbank check paper.tex --ledger ledger.json --sourcemap source_map.json --bib references.bib \
  --badge numberbank_badge.json --sarif-out numberbank.sarif --junit-out numberbank_junit.xml
```

### 3. Drop-In GitHub Action (LaTeX / Overleaf / Quarto / Jupyter / Typst)
```yaml
- name: NumberBank Integrity Gate
  uses: Bilwasiva/numberbank@v2
  with:
    manuscript: main.tex          # also supports .md, .qmd, .ipynb, .typ
    ledger: ledger.json
    sourcemap: source_map.json
    attestation: attestation.json # optional Boundary I hash verification
    bib: references.bib
    junit-path: numberbank_junit.xml
```

---

## Complete CLI Reference (21 Commands)

| Command | Purpose |
| :--- | :--- |
| `numberbank init` | Scaffold `numberbank.toml`, `ledger.json`, `numberbank_macros.tex`, and GitHub Action |
| `numberbank record` | Record a strictly typed measurement (`int`/`float`/`pct`/`bool`/`str`) with mandatory provenance |
| `numberbank derive` | Register a safely AST-evaluated algebraic formula over existing keys (`\nbexpr{key}`) |
| `numberbank import` | Ingest CSV/TSV (long or multi-seed wide), JSON, JSONL, or Hugging Face `trainer_state.json` |
| `numberbank compile` | Pass 1 forward macro expansion + context-anchored Source-Map Manifest $\mathcal{M}_D$ |
| `numberbank export-macros` | Emit pure-LaTeX `numberbank_macros.tex` for zero-friction Overleaf sync |
| `numberbank check` | Pass 2 AST + IEEE-754 + `±` CI + Structural + Security gate (`text`/`json`/`github`/`sarif`/`junit`) |
| `numberbank watch` | Live-watch a manuscript tree and ledger, re-gating automatically on save |
| `numberbank migrate` | Auto-rewrite hand-typed numerals in legacy drafts into `\nb{key}` macros + unified diff |
| `numberbank audit-repo` | Stage I + II workspace audit across multi-paper repositories |
| `numberbank table` | Generate publication-ready `booktabs` LaTeX tables with automatic best-in-column bolding & `±` CIs |
| `numberbank provenance-table` | Auto-generate Appendix A per-key cryptographic provenance table |
| `numberbank attest` / `verify-attestation` | Create & verify Boundary I cryptographic attestation bundles (ledger + scripts + datasets + git `HEAD`) |
| `numberbank diff-ledger` | Exact numeric & provenance diff between experiment runs (e.g., rebuttal re-runs) |
| `numberbank verify-ledger` | Verify entry SHA-256 hashes, root digest, and derived-formula consistency |
| `numberbank demo` | Run the 60-second live anti-fabrication & rounding-drift terminal demo |
| `numberbank benchmark` | Run the Paper 1 exact 13-fault × 7-benign benchmark (`examples/benchmark_corpus/`) |
| `numberbank compare-baselines` | Run the v2.0 6-system head-to-head benchmark (21 faults × 10 benign controls + SVG export) |
| `numberbank plot` | Render zero-dependency publication SVG vector charts from experiment results JSON |
| `numberbank perf` / `version` | Benchmark `LedgerMatcherIndex` speedup and print version/citation metadata |

---

## Documentation & Strategy Guides
- **Expanded Main-Track Self-Gated Manuscript:** [`paper_v2/main.tex`](paper_v2/main.tex) ([template](paper_v2/main.tmpl.tex), [181-key ledger](paper_v2/experiment_ledger.json), [Boundary I attestation](paper_v2/attestation.json), [Appendix A provenance table](paper_v2/appendix_provenance.tex))
- **Overleaf & Multi-Format Integration:** [`docs/OVERLEAF_INTEGRATION.md`](docs/OVERLEAF_INTEGRATION.md)
- **Flagship Venue Roadmap:** [`docs/VENUE_ROADMAP.md`](docs/VENUE_ROADMAP.md)
- **No-Fee Speaking & Open-Source Launch Playbook:** [`docs/SPEAKING_AND_LAUNCH_PLAYBOOK.md`](docs/SPEAKING_AND_LAUNCH_PLAYBOOK.md)

## Citation

```bibtex
@inproceedings{mallick2026numberbank,
  author    = {Basu Mallick, Bilwasiva},
  title     = {Mechanised Integrity Gates for Machine-Generated Papers: An Anti-Fabrication Validator and What It Caught},
  booktitle = {NeurIPS 2026 Workshop on AI-Native Academia},
  year      = {2026},
  note      = {arXiv:2612.08443},
  url       = {https://github.com/Bilwasiva/numberbank}
}
```
