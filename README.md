<div align="center">

# NumberBank v4.0

**End-to-End Cryptographic Preregistration, Table Algebra, Statistical Forensics, and Cross-Modal Integrity Gates for Scientific Papers (Boundaries 0–V)**

[![CI](https://github.com/Bilwasiva/numberbank/actions/workflows/ci.yml/badge.svg)](https://github.com/Bilwasiva/numberbank/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Bilwasiva/numberbank?color=0f766e)](https://github.com/Bilwasiva/numberbank/releases/latest)
[![Python 3.10–3.13](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue)](#installation--30-second-quickstart)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20(pure%20stdlib)-brightgreen)](#installation--30-second-quickstart)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![arXiv:2612.08443](https://img.shields.io/badge/arXiv-2612.08443-b31b1b.svg)](https://arxiv.org/abs/2612.08443)
[![Live 7-Tab Demo](https://img.shields.io/badge/Live%20Demo-7--Tab%20Workbench-2563eb)](https://bilwasiva.github.io/numberbank/)

*Companion software & flagship v4.0 six-boundary compiler extending **"Mechanised Integrity Gates for Machine-Generated Papers: An Anti-Fabrication Validator and What It Caught"***
**Bilwasiva Basu Mallick** — Fisher College of Business, The Ohio State University ([NeurIPS 2026 Workshop on AI-Native Academia](https://openreview.net/forum?id=dSQdgdwXWh))

</div>

---

## Why NumberBank v4.0?

Value-level cryptographic ledger tracing alone (including our own `v3.0.0`) still leaves **12 ledger-consistent scientific integrity failure modes** unguarded—attacks where every single numeral literally appears in `ledger.json`, yet the paper misleads readers via LLM seed cherry-picking, COMPare outcome switching, deceptive `\textbf` highlighting, inconsistent table means or F1 scores, impossible upstream statistics, Unicode Bidirectional Trojan Source overrides (CVE-2021-42574), or table–prose–rebuttal contradictions.

**NumberBank v4.0** closes all **six verification boundaries (Boundaries 0–V)** in 100% pure Python stdlib—while running **2.13×–2.94× faster** than unoptimized `v3.0.0` even with all three new verification engines active:

0. **Boundary 0 — Cryptographic Preregistration & Anti-Cherry-Picking Gate (`preregister.py`, `preregister`, `verify-prereg`):** Locks primary metrics, baselines, minimum seeds $K_{\min}$, and directional hypotheses into a SHA-256 commitment (`prereg.json`) paired with an append-only hash-chained execution log (`run_log.jsonl`) and Bonferroni adjustment—blocking post-hoc plan tampering, deleted trials, COMPare outcome switching, LLM p-hacking seed omission, and undisclosed hypothesis reversals.
1. **Boundary I — Cryptographic Measurement Ledger & Attestation (`ledger.py`, `attest`, `derive`):** Write-once SHA-256 ledger (JSON + SQLite + ordered hash chain) with mandatory provenance (`REAL_DATA`, `SYNTH_GT`, `SIMULATED`), AST-evaluated derived expressions (`\nbexpr{key}`), and **10.07× faster $O(N)$ ledger writes** (eliminating legacy $O(N^2)$ digest-per-write overhead and site-packages re-probing).
2. **Boundary II — Two-Pass AST Partitioner, IEEE-754 Matcher & Security/Bidi Gate (`compile`, `check`, `fix`):** Partitions structural tokens from empirical numerals across **LaTeX/`siunitx`, Overleaf, Markdown/Quarto, Jupyter, and Typst**, matches exact IEEE-754 `ROUND_HALF_EVEN` + strict `±` CI binding at **1,771.3× indexed speedup** (5,000 keys, 0 mismatches), blocks zero-width smuggling, Unicode numeric homoglyphs, **CVE-2021-42574 Bidirectional Trojan Source overrides** (`U+202A`–`U+202E`, `U+2066`–`U+2069`), and macro hijacking, and repairs drifted spans deterministically via `numberbank fix`.
3. **Boundary III — LaTeX Table Algebra, Pure-Python Statistical Forensics & Standalone Ledger-Free Reviewer Mode (`table_algebra.py`, `forensics.py`, `claims.py`, `numberbank forensics`):**
   - **Table Algebra:** Deterministically checks deceptive `\textbf` highlighting on non-best rows, `Mean`/`Total` summary arithmetic, `Share (%)` partition sums, $F_1(P,R)$ harmonic-mean ULP intervals, and domain axioms (e.g., `Accuracy > 100%`, negative latency).
   - **Pure-Python Statistical Forensics:** Implements exact regularized incomplete beta and upper incomplete gamma functions in stdlib Python for Student's-$t$, $F$, $\chi^2$, Pearson $r$, and $z$ p-value verification plus **GRIM**, **GRIMMER sum-of-squares parity**, and **discrete SPRITE bounds**.
   - **Zero-Ledger Reviewer Mode (`numberbank forensics paper.tex|paper.pdf`):** Runs on **ANY** paper without `ledger.json`—catching **40.5% of all 42 adversarial fault classes at 0.0% FAR (57.6% F1-Integrity)**, outperforming both legacy `statcheck + GRIM` (`0.0%`) and ledger-equipped `Pass-2 AST Only` (`55.2%`)!
4. **Boundary IV — Vector Figure Tufte Lie-Factor & Cross-Modal Table–Prose–Figure–Rebuttal Graph (`figure_gate.py`, `cross_modal.py`, `check-figure`, `check-rebuttal`):** Audits PGFPlots axes/coordinates, SVG bar geometry & Tufte Lie Factor, links table `"Ours"` metrics to prose and SVG labels, and gates companion Markdown/LaTeX rebuttals and appendices against the primary ledger.
5. **Boundary V — RFC-6962 Selective-Disclosure Merkle Receipts & Compiled Binary PDF Auditor (`merkle.py`, `pdf_audit.py`, `merkle-prove`, `verify-proof`, `check-pdf`):** Proves disclosed paper metrics offline (**0.423 ms** at depth 13 / 5,000 keys) while hiding proprietary runs, and audits rendered `.pdf` files directly via pure-Python `zlib` FlateDecode extraction.

---

## Live 7-Tab Interactive Workbench (No Install Required)

Try the **Live 60s Gate**, **Auto-Migrator**, **Diff & Booktabs**, **Paper 1 Stats**, **Security Evasion Lab**, **v3.0 Claims/Lie-Factor/Merkle Lab**, and **NEW Tab 7: v4.0 Boundary 0 Cherry-Pick Simulator, Live GRIM/GRIMMER/SPRITE & $t$-Test Calculator, and LaTeX Table Algebra Auditor** in your browser:
👉 **[https://bilwasiva.github.io/numberbank/](https://bilwasiva.github.io/numberbank/)**

Or run the terminal demo locally:
```bash
pip install git+https://github.com/Bilwasiva/numberbank.git
numberbank demo
```

---

## v4.0 Head-to-Head Benchmark Results (10 Systems • 42 Faults × 15 Benign Controls • 8,550 Evaluations)

Every number below is genuinely executed by [`scripts/run_v4_experiments.py`](scripts/run_v4_experiments.py), cryptographically recorded in [`paper_v4/experiment_ledger.json`](paper_v4/experiment_ledger.json) (**403 keys**, Merkle root `cdf4235a52238c09...`), **self-preregistered** in [`paper_v4/prereg.json`](paper_v4/prereg.json), Boundary I attested in [`paper_v4/attestation.json`](paper_v4/attestation.json), selectively disclosed in [`paper_v4/merkle_receipt.json`](paper_v4/merkle_receipt.json), and self-gated on [`paper_v4/main.tex`](paper_v4/main.tex) (**343/343 verified numerals, 0 faults across Boundaries 0–V**):

| Verification System | Fault Recall (630 trials) | Exact 95% CI | Benign FAR (225 trials) | Specificity | **F1-Integrity** |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Structural LaTeX Gate | 90 / 630 (14.3%) | [11.6%, 17.3%] | 0 / 225 (0.0%) | 100.0% | 25.0% |
| Post-Hoc `statcheck` + `GRIM` | 0 / 630 (0.0%) | [0.0%, 0.6%] | 0 / 225 (0.0%) | 100.0% | 0.0% |
| Naive Regex Ledger Gate | 630 / 630 *(vacuous)* | [99.4%, 100.0%] | **225 / 225 (100.0%)** | **0.0%** | **0.0%** |
| Literate Forward-Only (`\nb` only) | 90 / 630 (14.3%) | [11.6%, 17.3%] | 0 / 225 (0.0%) | 100.0% | 25.0% |
| Fuzzy Tolerance Gate (`±2%`) | 176 / 630 (27.9%) | [24.5%, 31.6%] | 0 / 225 (0.0%) | 100.0% | 43.7% |
| Pass-2 AST Only *(Ledger-Equipped)* | 240 / 630 (38.1%) | [34.3%, 42.0%] | 0 / 225 (0.0%) | 100.0% | 55.2% |
| **NumberBank v4.0 Forensics-Only *(Ledger-Free!)*** | **255 / 630 (40.5%)** | **[36.6%, 44.4%]** | **0 / 225 (0.0%)** | **100.0%** | **57.6%** |
| NumberBank v2.0 | 315 / 630 (50.0%) | [46.0%, 54.0%] | 0 / 225 (0.0%) | 100.0% | 66.7% |
| NumberBank v3.0 *(Prior SOTA)* | 450 / 630 (71.4%) | [67.7%, 74.9%] | 0 / 225 (0.0%) | 100.0% | 83.3% |
| **NumberBank v4.0 (Ours — Boundaries 0–V)** | **630 / 630 (100.0%)** | **[99.4%, 100.0%]** | **0 / 225 (0.0%)** | **100.0%** | **100.0%** |

- **vs. NumberBank v3.0 (Prior SOTA):** **+16.7 pp F1-Integrity** (+28.6 pp recall, McNemar $\chi^2 = 180.0$, $p = 4.85 \times 10^{-41}$).
- **Standalone Zero-Ledger Reviewer Mode (`numberbank forensics`):** **255/630 (40.5% recall, 0/225 FAR, 57.6% F1-Integrity)** — beating BOTH legacy `statcheck + GRIM` (`0.0%`) AND ledger-equipped `Pass-2 AST Only` (`55.2%`) without needing `ledger.json`!
- **Hot-Path Systems Optimization Speedup (vs. Pre-Opt `v3.0`):** Single paper (`paper_v3/main.tex`) drops **52.99 ms → 17.82 ms (2.97× parity)** and **24.87 ms (2.13× full v4.0)**; 15-paper corpus drops **374.96 ms → 89.60 ms (4.18× parity)** and **127.72 ms (2.94× full v4.0)**; `Ledger.record()` 1,000 keys speeds up **10.07×**; `LedgerMatcherIndex` hits **1,771.3×** at 5,000 keys (0 mismatches).
- **Boundary 0, Forensics, Real arXiv PDF & Cross-Modal Deep Dives:** Boundary 0 blocks **5/5** attacks (including top-3-of-10 cherry-picking bias `+0.0083`); real published `arXiv:2612.08443v1.pdf` verifies **7/7 headline keys** with **0 ledger-free anomalies**; 20-case GRIM/GRIMMER/SPRITE/$t$/$F$/$\chi^2$/$r$/$z$ torture suite scores **12/12 caught, 0/8 FA**; Cross-Modal & Rebuttal block **3/3** contradictions; Auto-Fix repairs **60/60 (100.0%)** while refusing **15/15** fabrications; and `v4_baseline_comparison.svg` passes its own self-audit (`max |LF - 1| = 0.0011`).

<p align="center">
  <img src="paper_v4/figures/v4_baseline_comparison.svg" alt="NumberBank v4.0 10-System Head-to-Head Comparison (Self-Audited SVG)" width="94%" /><br/>
  <img src="paper_v4/figures/v4_scaling_curve.svg" alt="NumberBank v4.0 Scaling Curve (1,771x Lookup Speedup at 5,000 Keys)" width="94%" /><br/>
  <img src="paper_v4/figures/v4_fault_heatmap.svg" alt="42-Fault x 10-System Detection Heatmap (v4.0)" width="94%" />
</p>

---

## Installation & 30-Second Quickstart

NumberBank has **zero third-party runtime dependencies** (Python 3.10–3.13 standard library only):

```bash
pip install git+https://github.com/Bilwasiva/numberbank.git
```

### 1. Boundary 0 Preregister + Run + Compile + Gate (Full v4.0 Workflow)
```bash
# Boundary 0: lock primary metrics, baselines, K_min seeds & hypotheses before running experiments
numberbank preregister neurips_study \
  --metrics models/ours/acc,models/ours/f1 \
  --baselines models/base/acc \
  --min-seeds 5 \
  --hypothesis models/ours/acc:models/base/acc:higher_is_better \
  -o prereg.json

# Pass 1: expand \nb / \nbpct / \nbci / \nbexpr + emit Source-Map Manifest
numberbank compile paper.tmpl.tex --ledger ledger.json -o paper.tex --sourcemap source_map.json

# Pass 2–4: verify Boundaries 0–V (AST + IEEE-754 + Security/Bidi + Table Algebra + Forensics + Cross-Modal + Prereg)
numberbank check paper.tex --ledger ledger.json --sourcemap source_map.json --prereg prereg.json --bib references.bib

# Standalone Zero-Ledger Forensics on ANY .tex, .md, or compiled .pdf paper (no ledger.json required!)
numberbank forensics any_submitted_paper.pdf

# Audit companion OpenReview rebuttal or slides against the main paper ledger
numberbank check-rebuttal rebuttal.md --ledger ledger.json --tex paper.tex
```

### 2. Drop-In GitHub Action (`Bilwasiva/numberbank@v4`)
```yaml
- name: NumberBank v4.0 Six-Boundary Integrity Gate
  uses: Bilwasiva/numberbank@v4
  with:
    manuscript: main.tex          # also supports .md, .qmd, .ipynb, .typ
    ledger: ledger.json
    sourcemap: source_map.json
    prereg: prereg.json           # Boundary 0 anti-outcome-switching & anti-cherry-picking
    run-log: run_log.jsonl        # Optional hash-chained execution log
    attestation: attestation.json
    merkle-receipt: merkle_receipt.json
    figures-glob: "figures/*.svg" # Tufte Lie-Factor + bar label audit
    bib: references.bib
    junit-path: numberbank_junit.xml
```

---

## Complete CLI Reference (33 Commands)

| Command | Purpose |
| :--- | :--- |
| `numberbank preregister` | **Boundary 0:** Create SHA-256 committed `prereg.json` locking metrics, $K_{\min}$ seeds & hypotheses |
| `numberbank verify-prereg` | **Boundary 0:** Audit ledger, `run_log.jsonl` hash chain & manuscript for outcome switching or seed cherry-picking |
| `numberbank forensics` | **Standalone Zero-Ledger Auditor:** Run GRIM/GRIMMER/SPRITE, exact $t$/$F$/$\chi^2$/$r$/$z$, Table Algebra, Claims, Bidi & Cross-Modal on ANY `.tex`/`.md`/`.pdf` |
| `numberbank check-rebuttal` | **Cross-Modal Graph:** Verify companion rebuttals/appendices/slides against primary ledger + table–prose links |
| `numberbank compare-v4` | Run the **v4.0 10-system × 42-fault × 15-benign benchmark (8,550 evaluations + SVG export)** |
| `numberbank init` | Scaffold `numberbank.toml`, `ledger.json`, `numberbank_macros.tex`, and GitHub Action |
| `numberbank record` / `derive` | Record strictly typed measurements or AST-evaluated derived formulas (`\nbexpr{key}`) |
| `numberbank import` | Ingest CSV/TSV, JSON/JSONL, Hugging Face, **W&B (`--wandb`)**, **MLflow (`--mlflow`)**, or **PyTorch Lightning (`--lightning`)** |
| `numberbank compile` / `export-macros` | Pass 1 forward macro expansion + Source-Map Manifest $\mathcal{M}_D$ + pure-LaTeX Overleaf macros |
| `numberbank check` | Unified Boundaries 0–V gate (AST + IEEE-754 + `±`CI + Structural + Security/Bidi + Claims + Figures + Table Algebra + Forensics + Cross-Modal + `--prereg` + `--merkle-receipt`) |
| `numberbank fix` | Deterministic quick-fix auto-remediator repairing drifted numerals & bound spans (`--diff`, `--apply`, `--to-macro`) |
| `numberbank check-figure` / `check-pdf` | Vector figure Tufte Lie-Factor gate (SVG & PGFPlots) + pure-Python compiled `.pdf` auditor |
| `numberbank merkle-prove` / `verify-proof` | Emit & verify offline RFC-6962 selective-disclosure Merkle provenance receipts |
| `numberbank watch` / `migrate` / `audit-repo` | Live file watcher, legacy draft `\nb{key}` migrator & multi-paper workspace auditor |
| `numberbank table` / `provenance-table` | Publication-ready `booktabs` LaTeX table generator + Appendix A provenance table |
| `numberbank attest` / `verify-attestation` | Create & verify Boundary I cryptographic attestation bundles |
| `numberbank diff-ledger` / `verify-ledger` | Exact numeric ledger diff + SHA-256 & derived-formula verification |
| `numberbank demo` / `benchmark` / `compare-baselines` / `compare-v3` | 60-second live demo + Paper 1 / v2.0 / v3.0 benchmark suites |
| `numberbank plot` / `perf` / `version` | Zero-dependency publication SVG plots, matcher micro-benchmark & citation metadata |

---

## Reproducing Tests, Benchmarks & Self-Gates

```bash
# Install editable (zero runtime dependencies; Python 3.10–3.13 stdlib only)
pip install -e .

# 1. Run full unit & integration test suite (53 tests)
python -m unittest discover -s tests -v

# 2. Verify all committed paper_v4/ artifacts across Boundaries 0–V
numberbank verify-ledger paper_v4/experiment_ledger.json
numberbank verify-prereg paper_v4/prereg.json --ledger paper_v4/experiment_ledger.json --manuscript paper_v4/main.tex
numberbank verify-attestation paper_v4/attestation.json
numberbank verify-proof paper_v4/merkle_receipt.json
numberbank check-figure paper_v4/figures/v4_baseline_comparison.svg --ledger paper_v4/experiment_ledger.json
numberbank forensics paper_v4/main.tex
numberbank check paper_v4/main.tex --ledger paper_v4/experiment_ledger.json --sourcemap paper_v4/source_map.json --prereg paper_v4/prereg.json --bib paper_v4/references.bib

# 3. Re-execute the 7-experiment v4.0 benchmark harness (writes paper_v4/ artifacts; ~45s)
PYTHONPATH=src python3 scripts/run_v4_experiments.py
```

*Notes for independent verification:*
- `scripts/run_v4_experiments.py` checks an optional local copy of `2612.08443v1.pdf` (`REAL_PAPER1_PDF`, gracefully skipped with `"available": false` if absent). Anyone can download it from `https://arxiv.org/pdf/2612.08443v1.pdf` and audit it standalone via `numberbank forensics 2612.08443v1.pdf`.
- `PRE_OPT_V3_SINGLE_MS` (`52.993 ms`) and `PRE_OPT_V3_15PAPER_MS` (`374.959 ms`) are reference constants measured on the pre-optimization `v3.0.0` baseline on the benchmark host (`Intel Xeon @ 2.30 GHz`, 4 vCPU, 15 GiB RAM, Python `3.12.16`, Linux `6.18.65`).
- `paper_v4/experiment_results.json` records the committed run; wall-clock timings vary across hardware.

---

## Documentation, Manuscripts & Strategy Guides
- **Flagship v4.0 Self-Gated Manuscript:** [`paper_v4/main.tex`](paper_v4/main.tex) ([template](paper_v4/main.tmpl.tex), [403-key ledger](paper_v4/experiment_ledger.json), [Boundary 0 preregistration](paper_v4/prereg.json), [Boundary I attestation](paper_v4/attestation.json), [Merkle receipt](paper_v4/merkle_receipt.json), [Appendix A provenance](paper_v4/appendix_provenance.tex))
- **Frozen v3.0 & v2.0 Manuscripts:** [`paper_v3/main.tex`](paper_v3/main.tex) • [`paper_v2/main.tex`](paper_v2/main.tex)
- **Overleaf & Multi-Format Integration:** [`docs/OVERLEAF_INTEGRATION.md`](docs/OVERLEAF_INTEGRATION.md)
- **Flagship Venue Roadmap & Speaking Playbook:** [`docs/VENUE_ROADMAP.md`](docs/VENUE_ROADMAP.md) • [`docs/SPEAKING_AND_LAUNCH_PLAYBOOK.md`](docs/SPEAKING_AND_LAUNCH_PLAYBOOK.md)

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
