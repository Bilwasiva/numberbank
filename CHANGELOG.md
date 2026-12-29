# Changelog

All notable changes to **NumberBank** are documented here.

## [2.0.0] — 2026-12-28

### Major Additions & Research Milestones
- **Derived-Metric Algebraic Expression Engine (`expressions.py`, `numberbank derive`, `\nbexpr{key}`):** Closes Section 6.2 (*Derived In-Prose Arithmetic*) with a safe AST-evaluated pure-math engine (`+ - * /`, `abs`, `min`, `max`, `round_even`, `sum_prefix`, `mean_prefix`, `count_prefix`), conservative provenance inheritance (`SIMULATED > SYNTH_GT > REAL_DATA`), and automatic formula re-verification inside `Ledger.verify_integrity()`.
- **Boundary II Adversarial Security Gate (`security.py`, `Ledger.hash_chain()`):** Blocks zero-width split-token smuggling (`U+200B`–`U+200D`, `U+2060`, `U+00AD`, interior `U+FEFF`), non-ASCII Unicode numeric homoglyphs (`０-９`, fullwidth `％`), and inline TeX macro hijacking (`\renewcommand{\nb}`, `\def\nb`, `\let`).
- **Strict `±` Confidence-Interval Key Binding & Stronger Pass 1 Anchors (`gate.py`):** Prevents tampered `\pm` half-widths from falling back to collide with unrelated ledger keys and strengthens Pass 1 context anchors to catch multi-cell table row swaps.
- **Full `siunitx` & Multi-Format Scientific Pipeline Adapters (`ast_lexer.py`, `formats.py`):** Native support for LaTeX `siunitx` (`\num`, `\qty`, `\SI`, `\qtyrange`, automatic `{\percent}` scaling), Markdown/Quarto (`.md`, `.qmd` with `{{nb:key}}`), Jupyter Notebooks (`.ipynb`, gating Markdown cells while exempting code cells), Typst (`.typ` with `#nb("key")`), plus ML identifier exemptions (`ETTh1-720`, `NDCG@10`, `Pass@1`, `\chi^2`, `O(1)`, `U+2060`).
- **Zero-Dependency Publication SVG Figure Generator (`plots.py`, `numberbank plot`):** Generates colorblind-safe vector charts (`baseline_comparison.svg`, `scaling_curve.svg`, `fault_heatmap.svg`) directly from verified experiment ledgers.
- **6-System Head-to-Head Evaluation & 21-Fault × 10-Benign Benchmark (`baselines.py`, `numberbank compare-baselines`):** Benchmarks `NumberBank v2.0` (`315/315 = 100.0%` recall, `0/150 = 0.0%` FAR, `100.0%` F1-Integrity) against 5 executable baselines & ablations across a 15-paper multi-domain `SYNTH_GT` corpus (`examples/extended_corpus/`, 1,125 gated numerals) — outperforming `Pass-2 AST Only` (`86.5%` F1-Integrity, McNemar $\chi^2 = 75.0$), `Structural LaTeX Gate` & `Literate Forward-Only` (`44.4%`), and `statcheck + GRIM` & `Naive Regex` (`0.0%`).
- **JUnit XML Export (`--format junit`, `--junit-out`, `junit-path` in Action):** Native test-tab integration for GitLab CI, Jenkins, CircleCI, and Azure Pipelines alongside SARIF 2.1.0 and GitHub annotations.
- **Self-Gated Main-Track Extended Manuscript (`paper_v2/`):** Complete LaTeX template compiled from `paper_v2/experiment_ledger.json` (181 keys, Boundary I attested) and self-gated to **206/206 verified numerals, 0 untraced, 0 structural, 0 security faults**.
- **5-Tab Live Web Workbench (`docs/index.html`):** Adds live Head-to-Head 6-System Benchmark + Adversarial Security Evasion Lab (`U+200B`, fullwidth homoglyphs, `\renewcommand{\nb}`).

## [1.1.0] — 2026-12-28

### Added
- Multi-file recursive LaTeX resolver (`project.py`), `numberbank.toml` config (`config.py`), Stage I draft migrator & workspace auditor (`migrate.py`), `booktabs` + Appendix A provenance table generators (`tables.py`), CSV/JSON/JSONL/HuggingFace importers (`importers.py`), Boundary I cryptographic attestation & ledger diff (`attestation.py`), `±` CI verification, `LedgerMatcherIndex` O(1) acceleration, `watch` & `perf` commands, and 4-tab web workbench.

## [1.0.0] — 2026-12-28

### Added
- Initial open-source release implementing `arXiv:2612.08443`: cryptographic measurement ledger, Pass 1 forward macro compiler & Overleaf macros, Pass 2 LaTeX AST context partitioner & IEEE-754 gate, 6-class structural validator, exact Table 7 statistics, 13-fault × 7-benign adversarial benchmark, 60-second CLI demo, GitHub Action, and GitHub Pages interactive demo.
