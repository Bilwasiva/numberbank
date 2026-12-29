<div align="center">

# NumberBank v3.0

**End-to-End Cryptographic, Semantic, and Visual Integrity Gates for Scientific Papers**

[![CI](https://github.com/Bilwasiva/numberbank/actions/workflows/ci.yml/badge.svg)](https://github.com/Bilwasiva/numberbank/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Bilwasiva/numberbank?color=0f766e)](https://github.com/Bilwasiva/numberbank/releases/latest)
[![Python 3.10–3.13](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue)](#installation--30-second-quickstart)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20(pure%20stdlib)-brightgreen)](#installation--30-second-quickstart)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![arXiv:2612.08443](https://img.shields.io/badge/arXiv-2612.08443-b31b1b.svg)](https://arxiv.org/abs/2612.08443)
[![Live 6-Tab Demo](https://img.shields.io/badge/Live%20Demo-6--Tab%20Workbench-2563eb)](https://bilwasiva.github.io/numberbank/)

*Companion software & flagship v3.0 architecture extending **"Mechanised Integrity Gates for Machine-Generated Papers: An Anti-Fabrication Validator and What It Caught"***
**Bilwasiva Basu Mallick** — Fisher College of Business, The Ohio State University ([NeurIPS 2026 Workshop on AI-Native Academia](https://openreview.net/forum?id=dSQdgdwXWh))

</div>

---

## Why NumberBank v3.0?

Modern LLM-assisted manuscripts and camera-ready edits fail across **four distinct integrity boundaries**—and even strong prose-level validators (including our own `v2.0.0`) miss visual deception, semantic prose contradictions, and post-compilation tampering:

1. **Boundary I — Cryptographic Measurement Ledger & RFC-6962 Selective-Disclosure Merkle Receipts (`Ledger`, `attest`, `merkle-prove`, `verify-proof`):** Write-once SHA-256 ledger (JSON + SQLite + ordered hash chain) with mandatory provenance (`REAL_DATA`, `SYNTH_GT`, `SIMULATED`), AST-evaluated algebraic derived metrics (`numberbank derive`, `\nbexpr{key}`), Boundary I attestation bundles, and **privacy-preserving RFC-6962 binary Merkle proofs** (`0x00` leaf / `0x01` internal domain separation) that let reviewers verify published numbers offline while keeping proprietary/unreleased runs cryptographically hidden.
2. **Boundary II — Multi-Format Two-Tier AST Gate + $O(1)$ Indexed Matcher + Security Gate (`compile`, `check`, `fix`):** Partitions structural tokens ($\mathcal{C}_{\text{struct}}$) from empirical numerals ($\mathcal{C}_{\text{emp}}$) across **LaTeX/`siunitx`, Overleaf, Markdown/Quarto (`.md`/`.qmd`), Jupyter (`.ipynb`), and Typst (`.typ`)**, enforces exact IEEE-754 `ROUND_HALF_EVEN` matching with strict `±` CI key binding at **7,225.6× speedup** (`LedgerMatcherIndex`), blocks zero-width split-token smuggling (`U+200B`), Unicode numeric homoglyphs (`０.９８７`), and macro hijacking (`\renewcommand{\nb}`), and ships a **deterministic quick-fix auto-remediator (`numberbank fix`)** that repairs drifted spans with unified diffs while safely refusing to hallucinate fixes for unbacked fabrications.
3. **Boundary III — Deterministic Semantic Claim Verifier (`claims.py`, integrated in `check`):** Catches four subtle prose-level contradictions with **zero LLM calls and zero false alarms**: (a) **directional inversions** (*"reduces latency from 21.29 ms to 22.53 ms"*), (b) **false statistical significance** (*"statistically significant ($p = 0.142$)"*), (c) **inline delta/speedup arithmetic lies**, and (d) **cross-section metric contradictions** between Abstract and Results.
4. **Boundary IV — Vector Figure & Tufte Lie-Factor Gate + Pure-Python Compiled PDF Auditor (`check-figure`, `check-pdf`):** Verifies **LaTeX PGFPlots** coordinates and blocks truncated `ybar`/`xbar` baselines (`ymin > 0`), audits **SVG** bar labels, embedded ledger SHA-256 comments, and pairwise **Tufte Lie Factor** $\text{LF}(i,j) = (g_i/g_j)/(v_i/v_j)$ (catching visual bar distortion even when every text label is truthful!), and directly decodes **compiled binary `.pdf` files** using 100% pure-Python `zlib` FlateDecode extraction.

---

## Real-World Self-Discoveries & Published PDF Audit

- **Live Catch on Our Own Frozen `v2.0` Benchmark Corpus (`examples/extended_corpus/`):** While `NumberBank v2.0` passed `15/15` papers cleanly, **`NumberBank v3.0` immediately uncovered 3 genuine pre-existing directional contradictions** (`p04_graph_gnn`, `p08_diff_privacy`, `p13_molecular`) where randomized latency sampling drew `ours > baseline` (e.g., `22.53 ms > 21.29 ms`, speedup `0.94×`) yet the template prose still asserted *"reducing latency from 21.29 ms to 22.53 ms (speedup 0.94)"*!
- **Real Published arXiv PDF Audit (`arXiv:2612.08443v1.pdf`):** Without `pypdf`, `pdfminer`, or `pdftotext`, our pure-Python extractor decompressed **85/86 FlateDecode streams** (**59,621 characters**) from the published camera-ready PDF and verified **7/7 headline Paper 1 metrics** directly from the binary file.

---

## Live 6-Tab Interactive Workbench (No Install Required)

Try the **Live 60s Gate**, **Auto-Migrator**, **Booktabs Studio**, **Clopper-Pearson Calculator**, **Security Evasion Lab**, and **v3.0 Claims, Live SVG Tufte Lie-Factor Slider & Merkle Lab** in your browser:
👉 **[https://bilwasiva.github.io/numberbank/](https://bilwasiva.github.io/numberbank/)**

Or run the terminal 60-second demo locally:
```bash
pip install git+https://github.com/Bilwasiva/numberbank.git
numberbank demo
```

---

## v3.0 Head-to-Head Benchmark Results (8 Systems • 30 Faults × 12 Benign Controls • 5,040 Evaluations)

Every number below is genuinely executed by [`scripts/run_v3_experiments.py`](scripts/run_v3_experiments.py), cryptographically recorded in [`paper_v3/experiment_ledger.json`](paper_v3/experiment_ledger.json) (**276 keys**, Merkle root `0a141d432c6b2f08...`, attested in [`paper_v3/attestation.json`](paper_v3/attestation.json), selective-disclosure proof in [`paper_v3/merkle_receipt.json`](paper_v3/merkle_receipt.json)), and self-gated on our flagship manuscript [`paper_v3/main.tex`](paper_v3/main.tex) (**219/219 verified numerals, 0 untraced, 0 structural, 0 security, 0 claim, 0 figure faults**):

| Verification System | Fault Recall (450 trials) | Exact 95% CI | Benign FAR (180 trials) | Specificity | **F1-Integrity** |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Structural LaTeX Gate | 90 / 450 (20.0%) | [16.4%, 24.0%] | 0 / 180 (0.0%) | 100.0% | 33.3% |
| Post-Hoc `statcheck` + `GRIM` | 0 / 450 (0.0%) | [0.0%, 0.8%] | 0 / 180 (0.0%) | 100.0% | 0.0% |
| Naive Regex Ledger Gate | 450 / 450 *(vacuous)* | [99.2%, 100.0%] | **180 / 180 (100.0%)** | **0.0%** | **0.0%** |
| Literate Forward-Only (`\nb` only) | 90 / 450 (20.0%) | [16.4%, 24.0%] | 0 / 180 (0.0%) | 100.0% | 33.3% |
| Fuzzy Tolerance Gate (`±2%`) | 176 / 450 (39.1%) | [34.6%, 43.8%] | 0 / 180 (0.0%) | 100.0% | 56.2% |
| Pass-2 AST Only *(No $\mathcal{M}_D$/Sec/v3)* | 240 / 450 (53.3%) | [48.6%, 58.0%] | 0 / 180 (0.0%) | 100.0% | 69.6% |
| NumberBank v2.0 *(Prior SOTA)* | 315 / 450 (70.0%) | [65.5%, 74.2%] | 0 / 180 (0.0%) | 100.0% | 82.4% |
| **NumberBank v3.0 (Ours)** | **450 / 450 (100.0%)** | **[99.2%, 100.0%]** | **0 / 180 (0.0%)** | **100.0%** | **100.0%** |

- **vs. NumberBank v2.0:** **+17.6 pp F1-Integrity** (+30.0 pp fault recall, McNemar $\chi^2 = 135.0$, $p = 3.30 \times 10^{-31}$; Fisher $p = 3.19 \times 10^{-46}$).
- **vs. Fuzzy Tolerance Gate (`±2%`):** **+43.8 pp F1-Integrity** (McNemar $\chi^2 = 274.0$, $p = 1.52 \times 10^{-61}$) — proving relaxed tolerances silently miss subtle 1-ULP drift, narrow CIs, and visual/semantic attacks.
- **Scaling + Merkle Proofs (5,000 keys, 400 queries):** **2.28 ms vs. 16,441.9 ms** linear scan (**7,225.6× speedup**, **0 mismatches**); RFC-6962 Merkle tree depth **13**, proof verification in **0.601 ms**; 50-paper workspace (**3,755 numerals**) audited in **0.82 s**.
- **Deterministic Auto-Remediation (`numberbank fix`) & ML Hooks:** **60/60 (100.0%)** drifted manuscripts auto-repaired back to PASS in **1.43 s** total; **15/15 (100.0%)** unbacked fabrications safely refused; **4/4** ecosystem hooks (`LedgerSession`, W&B, MLflow, PyTorch Lightning) verified.
- **Visual Tufte Lie-Factor Sweep & Self-Audited Publication Figure:** Clean/jittered bars (`0%` → `0.0005`, `3%` → `0.0296`) PASS; deceptive distortion (`8%` → `0.0794`, `15%` → `0.1496`, `25%` → `0.2496`, `40%` → `0.3997`) BLOCKED. Our own `v3_baseline_comparison.svg` below is **self-audited PASS (`max |LF - 1| = 0.0006`)**!

<p align="center">
  <img src="paper_v3/figures/v3_baseline_comparison.svg" alt="NumberBank v3.0 8-System Head-to-Head Comparison (Self-Audited SVG)" width="92%" /><br/>
  <img src="paper_v3/figures/v3_scaling_curve.svg" alt="LedgerMatcherIndex Scaling Curve (7,225.6x Speedup at 5,000 Keys)" width="92%" /><br/>
  <img src="paper_v3/figures/v3_fault_heatmap.svg" alt="30-Fault x 8-System Detection Heatmap (v3.0)" width="92%" />
</p>

---

## Installation & 30-Second Quickstart

NumberBank has **zero third-party runtime dependencies** (Python 3.10–3.13 standard library only):

```bash
pip install git+https://github.com/Bilwasiva/numberbank.git
```

### 1. One-Block Experiment Recording (`LedgerSession` + W&B / MLflow / PyTorch Lightning)
```python
from numberbank import LedgerSession, Provenance, DType

with LedgerSession(
    "ledger.json",
    provenance=Provenance.REAL_DATA,
    export_macros="numberbank_macros.tex",
    attest_out="attestation.json",
    merkle_receipt_out="merkle_receipt.json",
) as sess:
    sess.record_repeated("models/ours/acc", [0.805, 0.809, 0.811, 0.807, 0.810])
    sess.record("models/base/acc", 0.7442)
    sess.derive("derived/acc_uplift", "`models/ours/acc` - `models/base/acc`", dtype=DType.FLOAT)
```

### 2. Compile, Gate, Auto-Fix, Audit Figures & Verify Compiled PDFs
```bash
# Scaffold config, ledger, Overleaf macros & GitHub Action
numberbank init

# Pass 1: expand \nb / \nbpct / \nbci / \nbexpr + emit Source-Map Manifest
numberbank compile paper.tmpl.tex --ledger ledger.json -o paper.tex --sourcemap source_map.json

# Pass 2: verify numerals, ±CI, structure, security, semantic claims & PGFPlots
numberbank check paper.tex --ledger ledger.json --sourcemap source_map.json --bib references.bib

# Deterministic quick-fix auto-remediation for drifted spans (preview diff or --apply)
numberbank fix paper.tex --ledger ledger.json --sourcemap source_map.json --diff

# Audit SVG / PGFPlots figures for data tampering & Tufte Lie-Factor visual distortion
numberbank check-figure figures/results.svg --ledger ledger.json

# Audit compiled binary PDF directly against the ledger (zero PDF dependencies!)
numberbank check-pdf paper.pdf --ledger ledger.json --expected-keys models/ours/acc

# Privacy-preserving selective-disclosure Merkle receipt for blind/embargoed review
numberbank merkle-prove --ledger ledger.json --keys models/ours/acc -o merkle_receipt.json
numberbank verify-proof merkle_receipt.json
```

### 3. Drop-In GitHub Action (`Bilwasiva/numberbank@v3`)
```yaml
- name: NumberBank v3.0 Integrity Gate
  uses: Bilwasiva/numberbank@v3
  with:
    manuscript: main.tex          # also supports .md, .qmd, .ipynb, .typ
    ledger: ledger.json
    sourcemap: source_map.json
    attestation: attestation.json
    merkle-receipt: merkle_receipt.json
    figures-glob: "figures/*.svg" # Tufte Lie-Factor + bar label audit
    bib: references.bib
    junit-path: numberbank_junit.xml
```

---

## Complete CLI Reference (28 Commands)

| Command | Purpose |
| :--- | :--- |
| `numberbank init` | Scaffold `numberbank.toml`, `ledger.json`, `numberbank_macros.tex`, and `@v3` GitHub Action |
| `numberbank record` | Record a strictly typed measurement (`int`/`float`/`pct`/`bool`/`str`) with mandatory provenance |
| `numberbank derive` | Register a safely AST-evaluated algebraic formula over existing keys (`\nbexpr{key}`) |
| `numberbank import` | Ingest CSV/TSV, JSON/JSONL, Hugging Face, **W&B (`--wandb`)**, **MLflow (`--mlflow`)**, or **PyTorch Lightning (`--lightning`)** |
| `numberbank compile` | Pass 1 forward macro expansion + context-anchored Source-Map Manifest $\mathcal{M}_D$ |
| `numberbank export-macros` | Emit pure-LaTeX `numberbank_macros.tex` for zero-friction Overleaf sync |
| `numberbank check` | Pass 2 AST + IEEE-754 + `±` CI + Structural + Security + **Semantic Claims** + **PGFPlots** gate (supports `--merkle-receipt`) |
| `numberbank fix` | **Deterministic quick-fix auto-remediator** repairing drifted numerals & bound spans (`--diff`, `--apply`, `--to-macro`) |
| `numberbank check-figure` | **Vector figure & Tufte Lie-Factor gate** auditing SVG bar geometry/labels/hashes and LaTeX PGFPlots axes/coordinates |
| `numberbank check-pdf` | **Pure-Python compiled PDF auditor** verifying binary `.pdf` numerals directly against the ledger |
| `numberbank merkle-prove` | Emit an **RFC-6962 selective-disclosure Merkle receipt** proving selected keys while hiding private runs |
| `numberbank verify-proof` | Verify an RFC-6962 selective-disclosure Merkle receipt offline against a root commitment |
| `numberbank watch` | Live-watch a manuscript tree and ledger, re-gating automatically on save |
| `numberbank migrate` | Auto-rewrite hand-typed numerals in legacy drafts into `\nb{key}` macros + unified diff |
| `numberbank audit-repo` | Stage I + II workspace audit across multi-paper repositories (including claim & figure fault columns) |
| `numberbank table` | Generate publication-ready `booktabs` LaTeX tables with automatic best-in-column bolding & `±` CIs |
| `numberbank provenance-table` | Auto-generate Appendix A per-key cryptographic provenance table |
| `numberbank attest` / `verify-attestation` | Create & verify Boundary I cryptographic attestation bundles (ledger + scripts + datasets + git `HEAD`) |
| `numberbank diff-ledger` | Exact numeric & provenance diff between experiment runs (e.g., rebuttal re-runs) |
| `numberbank verify-ledger` | Verify entry SHA-256 hashes, root digest, and derived-formula consistency |
| `numberbank demo` | Run the 60-second live anti-fabrication & rounding-drift terminal demo |
| `numberbank benchmark` | Run the Paper 1 exact 13-fault × 7-benign benchmark (`examples/benchmark_corpus/`) |
| `numberbank compare-baselines` | Run the v2.0 6-system head-to-head benchmark (21 faults × 10 benign controls) |
| `numberbank compare-v3` | Run the **v3.0 8-system head-to-head benchmark (30 faults × 12 benign controls + SVG export)** |
| `numberbank plot` | Render zero-dependency publication SVG vector charts from experiment results JSON |
| `numberbank perf` / `version` | Benchmark `LedgerMatcherIndex` speedup and print version/citation metadata |

---

## Documentation, Manuscripts & Strategy Guides
- **Flagship v3.0 Self-Gated Manuscript:** [`paper_v3/main.tex`](paper_v3/main.tex) ([template](paper_v3/main.tmpl.tex), [276-key ledger](paper_v3/experiment_ledger.json), [Boundary I attestation](paper_v3/attestation.json), [Merkle receipt](paper_v3/merkle_receipt.json), [Appendix A provenance table](paper_v3/appendix_provenance.tex))
- **Frozen v2.0 Main-Track Manuscript:** [`paper_v2/main.tex`](paper_v2/main.tex) ([181-key ledger](paper_v2/experiment_ledger.json), [attestation](paper_v2/attestation.json))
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
