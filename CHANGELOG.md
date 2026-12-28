# Changelog

All notable changes to **NumberBank** are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.0] — 2026-12-28

### Added
- **Multi-File LaTeX Project Resolver (`numberbank.project`)**: Recursively resolves `\input`, `\include`, and `\subfile` graphs with cycle protection, cross-file `\label`/`\ref` and `.bib` resolution, and exact per-file `path:line:col` diagnostics in text, JSON, SARIF 2.1.0, and GitHub Actions PR comments.
- **`numberbank.toml` Project Configuration (`numberbank.config`)**: Zero-dependency configuration auto-discovery (`tomllib` on Python 3.11+ with Python 3.10 fallback) so `numberbank check` works with zero CLI flags.
- **Stage I Onboarding Migrator & Workspace Repo Auditor (`numberbank.migrate`)**: `numberbank migrate` rewrites hand-typed numerals in existing drafts into keyed `\nb{key}`/`\nbpct{key}` macros with unified diffs and drift diagnostics; `numberbank audit-repo` scans multi-paper lab workspaces (wired + unwired).
- **LaTeX Table & Appendix A Provenance Generators (`numberbank.tables`)**: `numberbank table` emits publication-ready `booktabs` tables with automatic best-in-column bolding (aware of lower-is-better metrics like latency/loss) and optional `±` 95% CIs; `numberbank provenance-table` generates Appendix A provenance tables directly from `ledger.json`.
- **ML Workflow Importers (`numberbank.importers`)**: `numberbank import` and `record_dict()` ingest CSV, TSV, JSON, JSONL, and Hugging Face `trainer_state.json`, with `--aggregate-seeds` computing mean ± exact 95% CI across repeated seed rows.
- **Boundary I Cryptographic Attestation & Ledger Diffing (`numberbank.attestation`)**: `numberbank attest` / `verify-attestation` seal ledger, experiment script, dataset, and git HEAD SHA-256 digests; `numberbank diff-ledger` computes exact numeric deltas and relative `%` shifts across rebuttal re-runs.
- **`\pm` 95% Confidence Interval Verification (`match_ci_to_entry`)**: Verifies `± sigma_m` half-width literals emitted by `\nbci{...}` or `numberbank table --ci` under exact IEEE-754 rounding while blocking fabricated error bars.
- **Live Watch Mode & Throughput Benchmark**: `numberbank watch` re-gates multi-file papers on save; `numberbank perf` benchmarks matcher throughput.
- **4-Tab Interactive Browser Workbench (`docs/index.html`)**: Upgraded GitHub Pages live demo with Live 60s Gate, Auto-Migrator, Booktabs/Ledger Diff Studio, and Interactive Exact Clopper-Pearson Calculator.

### Performance
- **~54× Matcher Speedup (`LedgerMatcherIndex`)**: Pre-indexed O(1) integer map + tenths-bucketed cached `Decimal` index + C-level `bisect_right` line/column lookup + per-ledger index caching in `NumberBankGate`.

## [1.0.0] — 2026-12-28

### Added
- **Definition 1 — Cryptographic Measurement Ledger (`numberbank.ledger`)**: Strictly typed 6-tuple records with mandatory provenance (`REAL_DATA`, `SYNTH_GT`, `SIMULATED`), write-once enforcement, SHA-256 entry and root digest verification, optional LLM environment isolation (`forbid_llm_env=True`), and dual JSON/SQLite storage.
- **Definition 2 — Two-Pass Verification (`numberbank.compiler`, `numberbank.ast_lexer`)**: Pass 1 forward macro expansion (`\nb{k}`, `\nbpct{k}`, `\nbci{k}`) with context-anchored Source-Map Manifest $\mathcal{M}_D$, pure-LaTeX Overleaf macro exporter (`numberbank_macros.tex`), and Pass 2 full LaTeX AST lexer.
- **Definition 3 — IEEE-754 Canonical Rounding Gate (`numberbank.matcher`)**: Exact arbitrary-precision `Decimal` `ROUND_HALF_EVEN` equivalence (`Eq. 3`) and automated drift diagnostics (1-ULP rounding drift, digit transposition, sign flip, stale drift, unbacked literal).
- **Definition 4 — Syntactic Context Partitioning (`numberbank.ast_lexer`)**: Deterministic separation of $\mathcal{C}_{\text{struct}}$ (comments, preamble, layout widths, citations, labels, bibliography, structural counters) from $\mathcal{C}_{\text{emp}}$ (prose, tables, captions, math) guaranteeing zero false alarms on benign edits.
- **Structural LaTeX Validator (`numberbank.structural`)**: Zero-dependency detector covering all 6 structural fault classes (`unbalanced_brace`, `unclosed_inline_math`, `env_mismatch`, `missing_bib_key`, `undefined_ref`, `placeholder_text`).
- **Unified Gate & Integrations (`numberbank.gate`, `action.yml`, `.pre-commit-hooks.yaml`)**: Reusable composite GitHub Action (`Bilwasiva/numberbank@v1`), SARIF 2.1.0 output, inline GitHub Actions annotations, PR audit comment tables, and cryptographic Tier-2 *Ledger-Verified Numerals* badges.
- **Adversarial Benchmark & Exact Statistics (`numberbank.benchmark`, `numberbank.stats`)**: All 13 adversarial fault operators, 7 benign edit controls, structural-only baseline, 5-manuscript `SYNTH_GT` reproduction corpus (404 gated numerals), exact Clopper-Pearson 95% CIs, Fisher's exact test, McNemar $\chi^2$, and Newcombe-Wilson uplift CIs.
- **60-Second Live Demo (`numberbank demo`, `docs/index.html`)**: Instant terminal demo and standalone GitHub Pages interactive web playground.
