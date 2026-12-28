# Changelog

All notable changes to **NumberBank** are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
