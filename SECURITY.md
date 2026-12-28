# Security & Integrity Policy

## Threat Model Scope

NumberBank enforces deterministic verification across two documented boundaries (Section 3.4 of `arXiv:2612.08443`):

- **Boundary II (Manuscript-to-Ledger Integrity):** Enforced deterministically by the Pass 1 Source-Map Manifest and Pass 2 LaTeX AST + IEEE-754 validator. Any bypass where an unbacked empirical numeral in $\mathcal{C}_{\text{emp}}$ silently passes `numberbank check` is considered a high-priority integrity bug.
- **Boundary I (Execution-to-Ledger Integrity):** Mitigated via write-once cryptographic SHA-256 entry/root hashes (`numberbank verify-ledger`), mandatory provenance classification, and optional LLM API environment isolation (`forbid_llm_env=True`).

## Reporting a Vulnerability or Gate Bypass

If you discover a LaTeX syntax construct that allows an unbacked numeral to evade the AST gate or causes a hash-verification bypass, please report it responsibly:

- **Email:** `basumallick.2@osu.edu` (subject: `[NumberBank Security] ...`)
- **GitHub Security Advisories:** Use the private vulnerability reporting tab on `https://github.com/Bilwasiva/numberbank/security`.

Please include a minimal `.tex` + `ledger.json` reproduction snippet. We will acknowledge reports promptly and add a regression test once fixed.
