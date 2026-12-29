"""Stage I Onboarding Tools: Automatic LaTeX Migrator & Multi-Paper Repository Auditor.

Implements the developmental migration workflow described in Section 1.1 of
arXiv:2612.08443v1:
  1. `migrate_manuscript`: Scans a hand-typed LaTeX draft against a ledger,
     rewrites matched empirical numerals into exact `\\nb{key}` / `\\nbpct{key}`
     macros, produces a unified diff, flags ambiguous key collisions, and surfaces
     pre-existing rounding drift or unbacked numerals for remediation.
  2. `audit_repository`: Scans an entire multi-paper research workspace (e.g.,
     50 working paper directories), separating wired vs. unwired papers and
     reporting empirical numeral surface area, residual placeholders, and
     structural hygiene defects across the whole repository.
"""

from __future__ import annotations

import difflib
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Union

from numberbank.ast_lexer import LatexASTLexer
from numberbank.gate import NumberBankGate
from numberbank.ledger import DType, Ledger, LedgerEntry
from numberbank.matcher import (
    DriftDiagnosis,
    diagnose_untraced_token,
    match_literal_to_entry,
)
from numberbank.project import gate_project
from numberbank.structural import StructuralValidator


@dataclass(frozen=True)
class MigrationReplacement:
    """A single hand-typed numeral rewritten into a NumberBank macro."""

    line: int
    column: int
    original: str
    replacement: str
    chosen_key: str
    ambiguous_keys: Tuple[str, ...] = ()

    @property
    def is_ambiguous(self) -> bool:
        return len(self.ambiguous_keys) > 1


@dataclass(frozen=True)
class MigrationIssue:
    """An empirical literal that could not be bound during onboarding (requires author fix)."""

    line: int
    column: int
    raw: str
    diagnosis: DriftDiagnosis
    snippet: str


@dataclass(frozen=True)
class MigrationResult:
    """Complete output of migrating a hand-typed LaTeX manuscript to NumberBank macros."""

    migrated_source: str
    unified_diff: str
    replacements: Tuple[MigrationReplacement, ...]
    issues: Tuple[MigrationIssue, ...]

    @property
    def ambiguous_count(self) -> int:
        return sum(1 for r in self.replacements if r.is_ambiguous)

    def format_summary(self) -> str:
        lines = [
            "NumberBank Onboarding Migration Summary:",
            f"  Bound to \\nb macros:  {len(self.replacements)} ({self.ambiguous_count} ambiguous value collisions to double-check)",
            f"  Unmatched / drifted:  {len(self.issues)}",
        ]
        for rep in self.replacements:
            if rep.is_ambiguous:
                lines.append(
                    f"  [AMBIGUOUS] line {rep.line}:{rep.column} {rep.original!r} -> {rep.replacement} "
                    f"(candidates: {', '.join(rep.ambiguous_keys)})"
                )
        for iss in self.issues:
            lines.append(
                f"  [FIX ME]    line {iss.line}:{iss.column} {iss.raw!r} "
                f"({iss.diagnosis.category}) — {iss.diagnosis.detail}"
            )
        return "\n".join(lines)


def _macro_for_entry(entry: LedgerEntry, raw_decimals: int, is_percent: bool) -> str:
    if entry.dtype == DType.INT:
        return f"\\nb{{{entry.key}}}"
    if entry.dtype == DType.PCT or is_percent:
        return f"\\nbpct[{raw_decimals}]{{{entry.key}}}"
    return f"\\nb[{raw_decimals}]{{{entry.key}}}"


def migrate_manuscript(
    source: str,
    ledger: Ledger,
    *,
    d_min: int = 1,
    filename: str = "paper.tex",
    skip_ambiguous: bool = False,
) -> MigrationResult:
    """Rewrite hand-typed empirical numerals in `source` into keyed `\\nb{...}` macros."""
    lexer = LatexASTLexer()
    occurrences = lexer.extract_empirical_numerals(source)
    numeric_entries = ledger.numeric_entries()

    replacements: List[MigrationReplacement] = []
    issues: List[MigrationIssue] = []
    edits: List[Tuple[int, int, str]] = []

    for occ in occurrences:
        # Skip LaTeX scientific notation expressions for now (preserve readable math)
        if occ.reason == "latex_scientific_notation":
            continue
        matched: List[LedgerEntry] = [
            e for e in numeric_entries if match_literal_to_entry(occ.parsed, e, d_min=d_min).matched
        ]
        if not matched:
            diag = diagnose_untraced_token(occ.parsed, numeric_entries, d_min=d_min)
            issues.append(
                MigrationIssue(
                    line=occ.line,
                    column=occ.column,
                    raw=occ.raw,
                    diagnosis=diag,
                    snippet=occ.snippet,
                )
            )
            continue

        chosen = matched[0]
        ambiguous = tuple(e.key for e in matched) if len(matched) > 1 else ()
        macro_str = _macro_for_entry(chosen, occ.parsed.decimals, occ.parsed.is_percent)

        # Preserve explicit leading `+` when the original literal had an explicit plus sign
        if occ.raw.startswith("+") and not macro_str.startswith("+"):
            macro_str = "+" + macro_str

        if skip_ambiguous and len(matched) > 1:
            replacements.append(
                MigrationReplacement(
                    line=occ.line,
                    column=occ.column,
                    original=occ.raw,
                    replacement=occ.raw,
                    chosen_key=chosen.key,
                    ambiguous_keys=ambiguous,
                )
            )
            continue

        edits.append((occ.start, occ.end, macro_str))
        replacements.append(
            MigrationReplacement(
                line=occ.line,
                column=occ.column,
                original=occ.raw,
                replacement=macro_str,
                chosen_key=chosen.key,
                ambiguous_keys=ambiguous,
            )
        )

    # Apply replacements in reverse character order to keep offsets exact
    migrated = source
    for start, end, rep_text in sorted(edits, key=lambda x: x[0], reverse=True):
        migrated = migrated[:start] + rep_text + migrated[end:]

    diff_lines = list(
        difflib.unified_diff(
            source.splitlines(keepends=True),
            migrated.splitlines(keepends=True),
            fromfile=f"a/{filename}",
            tofile=f"b/{filename}.tmpl",
        )
    )
    return MigrationResult(
        migrated_source=migrated,
        unified_diff="".join(diff_lines),
        replacements=tuple(replacements),
        issues=tuple(issues),
    )


@dataclass(frozen=True)
class RepoPaperAudit:
    """Stage I + Stage II audit row for a single paper directory inside a workspace."""

    paper_id: str
    root_tex: str
    wired: bool
    numerals_found: int
    untraced_count: Optional[int]
    structural_fault_count: int
    placeholder_count: int
    status: str  # CLEAN | BLOCKED | UNWIRED_CLEAN_SYNTAX | UNWIRED_HYGIENE_ISSUES
    claim_fault_count: int = 0
    figure_fault_count: int = 0


@dataclass(frozen=True)
class RepoAuditReport:
    """Complete Stage I repository-to-cohort funnel audit (Table 1 of arXiv:2612.08443v1)."""

    root_dir: str
    papers: Tuple[RepoPaperAudit, ...]

    @property
    def n_repo(self) -> int:
        return len(self.papers)

    @property
    def n_wired(self) -> int:
        return sum(1 for p in self.papers if p.wired)

    @property
    def n_wired_clean(self) -> int:
        return sum(1 for p in self.papers if p.wired and p.status == "CLEAN")

    @property
    def n_wired_blocked(self) -> int:
        return sum(1 for p in self.papers if p.wired and p.status == "BLOCKED")

    @property
    def total_numerals(self) -> int:
        return sum(p.numerals_found for p in self.papers)

    def to_dict(self) -> Dict[str, object]:
        return {
            "root_dir": self.root_dir,
            "n_repo": self.n_repo,
            "n_wired": self.n_wired,
            "n_wired_clean": self.n_wired_clean,
            "n_wired_blocked": self.n_wired_blocked,
            "total_numerals": self.total_numerals,
            "papers": [
                {
                    "paper_id": p.paper_id,
                    "root_tex": p.root_tex,
                    "wired": p.wired,
                    "numerals_found": p.numerals_found,
                    "untraced_count": p.untraced_count,
                    "structural_fault_count": p.structural_fault_count,
                    "claim_fault_count": p.claim_fault_count,
                    "figure_fault_count": p.figure_fault_count,
                    "placeholder_count": p.placeholder_count,
                    "status": p.status,
                }
                for p in self.papers
            ],
        }

    def format_report(self) -> str:
        lines = [
            "=======================================================================================",
            "  NumberBank Stage I + II Workspace Repository Audit",
            "=======================================================================================",
            f"  Workspace root:        {self.root_dir}",
            f"  Papers discovered:     {self.n_repo} ({self.n_wired} wired to NumberBank, {self.n_repo - self.n_wired} unwired)",
            f"  Wired equilibrium:     {self.n_wired_clean} clean, {self.n_wired_blocked} blocked",
            f"  Total numerals found:  {self.total_numerals}",
            "",
            f"  {'Paper':<18} {'Wired':<6} {'Numerals':>8} {'Untraced':>8} {'Struct':>6} {'Claims':>6} {'Figs':>5} {'TODOs':>5}  Status",
        ]
        for p in self.papers:
            u_str = str(p.untraced_count) if p.untraced_count is not None else "--"
            lines.append(
                f"  {p.paper_id:<18} {('yes' if p.wired else 'no'):<6} {p.numerals_found:>8} "
                f"{u_str:>8} {p.structural_fault_count:>6} {p.claim_fault_count:>6} "
                f"{p.figure_fault_count:>5} {p.placeholder_count:>5}  {p.status}"
            )
        lines.append("=======================================================================================")
        return "\n".join(lines)


def _pick_root_tex(paper_dir: Path) -> Optional[Path]:
    for preferred in ("main.tex", "paper.tex"):
        cand = paper_dir / preferred
        if cand.is_file():
            return cand
    texs = sorted(
        p
        for p in paper_dir.glob("*.tex")
        if p.stem != "numberbank_macros" and not p.name.endswith(".tmpl.tex")
    )
    return texs[0] if texs else None


def audit_repository(root_dir: Union[str, Path], *, d_min: int = 1) -> RepoAuditReport:
    """Audit all paper subdirectories under `root_dir` (wired + unwired)."""
    root = Path(root_dir).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Repository directory not found: {root}")

    lexer = LatexASTLexer()
    structural = StructuralValidator()
    gate = NumberBankGate(d_min=d_min)
    rows: List[RepoPaperAudit] = []

    for sub in sorted(p for p in root.iterdir() if p.is_dir() and not p.name.startswith(".")):
        root_tex = _pick_root_tex(sub)
        if root_tex is None:
            continue

        ledger_path: Optional[Path] = None
        for lname in ("ledger.json", "ledger.db", "ledger.sqlite"):
            cand = sub / lname
            if cand.is_file():
                ledger_path = cand
                break

        if ledger_path is not None:
            ledger = Ledger.load(ledger_path, verify=True)
            sm = sub / "source_map.json"
            rep = gate_project(
                root_tex,
                ledger,
                gate=gate,
                sourcemap_path=sm if sm.is_file() else None,
                recursive=True,
            )
            placeholders = sum(
                1
                for f in rep.files
                for sf in f.structural_faults
                if sf.fault_type == "placeholder_text"
            )
            rows.append(
                RepoPaperAudit(
                    paper_id=sub.name,
                    root_tex=root_tex.name,
                    wired=True,
                    numerals_found=rep.numerals_gated,
                    untraced_count=rep.untraced_count,
                    structural_fault_count=rep.structural_fault_count,
                    placeholder_count=placeholders,
                    status="CLEAN" if rep.passed else "BLOCKED",
                    claim_fault_count=rep.claim_fault_count,
                    figure_fault_count=rep.figure_fault_count,
                )
            )
        else:
            src = root_tex.read_text(encoding="utf-8", errors="replace")
            occs = lexer.extract_empirical_numerals(src)
            faults = structural.validate(src, source_dir=sub)
            placeholders = sum(1 for sf in faults if sf.fault_type == "placeholder_text")
            rows.append(
                RepoPaperAudit(
                    paper_id=sub.name,
                    root_tex=root_tex.name,
                    wired=False,
                    numerals_found=len(occs),
                    untraced_count=None,
                    structural_fault_count=len(faults),
                    placeholder_count=placeholders,
                    status="UNWIRED_CLEAN_SYNTAX" if not faults else "UNWIRED_HYGIENE_ISSUES",
                )
            )

    return RepoAuditReport(root_dir=str(root), papers=tuple(rows))
