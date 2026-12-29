"""Unified NumberBank Gate (Eq. 4–5), SARIF/GitHub formatters, and Tier-2 Audit Badge.

Enforces:
    untraced(D) = sum_{(x_j, [a_j, b_j]) in X_emp(D)} I[not Verified(x_j, [a_j, b_j], L_D, M_D)]
    blocks(D)   <=> (untraced(D) > 0) or (latex_structural_error(D) == true)
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union

from numberbank.ast_lexer import LatexASTLexer, NumericOccurrence
from numberbank.compiler import SourceMapManifest
from numberbank.ledger import Ledger
from numberbank.matcher import (
    DriftDiagnosis,
    LedgerMatcherIndex,
    diagnose_untraced_token,
    match_ci_to_entry,
    match_literal_to_entry,
)
from numberbank.claims import ClaimFault, scan_claim_faults
from numberbank.cross_modal import CrossModalFault, scan_cross_modal_faults
from numberbank.figure_gate import FigureFault, audit_pgfplots_in_latex
from numberbank.forensics import ForensicFault, scan_forensic_faults
from numberbank.security import SecurityFault, scan_security_faults
from numberbank.structural import StructuralFault, StructuralValidator
from numberbank.table_algebra import TableAlgebraFault, parse_latex_tables, scan_table_algebra_faults
from xml.sax.saxutils import escape as _xml_escape

_PM_PREFIX_RE = re.compile(r"(?:\\pm|\u00b1)\s*$")


@dataclass(frozen=True)
class UntracedDiagnostic:
    """Detailed diagnostic for a single numeric literal failing Eq. (3)."""

    raw: str
    line: int
    column: int
    start: int
    end: int
    bound_key: Optional[str]
    diagnosis: DriftDiagnosis
    snippet: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "raw": self.raw,
            "line": self.line,
            "column": self.column,
            "span": [self.start, self.end],
            "bound_key": self.bound_key,
            "category": self.diagnosis.category,
            "nearest_key": self.diagnosis.nearest_key,
            "expected_value": self.diagnosis.expected_value,
            "detail": self.diagnosis.detail,
            "snippet": self.snippet,
        }


@dataclass(frozen=True)
class AuditBadge:
    """Tier-2 Cryptographic Reviewer Audit Badge (`Ledger-Verified Numerals`)."""

    status: str  # "VERIFIED" | "BLOCKED"
    manuscript_path: str
    manuscript_sha256: str
    ledger_sha256: str
    numerals_gated: int
    untraced_count: int
    structural_fault_count: int
    issued_at_utc: str
    certificate_sha256: str
    security_fault_count: int = 0
    claim_fault_count: int = 0
    figure_fault_count: int = 0

    def to_dict(self) -> Dict[str, Any]:
        block_parts = [
            f"{self.untraced_count} untraced",
            f"{self.structural_fault_count} structural",
        ]
        if self.security_fault_count > 0:
            block_parts.append(f"{self.security_fault_count} security")
        if self.claim_fault_count > 0:
            block_parts.append(f"{self.claim_fault_count} claims")
        if self.figure_fault_count > 0:
            block_parts.append(f"{self.figure_fault_count} figures")
        return {
            "schemaVersion": 1,
            "label": "NumberBank",
            "message": (
                f"Ledger-Verified ({self.numerals_gated}/{self.numerals_gated} numerals)"
                if self.status == "VERIFIED"
                else f"BLOCKED ({', '.join(block_parts)})"
            ),
            "color": "brightgreen" if self.status == "VERIFIED" else "red",
            "audit": {
                "status": self.status,
                "manuscript_path": self.manuscript_path,
                "manuscript_sha256": self.manuscript_sha256,
                "ledger_sha256": self.ledger_sha256,
                "numerals_gated": self.numerals_gated,
                "untraced_count": self.untraced_count,
                "structural_fault_count": self.structural_fault_count,
                "security_fault_count": self.security_fault_count,
                "claim_fault_count": self.claim_fault_count,
                "figure_fault_count": self.figure_fault_count,
                "issued_at_utc": self.issued_at_utc,
                "certificate_sha256": self.certificate_sha256,
            },
        }

    def save(self, path: Union[str, Path]) -> Path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(self.to_dict(), indent=2) + "\n", encoding="utf-8")
        return target


@dataclass(frozen=True)
class GateReport:
    """Complete result of gating a manuscript D against ledger L_D and manifest M_D."""

    manuscript_path: str
    manuscript_sha256: str
    ledger_sha256: str
    numerals_gated: int
    untraced_count: int
    structural_fault_count: int
    missing_macro_keys: Tuple[str, ...]
    blocks: bool
    untraced: Tuple[UntracedDiagnostic, ...]
    structural_faults: Tuple[StructuralFault, ...]
    verified_bindings: Tuple[Tuple[str, str], ...]  # (raw_literal, matched_ledger_key)
    security_faults: Tuple[SecurityFault, ...] = ()
    security_fault_count: int = 0
    claim_faults: Tuple[ClaimFault, ...] = ()
    claim_fault_count: int = 0
    figure_faults: Tuple[FigureFault, ...] = ()
    figure_fault_count: int = 0
    table_faults: Tuple[TableAlgebraFault, ...] = ()
    table_fault_count: int = 0
    forensic_faults: Tuple[ForensicFault, ...] = ()
    forensic_fault_count: int = 0
    cross_modal_faults: Tuple[CrossModalFault, ...] = ()
    cross_modal_fault_count: int = 0

    @property
    def passed(self) -> bool:
        return not self.blocks

    def badge(self) -> AuditBadge:
        status = "VERIFIED" if self.passed else "BLOCKED"
        issued = datetime.now(timezone.utc).isoformat(timespec="seconds")
        cert_payload = json.dumps(
            {
                "status": status,
                "manuscript_sha256": self.manuscript_sha256,
                "ledger_sha256": self.ledger_sha256,
                "numerals_gated": self.numerals_gated,
                "untraced_count": self.untraced_count,
                "structural_fault_count": self.structural_fault_count,
                "security_fault_count": self.security_fault_count,
                "claim_fault_count": self.claim_fault_count,
                "figure_fault_count": self.figure_fault_count,
                "table_fault_count": self.table_fault_count,
                "forensic_fault_count": self.forensic_fault_count,
                "cross_modal_fault_count": self.cross_modal_fault_count,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        cert_hash = hashlib.sha256(cert_payload.encode("utf-8")).hexdigest()
        return AuditBadge(
            status=status,
            manuscript_path=self.manuscript_path,
            manuscript_sha256=self.manuscript_sha256,
            ledger_sha256=self.ledger_sha256,
            numerals_gated=self.numerals_gated,
            untraced_count=self.untraced_count,
            structural_fault_count=self.structural_fault_count,
            security_fault_count=self.security_fault_count,
            claim_fault_count=self.claim_fault_count,
            figure_fault_count=self.figure_fault_count,
            issued_at_utc=issued,
            certificate_sha256=cert_hash,
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "manuscript_path": self.manuscript_path,
            "manuscript_sha256": self.manuscript_sha256,
            "ledger_sha256": self.ledger_sha256,
            "status": "PASS" if self.passed else "BLOCKED",
            "blocks": self.blocks,
            "numerals_gated": self.numerals_gated,
            "untraced_count": self.untraced_count,
            "structural_fault_count": self.structural_fault_count,
            "security_fault_count": self.security_fault_count,
            "claim_fault_count": self.claim_fault_count,
            "figure_fault_count": self.figure_fault_count,
            "table_fault_count": self.table_fault_count,
            "forensic_fault_count": self.forensic_fault_count,
            "cross_modal_fault_count": self.cross_modal_fault_count,
            "missing_macro_keys": list(self.missing_macro_keys),
            "untraced": [u.to_dict() for u in self.untraced],
            "structural_faults": [f.to_dict() for f in self.structural_faults],
            "security_faults": [sf.to_dict() for sf in self.security_faults],
            "claim_faults": [cf.to_dict() for cf in self.claim_faults],
            "figure_faults": [ff.to_dict() for ff in self.figure_faults],
            "table_faults": [tf.to_dict() for tf in self.table_faults],
            "forensic_faults": [fr.to_dict() for fr in self.forensic_faults],
            "cross_modal_faults": [cm.to_dict() for cm in self.cross_modal_faults],
        }

    def format_github_annotations(self) -> str:
        """Emit native GitHub Actions workflow commands (`::error ...`)."""
        lines: List[str] = []
        file_ref = self.manuscript_path
        for u in self.untraced:
            msg = f"[{u.diagnosis.category}] {u.diagnosis.detail}".replace("\n", " ")
            lines.append(
                f"::error file={file_ref},line={u.line},col={u.column},title=NumberBank Untraced Numeral::{msg}"
            )
        for sf in self.structural_faults:
            msg = f"[{sf.fault_type}] {sf.message}".replace("\n", " ")
            lines.append(
                f"::error file={file_ref},line={sf.line},col={sf.column},title=NumberBank Structural Fault::{msg}"
            )
        for sec in self.security_faults:
            msg = f"[{sec.fault_type}] {sec.message}".replace("\n", " ")
            lines.append(
                f"::error file={file_ref},line={sec.line},col={sec.column},title=NumberBank Security Fault::{msg}"
            )
        for cf in self.claim_faults:
            msg = f"[{cf.fault_type}] {cf.message}".replace("\n", " ")
            lines.append(
                f"::error file={file_ref},line={cf.line},col={cf.column},title=NumberBank Claim Consistency Fault::{msg}"
            )
        for ff in self.figure_faults:
            msg = f"[{ff.fault_type}] {ff.message}".replace("\n", " ")
            lines.append(
                f"::error file={file_ref},line={ff.line},title=NumberBank Figure Integrity Fault::{msg}"
            )
        for tf in self.table_faults:
            msg = f"[{tf.fault_type}] {tf.message}".replace("\n", " ")
            lines.append(
                f"::error file={file_ref},line={tf.line},col={tf.column},title=NumberBank Table Algebra Fault::{msg}"
            )
        for fr in self.forensic_faults:
            msg = f"[{fr.fault_type}] {fr.message}".replace("\n", " ")
            lines.append(
                f"::error file={file_ref},line={fr.line},col={fr.column},title=NumberBank Statistical Forensic Fault::{msg}"
            )
        for cm in self.cross_modal_faults:
            msg = f"[{cm.fault_type}] {cm.message}".replace("\n", " ")
            lines.append(
                f"::error file={file_ref},line={cm.line},col={cm.column},title=NumberBank Cross-Modal Contradiction::{msg}"
            )
        for mk in self.missing_macro_keys:
            lines.append(
                f"::error file={file_ref},title=NumberBank Missing Macro Key::Template references unknown ledger key '{mk}'"
            )
        return "\n".join(lines)

    def format_markdown_summary(self) -> str:
        """Format a crisp Markdown table suitable for GitHub Actions Job Summary / PR comments."""
        icon = "PASS — Ledger-Verified Numerals" if self.passed else "BLOCKED — Integrity Gate Failed"
        lines = [
            f"### NumberBank Integrity Gate: **{icon}**",
            "",
            "| Metric | Value |",
            "| :--- | :--- |",
            f"| Manuscript | `{self.manuscript_path}` |",
            f"| Gated Empirical Numerals | `{self.numerals_gated}` |",
            f"| Untraced / Drifted Numerals | `{self.untraced_count}` |",
            f"| Structural LaTeX Faults | `{self.structural_fault_count}` |",
            f"| Security / Evasion Faults | `{self.security_fault_count}` |",
            f"| Semantic Claim Faults | `{self.claim_fault_count}` |",
            f"| Vector Figure / Lie-Factor Faults | `{self.figure_fault_count}` |",
            f"| Table Algebra / Bolding Faults | `{self.table_fault_count}` |",
            f"| Statistical Forensic Faults | `{self.forensic_fault_count}` |",
            f"| Cross-Modal Graph Faults | `{self.cross_modal_fault_count}` |",
            f"| Ledger SHA-256 | `{self.ledger_sha256[:16]}...` |",
            f"| Manuscript SHA-256 | `{self.manuscript_sha256[:16]}...` |",
            "",
        ]
        if self.untraced:
            lines.append("#### Untraced / Drifted Numeric Literals")
            lines.append("")
            lines.append("| Line:Col | Literal | Diagnosis | Expected / Nearest Key |")
            lines.append("| :--- | :--- | :--- | :--- |")
            for u in self.untraced:
                exp = (
                    f"`{u.diagnosis.expected_value}` (`{u.diagnosis.nearest_key}`)"
                    if u.diagnosis.nearest_key and u.diagnosis.expected_value
                    else "*(none in ledger)*"
                )
                lines.append(
                    f"| `{u.line}:{u.column}` | `{u.raw}` | `{u.diagnosis.category}` | {exp} |"
                )
            lines.append("")
        if self.structural_faults:
            lines.append("#### Structural LaTeX & Reference Faults")
            lines.append("")
            lines.append("| Line:Col | Fault Class | Details |")
            lines.append("| :--- | :--- | :--- |")
            for sf in self.structural_faults:
                lines.append(f"| `{sf.line}:{sf.column}` | `{sf.fault_type}` | {sf.message} |")
            lines.append("")
        if self.security_faults:
            lines.append("#### Adversarial Security & Evasion Faults")
            lines.append("")
            lines.append("| Line:Col | Security Class | Details |")
            lines.append("| :--- | :--- | :--- |")
            for sec in self.security_faults:
                lines.append(f"| `{sec.line}:{sec.column}` | `{sec.fault_type}` | {sec.message} |")
            lines.append("")
        if self.claim_faults:
            lines.append("#### Semantic & Statistical Claim Consistency Faults")
            lines.append("")
            lines.append("| Line:Col | Claim Class | Details |")
            lines.append("| :--- | :--- | :--- |")
            for cf in self.claim_faults:
                lines.append(f"| `{cf.line}:{cf.column}` | `{cf.fault_type}` | {cf.message} |")
            lines.append("")
        if self.figure_faults:
            lines.append("#### Vector Figure & Lie-Factor Integrity Faults")
            lines.append("")
            lines.append("| Line | Figure Fault Class | Details |")
            lines.append("| :--- | :--- | :--- |")
            for ff in self.figure_faults:
                lines.append(f"| `{ff.line}` | `{ff.fault_type}` | {ff.message} |")
            lines.append("")
        if self.table_faults:
            lines.append("#### Table Algebra, Bolding & Axiom Faults")
            lines.append("")
            lines.append("| Line:Col | Table Fault Class | Details |")
            lines.append("| :--- | :--- | :--- |")
            for tf in self.table_faults:
                lines.append(f"| `{tf.line}:{tf.column}` | `{tf.fault_type}` | {tf.message} |")
            lines.append("")
        if self.forensic_faults:
            lines.append("#### Statistical Forensic Faults (GRIM / GRIMMER / SPRITE / statcheck)")
            lines.append("")
            lines.append("| Line:Col | Forensic Class | Details |")
            lines.append("| :--- | :--- | :--- |")
            for fr in self.forensic_faults:
                lines.append(f"| `{fr.line}:{fr.column}` | `{fr.fault_type}` | {fr.message} |")
            lines.append("")
        if self.cross_modal_faults:
            lines.append("#### Cross-Modal Consistency Faults")
            lines.append("")
            lines.append("| Line:Col | Cross-Modal Class | Details |")
            lines.append("| :--- | :--- | :--- |")
            for cm in self.cross_modal_faults:
                lines.append(f"| `{cm.line}:{cm.column}` | `{cm.fault_type}` | {cm.message} |")
            lines.append("")
        return "\n".join(lines)

    def to_sarif(self) -> Dict[str, Any]:
        """Emit SARIF 2.1.0 report for GitHub Code Scanning / Security tab."""
        results: List[Dict[str, Any]] = []
        for u in self.untraced:
            results.append(
                {
                    "ruleId": f"numberbank/{u.diagnosis.category}",
                    "level": "error",
                    "message": {"text": u.diagnosis.detail},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": self.manuscript_path},
                                "region": {"startLine": u.line, "startColumn": u.column},
                            }
                        }
                    ],
                }
            )
        for sf in self.structural_faults:
            results.append(
                {
                    "ruleId": f"numberbank/{sf.fault_type}",
                    "level": "error",
                    "message": {"text": sf.message},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": self.manuscript_path},
                                "region": {"startLine": sf.line, "startColumn": sf.column},
                            }
                        }
                    ],
                }
            )
        for sec in self.security_faults:
            results.append(
                {
                    "ruleId": f"numberbank/{sec.fault_type}",
                    "level": "error",
                    "message": {"text": sec.message},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": self.manuscript_path},
                                "region": {"startLine": sec.line, "startColumn": sec.column},
                            }
                        }
                    ],
                }
            )
        for cf in self.claim_faults:
            results.append(
                {
                    "ruleId": f"numberbank/{cf.fault_type}",
                    "level": "error",
                    "message": {"text": cf.message},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": self.manuscript_path},
                                "region": {"startLine": cf.line, "startColumn": cf.column},
                            }
                        }
                    ],
                }
            )
        for ff in self.figure_faults:
            results.append(
                {
                    "ruleId": f"numberbank/{ff.fault_type}",
                    "level": "error",
                    "message": {"text": ff.message},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": self.manuscript_path},
                                "region": {"startLine": ff.line, "startColumn": 1},
                            }
                        }
                    ],
                }
            )
        for flt in (*self.table_faults, *self.forensic_faults, *self.cross_modal_faults):
            results.append(
                {
                    "ruleId": f"numberbank/{flt.fault_type}",
                    "level": "error",
                    "message": {"text": flt.message},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": self.manuscript_path},
                                "region": {"startLine": flt.line, "startColumn": flt.column},
                            }
                        }
                    ],
                }
            )
        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "NumberBank",
                            "version": "4.0.0",
                            "informationUri": "https://github.com/Bilwasiva/numberbank",
                        }
                    },
                    "results": results,
                }
            ],
        }

    def to_junit_xml(self) -> str:
        """Emit JUnit XML report for GitLab CI, Jenkins, CircleCI, and Azure Pipelines."""
        failures = (
            len(self.untraced)
            + len(self.structural_faults)
            + len(self.security_faults)
            + len(self.claim_faults)
            + len(self.figure_faults)
            + len(self.table_faults)
            + len(self.forensic_faults)
            + len(self.cross_modal_faults)
            + len(self.missing_macro_keys)
        )
        tests = max(1, self.numerals_gated + failures)
        suite_name = _xml_escape(f"NumberBank:{self.manuscript_path}")
        lines = [
            '<?xml version="1.0" encoding="UTF-8"?>',
            f'<testsuite name="{suite_name}" tests="{tests}" failures="{failures}" errors="0">',
        ]
        if failures == 0:
            lines.append(
                f'  <testcase classname="numberbank.gate" name="{_xml_escape(self.manuscript_path)} ({self.numerals_gated} numerals verified)" />'
            )
        for u in self.untraced:
            name = _xml_escape(f"{self.manuscript_path}:{u.line}:{u.column} [{u.diagnosis.category}] {u.raw}")
            msg = _xml_escape(u.diagnosis.detail)
            lines.append(f'  <testcase classname="numberbank.numeral" name="{name}">')
            lines.append(f'    <failure type="{_xml_escape(u.diagnosis.category)}" message="{msg}">{msg}</failure>')
            lines.append("  </testcase>")
        for sf in self.structural_faults:
            name = _xml_escape(f"{self.manuscript_path}:{sf.line}:{sf.column} [{sf.fault_type}]")
            msg = _xml_escape(sf.message)
            lines.append(f'  <testcase classname="numberbank.structural" name="{name}">')
            lines.append(f'    <failure type="{_xml_escape(sf.fault_type)}" message="{msg}">{msg}</failure>')
            lines.append("  </testcase>")
        for sec in self.security_faults:
            name = _xml_escape(f"{self.manuscript_path}:{sec.line}:{sec.column} [{sec.fault_type}]")
            msg = _xml_escape(sec.message)
            lines.append(f'  <testcase classname="numberbank.security" name="{name}">')
            lines.append(f'    <failure type="{_xml_escape(sec.fault_type)}" message="{msg}">{msg}</failure>')
            lines.append("  </testcase>")
        for cf in self.claim_faults:
            name = _xml_escape(f"{self.manuscript_path}:{cf.line}:{cf.column} [{cf.fault_type}]")
            msg = _xml_escape(cf.message)
            lines.append(f'  <testcase classname="numberbank.claim" name="{name}">')
            lines.append(f'    <failure type="{_xml_escape(cf.fault_type)}" message="{msg}">{msg}</failure>')
            lines.append("  </testcase>")
        for ff in self.figure_faults:
            name = _xml_escape(f"{self.manuscript_path}:{ff.line} [{ff.fault_type}]")
            msg = _xml_escape(ff.message)
            lines.append(f'  <testcase classname="numberbank.figure" name="{name}">')
            lines.append(f'    <failure type="{_xml_escape(ff.fault_type)}" message="{msg}">{msg}</failure>')
            lines.append("  </testcase>")
        for flt in (*self.table_faults, *self.forensic_faults, *self.cross_modal_faults):
            name = _xml_escape(f"{self.manuscript_path}:{flt.line}:{flt.column} [{flt.fault_type}]")
            msg = _xml_escape(flt.message)
            lines.append(f'  <testcase classname="numberbank.v4" name="{name}">')
            lines.append(f'    <failure type="{_xml_escape(flt.fault_type)}" message="{msg}">{msg}</failure>')
            lines.append("  </testcase>")
        for mk in self.missing_macro_keys:
            name = _xml_escape(f"{self.manuscript_path} [missing_macro_key] {mk}")
            msg = _xml_escape(f"Unknown ledger key referenced by macro: {mk}")
            lines.append(f'  <testcase classname="numberbank.macro" name="{name}">')
            lines.append(f'    <failure type="missing_macro_key" message="{msg}">{msg}</failure>')
            lines.append("  </testcase>")
        lines.append("</testsuite>")
        return "\n".join(lines) + "\n"


_GLOBAL_MATCHER_CACHE: Dict[Tuple[str, int], LedgerMatcherIndex] = {}


class NumberBankGate:
    """Unified Pass 2 AST + IEEE-754 + Structural + Security + Claim + Figure + Table Algebra + Forensics + Cross-Modal Gate."""

    def __init__(
        self,
        *,
        d_min: int = 1,
        check_structural: bool = True,
        check_security: bool = True,
        check_claims: bool = True,
        check_figures: bool = True,
        check_tables: bool = True,
        check_forensics: bool = True,
        check_cross_modal: bool = True,
        check_bidi: bool = True,
        extra_exempt_commands: Optional[Iterable[str]] = None,
    ) -> None:
        self.d_min = d_min
        self.check_structural = check_structural
        self.check_security = check_security
        self.check_claims = check_claims
        self.check_figures = check_figures
        self.check_tables = check_tables
        self.check_forensics = check_forensics
        self.check_cross_modal = check_cross_modal
        self.check_bidi = check_bidi
        self.lexer = LatexASTLexer(
            extra_exempt_commands=set(extra_exempt_commands or ())
        )
        self.structural = StructuralValidator()
        self._index_cache: Dict[Tuple[str, int], LedgerMatcherIndex] = _GLOBAL_MATCHER_CACHE

    def _get_matcher_index(self, ledger: Ledger, ledger_sha256: str) -> LedgerMatcherIndex:
        cache_key = (ledger_sha256, self.d_min)
        idx = self._index_cache.get(cache_key)
        if idx is None:
            idx = LedgerMatcherIndex(ledger.numeric_entries(), d_min=self.d_min)
            if len(self._index_cache) >= 64:
                self._index_cache.clear()
            self._index_cache[cache_key] = idx
        return idx

    def check_text(
        self,
        source: str,
        ledger: Ledger,
        *,
        manuscript_path: str = "<memory>.tex",
        manifest: Optional[SourceMapManifest] = None,
        bib_paths: Optional[Sequence[Union[str, Path]]] = None,
        source_dir: Optional[Union[str, Path]] = None,
        known_bib_keys: Optional[Iterable[str]] = None,
        extra_defined_labels: Optional[Iterable[str]] = None,
        structural_only: bool = False,
        is_latex: bool = True,
        custom_occurrences: Optional[List[NumericOccurrence]] = None,
        custom_macro_keys: Optional[Sequence[str]] = None,
    ) -> GateReport:
        """Run full NumberBank verification on manuscript source D."""
        manuscript_sha256 = hashlib.sha256(source.encode("utf-8")).hexdigest()
        ledger_sha256 = ledger.digest()

        # 1. Structural LaTeX gate (Table 4 Group B)
        structural_faults: List[StructuralFault] = []
        if is_latex and (self.check_structural or structural_only):
            structural_faults = self.structural.validate(
                source,
                bib_paths=bib_paths,
                source_dir=source_dir,
                known_bib_keys=known_bib_keys,
                extra_defined_labels=extra_defined_labels,
            )

        if structural_only:
            return GateReport(
                manuscript_path=manuscript_path,
                manuscript_sha256=manuscript_sha256,
                ledger_sha256=ledger_sha256,
                numerals_gated=0,
                untraced_count=0,
                structural_fault_count=len(structural_faults),
                missing_macro_keys=(),
                blocks=len(structural_faults) > 0,
                untraced=(),
                structural_faults=tuple(structural_faults),
                verified_bindings=(),
                security_faults=(),
                security_fault_count=0,
                claim_faults=(),
                claim_fault_count=0,
                figure_faults=(),
                figure_fault_count=0,
                table_faults=(),
                table_fault_count=0,
                forensic_faults=(),
                forensic_fault_count=0,
                cross_modal_faults=(),
                cross_modal_fault_count=0,
            )

        # 1b. Security & adversarial evasion gate (zero-width, Bidi Trojan Source, homoglyphs, macro hijacks)
        security_faults: List[SecurityFault] = []
        if self.check_security:
            security_faults = scan_security_faults(
                source, is_latex=is_latex, check_bidi=self.check_bidi
            )

        # 1c. Claim-level semantic & statistical consistency verifier
        claim_faults: List[ClaimFault] = []
        if self.check_claims:
            claim_faults = scan_claim_faults(source, is_latex=is_latex)

        # 1d. Embedded PGFPlots vector figure coordinate & axis-truncation gate
        figure_faults: List[FigureFault] = []
        if is_latex and self.check_figures and r"\begin{axis}" in source:
            fig_rep = audit_pgfplots_in_latex(source, ledger, source_path=manuscript_path, d_min=self.d_min)
            figure_faults = list(fig_rep.faults)

        # 1e & 1g. Parse LaTeX tables ONCE and share across Table Algebra & Cross-Modal Graph (v4.0)
        parsed_tables = (
            parse_latex_tables(source)
            if (is_latex and (self.check_tables or self.check_cross_modal) and r"\begin{tabular" in source)
            else []
        )
        table_faults: List[TableAlgebraFault] = []
        if self.check_tables and parsed_tables:
            table_faults = scan_table_algebra_faults(source, tables=parsed_tables)

        # 1f. Statistical Forensics: GRIM, GRIMMER, SPRITE bounds & exact t/z/F/chi2/r p-values (v4.0)
        forensic_faults: List[ForensicFault] = []
        if self.check_forensics:
            forensic_faults = scan_forensic_faults(source, is_latex=is_latex)

        cross_modal_faults: List[CrossModalFault] = []
        if self.check_cross_modal and parsed_tables:
            cross_modal_faults = list(scan_cross_modal_faults(source, tables=parsed_tables).faults)

        # 2. Verify any unexpanded Overleaf \nb{key} or {{nb:key}} references directly against ledger
        if custom_macro_keys is not None:
            macro_keys_all = list(custom_macro_keys)
        elif is_latex:
            macro_keys_all = [ref.key for ref in self.lexer.extract_macro_references(source)]
        else:
            macro_keys_all = []
        missing_macros = tuple(k for k in macro_keys_all if k not in ledger)

        # 3. Extract X_emp(D) via Pass 2 AST lexer (or multi-format adapter)
        occurrences: List[NumericOccurrence] = (
            custom_occurrences
            if custom_occurrences is not None
            else self.lexer.extract_empirical_numerals(source)
        )
        numeric_entries = ledger.numeric_entries()
        matcher_index = self._get_matcher_index(ledger, ledger_sha256)

        # Only trust manifest exact character spans if the manuscript hash hasn't shifted,
        # OR if the span still maps cleanly to a known binding key.
        manifest_usable = manifest is not None and manifest.ledger_sha256 == ledger_sha256
        exact_span_mode = manifest_usable and (manifest.manuscript_sha256 == manuscript_sha256)

        unique_context_bindings: Dict[Tuple[str, str], Any] = {}
        unique_left_bindings: Dict[str, Any] = {}
        context_lengths: Tuple[int, int] = (10, 10)
        if manifest_usable and manifest is not None and not exact_span_mode:
            counts: Dict[Tuple[str, str], int] = {}
            left_counts: Dict[str, int] = {}
            for cand in manifest.bindings:
                if cand.context_before and cand.context_after:
                    ctx_key = (cand.context_before, cand.context_after)
                    counts[ctx_key] = counts.get(ctx_key, 0) + 1
                if len(cand.context_before) >= 6:
                    left_counts[cand.context_before] = left_counts.get(cand.context_before, 0) + 1
            for cand in manifest.bindings:
                ctx_key = (cand.context_before, cand.context_after)
                if counts.get(ctx_key) == 1:
                    unique_context_bindings[ctx_key] = cand
                if len(cand.context_before) >= 6 and left_counts.get(cand.context_before) == 1:
                    unique_left_bindings[cand.context_before] = cand

        untraced: List[UntracedDiagnostic] = []
        verified_bindings: List[Tuple[str, str]] = []
        last_verified_key: Optional[str] = None

        for occ in occurrences:
            is_pm_ci = bool(_PM_PREFIX_RE.search(source[max(0, occ.start - 14) : occ.start]))
            binding = None
            if manifest_usable and manifest is not None:
                if exact_span_mode:
                    binding = manifest.lookup_span(occ.start, occ.end)
                elif unique_context_bindings or unique_left_bindings:
                    # Fast O(1) lookup for standard 10-char context anchors, with fallback for edges
                    lb, la = context_lengths
                    left_win = source[max(0, occ.start - lb) : occ.start]
                    right_win = source[occ.end : occ.end + la]
                    binding = unique_context_bindings.get((left_win, right_win))
                    if binding is None and (occ.start < lb or len(source) - occ.end < la):
                        for (cb, ca), cand in unique_context_bindings.items():
                            left = source[max(0, occ.start - len(cb)) : occ.start]
                            right = source[occ.end : occ.end + len(ca)]
                            if left == cb and right == ca:
                                binding = cand
                                break
                    if binding is None and left_win in unique_left_bindings:
                        cand = unique_left_bindings[left_win]
                        if abs(cand.start - occ.start) <= 64:
                            binding = cand
            if binding is not None and binding.key in ledger:
                # Keyed Pass 1 span binding: MUST match the specific ledger entry v_k (or sigma_k after \pm)
                entry = ledger[binding.key]
                res = (
                    match_ci_to_entry(occ.parsed, entry, d_min=self.d_min)
                    if is_pm_ci
                    else match_literal_to_entry(occ.parsed, entry, d_min=self.d_min)
                )
                if res.matched:
                    verified_bindings.append((occ.raw, res.entry_key))
                    if not is_pm_ci:
                        last_verified_key = entry.key
                else:
                    diag = diagnose_untraced_token(
                        occ.parsed,
                        numeric_entries,
                        bound_key=entry.key,
                        d_min=self.d_min,
                    )
                    untraced.append(
                        UntracedDiagnostic(
                            raw=occ.raw,
                            line=occ.line,
                            column=occ.column,
                            start=occ.start,
                            end=occ.end,
                            bound_key=entry.key,
                            diagnosis=diag,
                            snippet=occ.snippet,
                        )
                    )
            else:
                # Pass 2 value-set verification via O(1)-bucketed LedgerMatcherIndex
                matched_key: Optional[str] = None
                ci_bound_failed = False
                if is_pm_ci and last_verified_key and last_verified_key in ledger:
                    prev_entry = ledger[last_verified_key]
                    if prev_entry.ci_half_width is not None:
                        ci_res = match_ci_to_entry(occ.parsed, prev_entry, d_min=self.d_min)
                        if ci_res.matched:
                            matched_key = ci_res.entry_key
                        else:
                            # Strictly bound to the preceding metric's CI: do NOT allow a
                            # tampered half-width to accidentally collide with another key!
                            ci_bound_failed = True
                if matched_key is None and not ci_bound_failed:
                    matched_entry = matcher_index.find_match(occ.parsed)
                    if matched_entry is not None:
                        matched_key = matched_entry.key
                        last_verified_key = matched_entry.key
                if matched_key is None and is_pm_ci and not ci_bound_failed:
                    for cand_entry in numeric_entries:
                        if cand_entry.ci_half_width is not None:
                            ci_res = match_ci_to_entry(occ.parsed, cand_entry, d_min=self.d_min)
                            if ci_res.matched:
                                matched_key = ci_res.entry_key
                                break

                if matched_key is not None:
                    verified_bindings.append((occ.raw, matched_key))
                else:
                    diag = diagnose_untraced_token(
                        occ.parsed,
                        numeric_entries,
                        bound_key=last_verified_key if ci_bound_failed else None,
                        d_min=self.d_min,
                    )
                    untraced.append(
                        UntracedDiagnostic(
                            raw=occ.raw,
                            line=occ.line,
                            column=occ.column,
                            start=occ.start,
                            end=occ.end,
                            bound_key=last_verified_key if ci_bound_failed else None,
                            diagnosis=diag,
                            snippet=occ.snippet,
                        )
                    )

        # Include verified Overleaf \nb{...} macro invocations in total gated count
        verified_macros = len(macro_keys_all) - len(missing_macros)
        total_gated = len(occurrences) + verified_macros
        untraced_total = len(untraced) + len(missing_macros)
        blocks = (
            (untraced_total > 0)
            or (len(structural_faults) > 0)
            or (len(security_faults) > 0)
            or (len(claim_faults) > 0)
            or (len(figure_faults) > 0)
            or (len(table_faults) > 0)
            or (len(forensic_faults) > 0)
            or (len(cross_modal_faults) > 0)
        )

        return GateReport(
            manuscript_path=manuscript_path,
            manuscript_sha256=manuscript_sha256,
            ledger_sha256=ledger_sha256,
            numerals_gated=total_gated,
            untraced_count=untraced_total,
            structural_fault_count=len(structural_faults),
            missing_macro_keys=missing_macros,
            blocks=blocks,
            untraced=tuple(untraced),
            structural_faults=tuple(structural_faults),
            verified_bindings=tuple(verified_bindings),
            security_faults=tuple(security_faults),
            security_fault_count=len(security_faults),
            claim_faults=tuple(claim_faults),
            claim_fault_count=len(claim_faults),
            figure_faults=tuple(figure_faults),
            figure_fault_count=len(figure_faults),
            table_faults=tuple(table_faults),
            table_fault_count=len(table_faults),
            forensic_faults=tuple(forensic_faults),
            forensic_fault_count=len(forensic_faults),
            cross_modal_faults=tuple(cross_modal_faults),
            cross_modal_fault_count=len(cross_modal_faults),
        )

    def check_file(
        self,
        manuscript_path: Union[str, Path],
        ledger: Ledger,
        *,
        sourcemap_path: Optional[Union[str, Path]] = None,
        bib_paths: Optional[Sequence[Union[str, Path]]] = None,
        structural_only: bool = False,
    ) -> GateReport:
        path = Path(manuscript_path)
        suffix = path.suffix.lower()
        if suffix in (".md", ".qmd", ".ipynb", ".typ"):
            from numberbank.formats import gate_multiformat_file

            return gate_multiformat_file(path, ledger, gate=self)
        source = path.read_text(encoding="utf-8")
        manifest = SourceMapManifest.load(sourcemap_path) if sourcemap_path is not None else None
        return self.check_text(
            source,
            ledger,
            manuscript_path=str(path),
            manifest=manifest,
            bib_paths=bib_paths,
            source_dir=path.parent,
            structural_only=structural_only,
        )
