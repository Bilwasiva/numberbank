"""Multi-file LaTeX Project Resolver & Aggregated Integrity Gate.

Handles real conference papers split across `main.tex`, `sections/*.tex`,
`tables/*.tex`, and `appendix.tex` via `\\input`, `\\include`, and `\\subfile`:
  - Recursively discovers included `.tex` files with cycle protection
  - Resolves cross-file `\\label{...}` and `\\ref{...}` definitions cleanly
  - Aggregates `.bib` and `\\bibitem` keys across the full paper tree
  - Preserves exact per-file line and column diagnostics in text, JSON, SARIF,
    and GitHub Actions annotations
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple, Union

from numberbank.compiler import SourceMapManifest
from numberbank.gate import AuditBadge, GateReport, NumberBankGate
from numberbank.ledger import Ledger
from numberbank.structural import (
    BIBLIOGRAPHY_CMD_RE,
    BIBITEM_RE,
    LABEL_CMD_RE,
    _strip_comments_and_verbatim,
    parse_bib_keys,
)

INPUT_CMD_RE = re.compile(r"\\(?:input|include|subfile)\{([^{}]+)\}")


@dataclass(frozen=True)
class ProjectGraph:
    """Resolved multi-file LaTeX manuscript graph rooted at `root_tex`."""

    root_tex: Path
    tex_files: Tuple[Path, ...]
    bib_files: Tuple[Path, ...]
    defined_labels: Tuple[str, ...]
    defined_bib_keys: Tuple[str, ...]
    missing_includes: Tuple[Tuple[Path, str], ...]


@dataclass(frozen=True)
class MultiFileGateReport:
    """Aggregated integrity gate report across a multi-file LaTeX paper."""

    root_manuscript: str
    combined_sha256: str
    ledger_sha256: str
    files: Tuple[GateReport, ...]
    missing_includes: Tuple[Tuple[str, str], ...] = ()

    @property
    def numerals_gated(self) -> int:
        return sum(f.numerals_gated for f in self.files)

    @property
    def untraced_count(self) -> int:
        return sum(f.untraced_count for f in self.files)

    @property
    def structural_fault_count(self) -> int:
        return sum(f.structural_fault_count for f in self.files)

    @property
    def security_fault_count(self) -> int:
        return sum(f.security_fault_count for f in self.files)

    @property
    def claim_fault_count(self) -> int:
        return sum(f.claim_fault_count for f in self.files)

    @property
    def figure_fault_count(self) -> int:
        return sum(f.figure_fault_count for f in self.files)

    @property
    def table_fault_count(self) -> int:
        return sum(f.table_fault_count for f in self.files)

    @property
    def forensic_fault_count(self) -> int:
        return sum(f.forensic_fault_count for f in self.files)

    @property
    def cross_modal_fault_count(self) -> int:
        return sum(f.cross_modal_fault_count for f in self.files)

    @property
    def blocks(self) -> bool:
        return any(f.blocks for f in self.files) or len(self.missing_includes) > 0

    @property
    def passed(self) -> bool:
        return not self.blocks

    def badge(self) -> AuditBadge:
        status = "VERIFIED" if self.passed else "BLOCKED"
        issued = datetime.now(timezone.utc).isoformat(timespec="seconds")
        cert_payload = json.dumps(
            {
                "status": status,
                "manuscript_sha256": self.combined_sha256,
                "ledger_sha256": self.ledger_sha256,
                "files": len(self.files),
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
            manuscript_path=self.root_manuscript,
            manuscript_sha256=self.combined_sha256,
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
            "root_manuscript": self.root_manuscript,
            "file_count": len(self.files),
            "combined_sha256": self.combined_sha256,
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
            "missing_includes": [
                {"source": src, "target": tgt} for src, tgt in self.missing_includes
            ],
            "files": [f.to_dict() for f in self.files],
        }

    def format_github_annotations(self) -> str:
        chunks = [f.format_github_annotations() for f in self.files]
        for src, tgt in self.missing_includes:
            chunks.append(
                f"::error file={src},title=NumberBank Missing Include::Included LaTeX file '{tgt}' not found."
            )
        return "\n".join(c for c in chunks if c)

    def format_markdown_summary(self) -> str:
        if len(self.files) == 1 and not self.missing_includes:
            return self.files[0].format_markdown_summary()
        icon = "PASS — Ledger-Verified Numerals" if self.passed else "BLOCKED — Integrity Gate Failed"
        lines = [
            f"### NumberBank Multi-File Integrity Gate: **{icon}**",
            "",
            "| Metric | Value |",
            "| :--- | :--- |",
            f"| Root Manuscript | `{self.root_manuscript}` ({len(self.files)} files) |",
            f"| Total Gated Numerals | `{self.numerals_gated}` |",
            f"| Untraced / Drifted Numerals | `{self.untraced_count}` |",
            f"| Structural LaTeX Faults | `{self.structural_fault_count}` |",
            f"| Security / Evasion Faults | `{self.security_fault_count}` |",
            f"| Semantic Claim Faults | `{self.claim_fault_count}` |",
            f"| Vector Figure Faults | `{self.figure_fault_count}` |",
            f"| Table Algebra Faults | `{self.table_fault_count}` |",
            f"| Statistical Forensic Faults | `{self.forensic_fault_count}` |",
            f"| Cross-Modal Faults | `{self.cross_modal_fault_count}` |",
            f"| Ledger SHA-256 | `{self.ledger_sha256[:16]}...` |",
            "",
            "| File | Numerals | Untraced | Structural | Security | Claims | Figures | Tables/Forensics | Status |",
            "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |",
        ]
        for f in self.files:
            st = "PASS" if f.passed else "BLOCKED"
            tf_tot = f.table_fault_count + f.forensic_fault_count + f.cross_modal_fault_count
            lines.append(
                f"| `{f.manuscript_path}` | `{f.numerals_gated}` | `{f.untraced_count}` | `{f.structural_fault_count}` | `{f.security_fault_count}` | `{f.claim_fault_count}` | `{f.figure_fault_count}` | `{tf_tot}` | **{st}** |"
            )
        lines.append("")
        for f in self.files:
            if not f.passed:
                lines.append(f.format_markdown_summary())
        return "\n".join(lines)

    def to_sarif(self) -> Dict[str, Any]:
        results: List[Dict[str, Any]] = []
        for f in self.files:
            results.extend(f.to_sarif()["runs"][0]["results"])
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
        """Emit aggregated JUnit XML across all checked files."""
        if len(self.files) == 1 and not self.missing_includes:
            return self.files[0].to_junit_xml()
        from xml.sax.saxutils import escape as _xml_escape

        parts = ['<?xml version="1.0" encoding="UTF-8"?>', "<testsuites>"]
        for f in self.files:
            inner = f.to_junit_xml().splitlines()[1:]
            parts.extend(f"  {line}" for line in inner)
        if self.missing_includes:
            parts.append(
                f'  <testsuite name="NumberBank:includes" tests="{len(self.missing_includes)}" failures="{len(self.missing_includes)}" errors="0">'
            )
            for src, tgt in self.missing_includes:
                msg = _xml_escape(f"Included LaTeX file '{tgt}' not found from '{src}'.")
                parts.append(f'    <testcase classname="numberbank.include" name="{_xml_escape(tgt)}">')
                parts.append(f'      <failure type="missing_include" message="{msg}">{msg}</failure>')
                parts.append("    </testcase>")
            parts.append("  </testsuite>")
        parts.append("</testsuites>")
        return "\n".join(parts) + "\n"


def _resolve_tex_target(current_file: Path, root_dir: Path, raw_target: str) -> Optional[Path]:
    name = raw_target.strip()
    if not name:
        return None
    # Skip auto-generated pure-macro definitions file
    if Path(name).stem == "numberbank_macros":
        return None
    candidates: List[Path] = []
    for base in (root_dir, current_file.parent):
        p = base / name
        candidates.append(p)
        if not name.endswith(".tex"):
            candidates.append(base / f"{name}.tex")
    for cand in candidates:
        if cand.is_file():
            return cand.resolve()
    return None


def discover_project_files(
    root_tex: Union[str, Path],
    *,
    extra_bib_paths: Optional[Sequence[Union[str, Path]]] = None,
    recursive: bool = True,
) -> ProjectGraph:
    """Walk `\\input`/`\\include`/`\\subfile` graph rooted at `root_tex`."""
    root = Path(root_tex).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Manuscript file not found: {root}")
    root_dir = root.parent

    visited: Set[Path] = set()
    ordered_tex: List[Path] = []
    bib_set: List[Path] = []
    seen_bibs: Set[Path] = set()
    labels: Set[str] = set()
    bib_keys: Set[str] = set()
    missing: List[Tuple[Path, str]] = []

    if extra_bib_paths:
        for bp in extra_bib_paths:
            resolved = Path(bp).resolve()
            if resolved not in seen_bibs and resolved.exists():
                seen_bibs.add(resolved)
                bib_set.append(resolved)

    def _walk(tex_path: Path) -> None:
        if tex_path in visited:
            return
        visited.add(tex_path)
        ordered_tex.append(tex_path)
        src = tex_path.read_text(encoding="utf-8", errors="replace")
        cleaned = _strip_comments_and_verbatim(src)

        for m in LABEL_CMD_RE.finditer(cleaned):
            labels.add(m.group(1).strip())
        for m in BIBITEM_RE.finditer(cleaned):
            bib_keys.add(m.group(1).strip())

        for m in BIBLIOGRAPHY_CMD_RE.finditer(cleaned):
            for raw_b in m.group(1).split(","):
                bname = raw_b.strip()
                if not bname:
                    continue
                for base in (root_dir, tex_path.parent):
                    cand = base / (bname if bname.endswith(".bib") else f"{bname}.bib")
                    if cand.is_file():
                        rc = cand.resolve()
                        if rc not in seen_bibs:
                            seen_bibs.add(rc)
                            bib_set.append(rc)
                        break

        if recursive:
            for m in INPUT_CMD_RE.finditer(cleaned):
                raw_target = m.group(1).strip()
                if Path(raw_target).stem == "numberbank_macros":
                    continue
                resolved = _resolve_tex_target(tex_path, root_dir, raw_target)
                if resolved is not None:
                    _walk(resolved)
                elif not raw_target.endswith((".sty", ".cls", ".def", ".aux", ".bbl", ".pgf", ".pdf_tex")):
                    # Only treat missing .tex includes inside project body as missing
                    missing.append((tex_path, raw_target))

    _walk(root)
    if bib_set:
        bib_keys.update(parse_bib_keys(bib_set))

    return ProjectGraph(
        root_tex=root,
        tex_files=tuple(ordered_tex),
        bib_files=tuple(bib_set),
        defined_labels=tuple(sorted(labels)),
        defined_bib_keys=tuple(sorted(bib_keys)),
        missing_includes=tuple(missing),
    )


def gate_project(
    root_tex: Union[str, Path],
    ledger: Ledger,
    *,
    gate: Optional[NumberBankGate] = None,
    sourcemap_path: Optional[Union[str, Path]] = None,
    bib_paths: Optional[Sequence[Union[str, Path]]] = None,
    recursive: bool = True,
    structural_only: bool = False,
) -> MultiFileGateReport:
    """Gate a single-file or multi-file LaTeX project with cross-file label/bib resolution."""
    active_gate = gate or NumberBankGate()
    root_input = Path(root_tex)
    if root_input.suffix.lower() in (".md", ".qmd", ".ipynb", ".typ"):
        from numberbank.formats import gate_multiformat_file

        rep = gate_multiformat_file(root_input, ledger, gate=active_gate)
        return MultiFileGateReport(
            root_manuscript=str(root_input),
            combined_sha256=rep.manuscript_sha256,
            ledger_sha256=ledger.digest(),
            files=(rep,),
            missing_includes=(),
        )
    graph = discover_project_files(root_input, extra_bib_paths=bib_paths, recursive=recursive)
    manifest = SourceMapManifest.load(sourcemap_path) if sourcemap_path is not None else None

    file_reports: List[GateReport] = []
    combined_hasher = hashlib.sha256()

    for idx, tex_file in enumerate(graph.tex_files):
        source = tex_file.read_text(encoding="utf-8")
        try:
            display_path = str(tex_file.relative_to(Path.cwd().resolve()))
        except ValueError:
            display_path = str(tex_file)

        rep = active_gate.check_text(
            source,
            ledger,
            manuscript_path=display_path,
            manifest=manifest if idx == 0 else None,
            bib_paths=graph.bib_files,
            source_dir=tex_file.parent,
            known_bib_keys=graph.defined_bib_keys,
            extra_defined_labels=graph.defined_labels,
            structural_only=structural_only,
        )
        file_reports.append(rep)
        combined_hasher.update(display_path.encode("utf-8"))
        combined_hasher.update(rep.manuscript_sha256.encode("utf-8"))

    missing_display = tuple((str(src), tgt) for src, tgt in graph.missing_includes)
    return MultiFileGateReport(
        root_manuscript=str(root_input),
        combined_sha256=combined_hasher.hexdigest(),
        ledger_sha256=ledger.digest(),
        files=tuple(file_reports),
        missing_includes=missing_display,
    )
