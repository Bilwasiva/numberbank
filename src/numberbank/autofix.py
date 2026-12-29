"""Deterministic Auto-Remediator & IDE / LSP Quick-Fix Generator (`numberbank fix`).

Repairs unambiguously diagnosed numeric drift in LaTeX manuscripts directly from
the cryptographic `Ledger` and Pass 1 `SourceMapManifest` — turning hours of manual
rebuttal / camera-ready number updates into a 50 ms deterministic patch:
  - Repairs Pass 1 bound-span drift (exact key known from M_D)
  - Repairs unambiguous 1-ULP rounding drift, digit transpositions, and sign flips
  - NEVER fabricates or guesses repairs for unbacked hallucinated numbers (flags
    them explicitly as `requires_manual_removal`)
  - Emits unified git-style diffs AND LSP / VS Code diagnostic quick-fix JSON
"""

from __future__ import annotations

import difflib
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from numberbank.compiler import SourceMapManifest
from numberbank.gate import NumberBankGate, UntracedDiagnostic
from numberbank.ledger import DType, Ledger
from numberbank.matcher import parse_numeric_token, round_half_to_even

_AUTO_FIXABLE_CATEGORIES = {
    "rounding_drift_1ulp",
    "digit_transposition",
    "sign_flip",
    "scale_error_pct",
    "stale_drift",
}


@dataclass(frozen=True)
class QuickFixPatch:
    """Single deterministic machine-applicable edit (VS Code / LSP / CLI compatible)."""

    file: str
    line: int
    column: int
    start: int
    end: int
    old_text: str
    new_text: str
    ledger_key: str
    category: str
    reason: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "file": self.file,
            "line": self.line,
            "column": self.column,
            "span": [self.start, self.end],
            "old_text": self.old_text,
            "new_text": self.new_text,
            "ledger_key": self.ledger_key,
            "category": self.category,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class AutoFixResult:
    """Complete output of running deterministic ledger-backed auto-remediation."""

    manuscript_path: str
    fixed_source: str
    unified_diff: str
    patches: Tuple[QuickFixPatch, ...]
    unfixable: Tuple[UntracedDiagnostic, ...]

    @property
    def fully_resolved(self) -> bool:
        return len(self.unfixable) == 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "manuscript_path": self.manuscript_path,
            "patches_applied": len(self.patches),
            "unfixable_count": len(self.unfixable),
            "fully_resolved": self.fully_resolved,
            "patches": [p.to_dict() for p in self.patches],
            "unfixable": [u.to_dict() for u in self.unfixable],
        }

    def format_summary(self) -> str:
        lines = [
            f"NumberBank Auto-Fix: {len(self.patches)} deterministic patch(es), "
            f"{len(self.unfixable)} unbacked literal(s) requiring manual removal.",
        ]
        for p in self.patches:
            lines.append(
                f"  [FIX]    {p.file}:{p.line}:{p.column}  {p.old_text!r} -> {p.new_text!r} "
                f"({p.category}, key={p.ledger_key!r})"
            )
        for u in self.unfixable:
            lines.append(
                f"  [MANUAL] {self.manuscript_path}:{u.line}:{u.column}  {u.raw!r} "
                f"({u.diagnosis.category}) — unbacked numeral; remove or record in ledger."
            )
        return "\n".join(lines)


def _format_repaired_literal(
    raw_old: str,
    ledger: Ledger,
    key: str,
    *,
    is_ci_halfwidth: bool = False,
    to_macro: bool = False,
) -> Optional[str]:
    if key not in ledger:
        return None
    entry = ledger[key]
    if not entry.is_numeric:
        return None

    has_tex_pct = raw_old.endswith(r"\%")
    has_plain_pct = raw_old.endswith("%") and not has_tex_pct
    parsed = parse_numeric_token(raw_old)
    decimals = parsed.decimals
    is_pct = has_tex_pct or has_plain_pct or entry.dtype == DType.PCT

    if to_macro and not is_ci_halfwidth:
        if entry.dtype == DType.INT:
            return f"\\nb{{{key}}}"
        if is_pct:
            return f"\\nbpct[{max(1, decimals)}]{{{key}}}"
        return f"\\nb[{max(1, decimals)}]{{{key}}}"

    if is_ci_halfwidth and entry.ci_half_width is not None:
        raw_val = Decimal(str(entry.ci_half_width))
    else:
        raw_val = Decimal(str(entry.value))

    if entry.dtype == DType.INT and not is_ci_halfwidth:
        return str(int(entry.value))

    scale = Decimal(100) if (has_tex_pct or has_plain_pct) else Decimal(1)
    d = max(1, decimals)
    rounded = round_half_to_even(raw_val * scale, d)
    sign_prefix = "+" if raw_old.startswith("+") and rounded > 0 else ""
    suffix = r"\%" if has_tex_pct else ("%" if has_plain_pct else "")
    return f"{sign_prefix}{rounded:.{d}f}{suffix}"


def autofix_manuscript(
    source: str,
    ledger: Ledger,
    *,
    manuscript_path: str = "paper.tex",
    manifest: Optional[SourceMapManifest] = None,
    d_min: int = 1,
    to_macro: bool = False,
) -> AutoFixResult:
    """Compute deterministic patches for drifted/bound numerals from `ledger` and `manifest`."""
    gate = NumberBankGate(d_min=d_min, check_structural=False, check_security=False, check_claims=False, check_figures=False)
    rep = gate.check_text(source, ledger, manuscript_path=manuscript_path, manifest=manifest)

    patches: List[QuickFixPatch] = []
    unfixable: List[UntracedDiagnostic] = []

    for u in rep.untraced:
        # Check if preceded by \pm (CI half-width drift)
        prefix = source[max(0, u.start - 14) : u.start]
        is_pm_ci = ("\\pm" in prefix) or ("\u00b1" in prefix)

        target_key: Optional[str] = None
        if u.bound_key is not None and u.bound_key in ledger:
            target_key = u.bound_key
        elif u.diagnosis.category in _AUTO_FIXABLE_CATEGORIES and u.diagnosis.nearest_key in ledger:
            # Only auto-fix unbound stale drift if it's close (rounding/transposition/sign_flip)
            if u.diagnosis.category in ("rounding_drift_1ulp", "digit_transposition", "sign_flip", "scale_error_pct"):
                target_key = u.diagnosis.nearest_key

        if target_key is None:
            unfixable.append(u)
            continue

        repaired = _format_repaired_literal(
            u.raw,
            ledger,
            target_key,
            is_ci_halfwidth=is_pm_ci,
            to_macro=to_macro,
        )
        if repaired is None or repaired == u.raw:
            unfixable.append(u)
            continue

        patches.append(
            QuickFixPatch(
                file=manuscript_path,
                line=u.line,
                column=u.column,
                start=u.start,
                end=u.end,
                old_text=u.raw,
                new_text=repaired,
                ledger_key=target_key,
                category=u.diagnosis.category,
                reason=u.diagnosis.detail,
            )
        )

    fixed = source
    for p in sorted(patches, key=lambda x: x.start, reverse=True):
        fixed = fixed[: p.start] + p.new_text + fixed[p.end :]

    diff = "".join(
        difflib.unified_diff(
            source.splitlines(keepends=True),
            fixed.splitlines(keepends=True),
            fromfile=f"a/{Path(manuscript_path).name}",
            tofile=f"b/{Path(manuscript_path).name}",
        )
    )
    return AutoFixResult(
        manuscript_path=manuscript_path,
        fixed_source=fixed,
        unified_diff=diff,
        patches=tuple(patches),
        unfixable=tuple(unfixable),
    )
