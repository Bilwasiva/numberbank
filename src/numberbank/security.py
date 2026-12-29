"""Security Hardening & Adversarial Evasion Detectors (Boundary I & II).

Closes adversarial evasion vectors against automated LaTeX/text integrity gates:
  1. `zero_width_evasion`       - Zero-width / invisible characters (U+200B, U+200C,
                                  U+200D, U+2060, U+FEFF, U+00AD) used to split
                                  numeric tokens like `0\\u200b.99` past regexes.
  2. `unicode_homoglyph_evasion`- Non-ASCII decimal digits (fullwidth `０-９`,
                                  math bold `𝟎-𝟗`, double-struck `𝟘-𝟡`, etc.) or
                                  fullwidth percent `％` smuggled into manuscripts.
  3. `macro_hijack_attempt`     - Attempting to redefine `\\nb`, `\\nbval`, `\\nbpct`,
                                  `\\nbci`, or `\\nbexpr` inside manuscript source
                                  (`\\renewcommand`, `\\def`, `\\gdef`, `\\let`).
"""

from __future__ import annotations

import hashlib
import re
import unicodedata
from dataclasses import dataclass
from typing import Dict, List, Sequence, Tuple

from numberbank.ast_lexer import _is_escaped, _line_col_table, _offset_to_line_col

ZERO_WIDTH_CHARS = {
    "\u200b": "ZERO WIDTH SPACE (U+200B)",
    "\u200c": "ZERO WIDTH NON-JOINER (U+200C)",
    "\u200d": "ZERO WIDTH JOINER (U+200D)",
    "\u2060": "WORD JOINER (U+2060)",
    "\u00ad": "SOFT HYPHEN (U+00AD)",
    "\ufeff": "ZERO WIDTH NO-BREAK SPACE / BOM (U+FEFF)",
}

MACRO_HIJACK_RE = re.compile(
    r"\\(?:renewcommand|def|gdef|edef|xdef|let|DeclareRobustCommand|RenewDocumentCommand)"
    r"\*?\s*\{?\s*\\(nb|nbval|nbpct|nbci|nbexpr)\b"
)


@dataclass(frozen=True)
class SecurityFault:
    """Adversarial evasion or macro-tampering fault detected by NumberBank Security Gate."""

    fault_type: str  # zero_width_evasion | unicode_homoglyph_evasion | macro_hijack_attempt
    line: int
    column: int
    message: str
    snippet: str = ""

    def to_dict(self) -> Dict[str, object]:
        return {
            "fault_type": self.fault_type,
            "line": self.line,
            "column": self.column,
            "message": self.message,
            "snippet": self.snippet,
        }


def _strip_latex_comments(source: str) -> str:
    chars = list(source)
    n = len(chars)
    i = 0
    while i < n:
        if chars[i] == "%" and not _is_escaped(source, i):
            while i < n and chars[i] != "\n":
                chars[i] = " "
                i += 1
        else:
            i += 1
    return "".join(chars)


def scan_security_faults(
    source: str,
    *,
    is_latex: bool = True,
    allow_macro_definitions: bool = False,
) -> List[SecurityFault]:
    """Scan manuscript text for adversarial obfuscation and macro-hijack attacks."""
    cleaned = _strip_latex_comments(source) if is_latex else source
    line_starts = _line_col_table(source)
    faults: List[SecurityFault] = []

    def _snippet(pos: int) -> str:
        lo = max(0, pos - 20)
        hi = min(len(source), pos + 25)
        return repr(source[lo:hi].replace("\n", " "))

    # 1. Zero-width / invisible character smuggling (ignore leading BOM at index 0)
    for idx, ch in enumerate(cleaned):
        if ch in ZERO_WIDTH_CHARS:
            if idx == 0 and ch == "\ufeff":
                continue
            line, col = _offset_to_line_col(idx, line_starts)
            faults.append(
                SecurityFault(
                    fault_type="zero_width_evasion",
                    line=line,
                    column=col,
                    message=f"Invisible character {ZERO_WIDTH_CHARS[ch]} detected in manuscript text.",
                    snippet=_snippet(idx),
                )
            )

    # 2. Non-ASCII Unicode digit / percent homoglyph smuggling (group contiguous runs)
    i = 0
    n = len(cleaned)
    while i < n:
        ch = cleaned[i]
        is_homoglyph_digit = ord(ch) > 127 and unicodedata.category(ch) == "Nd"
        is_homoglyph_pct = ch in ("\uff05", "\ufe6a")
        if is_homoglyph_digit or is_homoglyph_pct:
            start = i
            j = i + 1
            while j < n and (
                (ord(cleaned[j]) > 127 and unicodedata.category(cleaned[j]) == "Nd")
                or cleaned[j] in (".", ",", "\uff0e", "\uff05", "\ufe6a")
            ):
                j += 1
            raw_seq = cleaned[start:j]
            normalized = normalize_unicode_numerals(raw_seq)
            line, col = _offset_to_line_col(start, line_starts)
            faults.append(
                SecurityFault(
                    fault_type="unicode_homoglyph_evasion",
                    line=line,
                    column=col,
                    message=(
                        f"Non-ASCII numeric homoglyph sequence {raw_seq!r} "
                        f"(normalizes to {normalized!r}) blocked to prevent lexer evasion."
                    ),
                    snippet=_snippet(start),
                )
            )
            i = j
            continue
        i += 1

    # 3. TeX macro hijacking (\renewcommand{\nb}{...} or \def\nb{...})
    if is_latex and not allow_macro_definitions:
        for m in MACRO_HIJACK_RE.finditer(cleaned):
            line, col = _offset_to_line_col(m.start(), line_starts)
            faults.append(
                SecurityFault(
                    fault_type="macro_hijack_attempt",
                    line=line,
                    column=col,
                    message=(
                        f"Forbidden redefinition of NumberBank macro '\\{m.group(1)}' "
                        "inside manuscript source."
                    ),
                    snippet=_snippet(m.start()),
                )
            )

    faults.sort(key=lambda f: (f.line, f.column, f.fault_type))
    return faults


def normalize_unicode_numerals(text: str) -> str:
    """Convert Unicode decimal digits, fullwidth dots, and fullwidth percents to ASCII."""
    out: List[str] = []
    for ch in text:
        if ord(ch) > 127 and unicodedata.category(ch) == "Nd":
            out.append(str(unicodedata.decimal(ch)))
        elif ch == "\uff0e":
            out.append(".")
        elif ch in ("\uff05", "\ufe6a"):
            out.append("%")
        elif ch == "\u2212":
            out.append("-")
        else:
            out.append(ch)
    return "".join(out)


def compute_ledger_hash_chain(entries: Sequence[Tuple[str, str]]) -> str:
    """Compute an ordered cryptographic SHA-256 hash chain over `(key, entry_hash)` pairs."""
    prev = "0" * 64
    for key, entry_hash in sorted(entries, key=lambda pair: pair[0]):
        payload = f"{prev}|{key}|{entry_hash}".encode("utf-8")
        prev = hashlib.sha256(payload).hexdigest()
    return prev
