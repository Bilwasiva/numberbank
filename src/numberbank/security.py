"""Security Hardening & Adversarial Evasion Detectors (Boundary I & II).

Closes adversarial evasion vectors against automated LaTeX/text integrity gates:
  1. `zero_width_evasion`       - Zero-width / invisible characters (U+200B, U+200C,
                                  U+200D, U+2060, U+FEFF, U+00AD) used to split
                                  numeric tokens like `0\\u200b.99` past regexes.
  2. `unicode_homoglyph_evasion`- Non-ASCII decimal digits (fullwidth `０-９`,
                                  math bold `𝟎-𝟗`, double-struck `𝟘-𝟡`, etc.) or
                                  fullwidth percent `％` smuggled into manuscripts.
  3. `bidi_trojan_source_evasion`- Unicode bidirectional override / isolate controls
                                  (U+202A–U+202E, U+2066–U+2069; CVE-2021-42574)
                                  that visually reorder numerals in rendered PDFs/IDEs.
  4. `macro_hijack_attempt`     - Attempting to redefine `\\nb`, `\\nbval`, `\\nbpct`,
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

BIDI_CONTROL_CHARS = {
    "\u202a": "LEFT-TO-RIGHT EMBEDDING (U+202A)",
    "\u202b": "RIGHT-TO-LEFT EMBEDDING (U+202B)",
    "\u202c": "POP DIRECTIONAL FORMATTING (U+202C)",
    "\u202d": "LEFT-TO-RIGHT OVERRIDE (U+202D)",
    "\u202e": "RIGHT-TO-LEFT OVERRIDE (U+202E)",
    "\u2066": "LEFT-TO-RIGHT ISOLATE (U+2066)",
    "\u2067": "RIGHT-TO-LEFT ISOLATE (U+2067)",
    "\u2068": "FIRST STRONG ISOLATE (U+2068)",
    "\u2069": "POP DIRECTIONAL ISOLATE (U+2069)",
}

_ZERO_WIDTH_RE = re.compile("[" + "".join(re.escape(c) for c in ZERO_WIDTH_CHARS) + "]")
_BIDI_RE = re.compile("[" + "".join(re.escape(c) for c in BIDI_CONTROL_CHARS) + "]")
_NON_ASCII_RE = re.compile(r"[^\x00-\x7f]")
_LATEX_COMMENT_RE = re.compile(r"(?<!\\)((?:\\\\)*)(%[^\n]*)")

MACRO_HIJACK_RE = re.compile(
    r"\\(?:renewcommand|def|gdef|edef|xdef|let|DeclareRobustCommand|RenewDocumentCommand)"
    r"\*?\s*\{?\s*\\(nb|nbval|nbpct|nbci|nbexpr)\b"
)


@dataclass(frozen=True)
class SecurityFault:
    """Adversarial evasion or macro-tampering fault detected by NumberBank Security Gate."""

    fault_type: str  # zero_width_evasion | unicode_homoglyph_evasion | bidi_trojan_source_evasion | macro_hijack_attempt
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
    """Fast C-level find()-based comment stripping preserving exact line/column offsets."""
    if "%" not in source:
        return source
    parts: List[str] = []
    n = len(source)
    last = 0
    i = 0
    while True:
        pos = source.find("%", i)
        if pos == -1:
            parts.append(source[last:])
            break
        if not _is_escaped(source, pos):
            nl = source.find("\n", pos)
            end = n if nl == -1 else nl
            parts.append(source[last:pos])
            parts.append(" " * (end - pos))
            last = end
            i = end + 1
        else:
            i = pos + 1
    return "".join(parts)


def scan_security_faults(
    source: str,
    *,
    is_latex: bool = True,
    allow_macro_definitions: bool = False,
    check_bidi: bool = True,
) -> List[SecurityFault]:
    """Scan manuscript text for adversarial obfuscation, Bidi Trojan Source, and macro-hijack attacks."""
    cleaned = _strip_latex_comments(source) if is_latex else source
    faults: List[SecurityFault] = []
    line_starts: List[int] | None = None

    def _lc(pos: int) -> Tuple[int, int]:
        nonlocal line_starts
        if line_starts is None:
            line_starts = _line_col_table(source)
        return _offset_to_line_col(pos, line_starts)

    def _snippet(pos: int) -> str:
        lo = max(0, pos - 20)
        hi = min(len(source), pos + 25)
        return repr(source[lo:hi].replace("\n", " "))

    # Fast-path: pure-ASCII manuscripts cannot contain zero-width, Bidi, or non-ASCII homoglyphs!
    if not cleaned.isascii():
        # 1. Zero-width / invisible character smuggling (ignore leading BOM at index 0)
        for m in _ZERO_WIDTH_RE.finditer(cleaned):
            idx = m.start()
            ch = m.group(0)
            if idx == 0 and ch == "\ufeff":
                continue
            line, col = _lc(idx)
            faults.append(
                SecurityFault(
                    fault_type="zero_width_evasion",
                    line=line,
                    column=col,
                    message=f"Invisible character {ZERO_WIDTH_CHARS[ch]} detected in manuscript text.",
                    snippet=_snippet(idx),
                )
            )

        # 2. Bidirectional Trojan Source override/isolate smuggling (CVE-2021-42574)
        if check_bidi:
            for m in _BIDI_RE.finditer(cleaned):
                idx = m.start()
                ch = m.group(0)
                line, col = _lc(idx)
                faults.append(
                    SecurityFault(
                        fault_type="bidi_trojan_source_evasion",
                        line=line,
                        column=col,
                        message=(
                            f"Bidirectional control character {BIDI_CONTROL_CHARS[ch]} detected "
                            "(CVE-2021-42574 Trojan Source visual numeral reordering)."
                        ),
                        snippet=_snippet(idx),
                    )
                )

        # 3. Non-ASCII Unicode digit / percent homoglyph smuggling (jump directly to non-ASCII chars)
        n = len(cleaned)
        scan_pos = 0
        for m in _NON_ASCII_RE.finditer(cleaned):
            start = m.start()
            if start < scan_pos:
                continue
            ch = m.group(0)
            if unicodedata.category(ch) == "Nd" or ch in ("\uff05", "\ufe6a"):
                j = start + 1
                while j < n and (
                    (ord(cleaned[j]) > 127 and unicodedata.category(cleaned[j]) == "Nd")
                    or cleaned[j] in (".", ",", "\uff0e", "\uff05", "\ufe6a")
                ):
                    j += 1
                raw_seq = cleaned[start:j]
                normalized = normalize_unicode_numerals(raw_seq)
                line, col = _lc(start)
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
                scan_pos = j

    # 4. TeX macro hijacking (\renewcommand{\nb}{...} or \def\nb{...})
    if is_latex and not allow_macro_definitions and "\\nb" in cleaned:
        for m in MACRO_HIJACK_RE.finditer(cleaned):
            line, col = _lc(m.start())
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

    if len(faults) > 1:
        faults.sort(key=lambda f: (f.line, f.column, f.fault_type))
    return faults


def normalize_unicode_numerals(text: str) -> str:
    """Convert Unicode decimal digits, fullwidth dots, and fullwidth percents to ASCII."""
    if text.isascii():
        return text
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
