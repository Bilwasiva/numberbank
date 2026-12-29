"""Zero-Dependency Rendered PDF Post-Compilation Auditor (Pure-Python FlateDecode + TJ/Tj).

Audits the FINAL compiled `.pdf` artifact directly — catching post-compilation
PDF editing, Overleaf sync mismatches, or stale PDF submission bundles without
requiring `pypdf`, `pdfplumber`, `pdftotext`, or any third-party dependency!

Also provides a compact, spec-compliant PDF 1.4 builder (`build_minimal_pdf`)
used for deterministic testing and verifiable PDF audit benchmarks.
"""

from __future__ import annotations

import re
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union

from numberbank.ast_lexer import STRUCTURAL_COUNTER_PREFIX_RE, TOKEN_SCAN_RE
from numberbank.ledger import DType, Ledger
from numberbank.matcher import LedgerMatcherIndex, parse_numeric_token, round_half_to_even

_STREAM_RE = re.compile(rb"stream\r?\n(.*?)endstream", re.DOTALL)
_BT_ET_RE = re.compile(rb"BT\b(.*?)ET\b", re.DOTALL)
_TJ_ARRAY_RE = re.compile(rb"\[(.*?)\]\s*TJ", re.DOTALL)
_TJ_SINGLE_RE = re.compile(rb"\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*(?:Tj|'|\" )")
_LITERAL_OR_NUM_RE = re.compile(
    rb"\((?P<str>[^()\\]*(?:\\.[^()\\]*)*)\)|(?P<num>[+\-]?\d+(?:\.\d+)?)"
)


def _unescape_pdf_string(raw: bytes) -> str:
    """Decode PDF literal string escapes (`\\(`, `\\)`, `\\\\`, octal `\\ddd`)."""
    out = bytearray()
    i = 0
    n = len(raw)
    while i < n:
        b = raw[i]
        if b == 92 and i + 1 < n:  # backslash
            nxt = raw[i + 1]
            if nxt == ord("n"):
                out.append(10)
                i += 2
            elif nxt == ord("r"):
                out.append(13)
                i += 2
            elif nxt == ord("t"):
                out.append(9)
                i += 2
            elif nxt in (ord("("), ord(")"), ord("\\")):
                out.append(nxt)
                i += 2
            elif 48 <= nxt <= 55:  # octal \ddd
                j = i + 1
                oct_digits = []
                while j < n and len(oct_digits) < 3 and 48 <= raw[j] <= 55:
                    oct_digits.append(chr(raw[j]))
                    j += 1
                out.append(int("".join(oct_digits), 8) & 0xFF)
                i = j
            else:
                out.append(nxt)
                i += 2
        else:
            out.append(b)
            i += 1
    return out.decode("latin1", errors="replace")


@dataclass(frozen=True)
class PDFExtractionResult:
    """Text extracted from a binary PDF using pure-Python stream decompression."""

    pdf_path: str
    total_streams: int
    decompressed_streams: int
    text_blocks: int
    text: str


def extract_pdf_text(pdf_path: Union[str, Path]) -> PDFExtractionResult:
    """Extract readable text from a PDF file using zero-dependency stdlib zlib."""
    p = Path(pdf_path)
    data = p.read_bytes()
    streams = _STREAM_RE.findall(data)
    decompressed = 0
    text_blocks = 0
    chunks: List[str] = []

    for raw_stream in streams:
        stripped = raw_stream.rstrip(b"\r\n")
        decoded_stream: Optional[bytes] = None
        for cand in (stripped, raw_stream):
            try:
                decoded_stream = zlib.decompress(cand)
                decompressed += 1
                break
            except zlib.error:
                continue
        if decoded_stream is None:
            # Handle uncompressed PDF content streams cleanly
            if b"BT" in raw_stream and (b"Tj" in raw_stream or b"TJ" in raw_stream):
                decoded_stream = raw_stream
            else:
                continue

        if b"BT" not in decoded_stream:
            continue

        for bt_m in _BT_ET_RE.finditer(decoded_stream):
            block = bt_m.group(1)
            text_blocks += 1
            block_parts: List[str] = []
            # Walk TJ arrays and Tj singles in appearance order
            pos = 0
            while pos < len(block):
                m_arr = _TJ_ARRAY_RE.search(block, pos)
                m_sng = _TJ_SINGLE_RE.search(block, pos)
                if m_arr is None and m_sng is None:
                    break
                use_arr = m_arr is not None and (m_sng is None or m_arr.start() <= m_sng.start())
                if use_arr and m_arr is not None:
                    arr_bytes = m_arr.group(1)
                    seg: List[str] = []
                    for tok in _LITERAL_OR_NUM_RE.finditer(arr_bytes):
                        if tok.group("str") is not None:
                            seg.append(_unescape_pdf_string(tok.group("str")))
                        elif tok.group("num") is not None:
                            try:
                                kern = float(tok.group("num"))
                                # Standard TeX/PDF word-spacing kerning threshold
                                if kern <= -150.0:
                                    seg.append(" ")
                            except ValueError:
                                pass
                    block_parts.append("".join(seg))
                    pos = m_arr.end()
                elif m_sng is not None:
                    block_parts.append(_unescape_pdf_string(m_sng.group(1)))
                    pos = m_sng.end()
            line_text = " ".join(part.strip() for part in block_parts if part.strip())
            if line_text:
                chunks.append(line_text)

    full_text = "\n".join(chunks)
    # Normalize common TeX ligature glyph encodings
    full_text = full_text.replace("\x0c", "fi").replace("\x0b", "ff").replace("\x0d", "fl")
    return PDFExtractionResult(
        pdf_path=str(p),
        total_streams=len(streams),
        decompressed_streams=decompressed,
        text_blocks=text_blocks,
        text=full_text,
    )


@dataclass(frozen=True)
class PDFAuditReport:
    """Result of auditing a compiled PDF against a NumberBank cryptographic ledger."""

    pdf_path: str
    extracted_chars: int
    numerals_found: int
    matched_count: int
    untraced_numerals: Tuple[str, ...]
    expected_keys_verified: Tuple[str, ...]
    expected_keys_missing: Tuple[str, ...]
    blocks: bool

    @property
    def passed(self) -> bool:
        return not self.blocks

    def to_dict(self) -> Dict[str, Any]:
        return {
            "pdf_path": self.pdf_path,
            "status": "PASS" if self.passed else "BLOCKED",
            "blocks": self.blocks,
            "extracted_chars": self.extracted_chars,
            "numerals_found": self.numerals_found,
            "matched_count": self.matched_count,
            "untraced_count": len(self.untraced_numerals),
            "untraced_numerals": list(self.untraced_numerals),
            "expected_keys_verified": list(self.expected_keys_verified),
            "expected_keys_missing": list(self.expected_keys_missing),
        }


def audit_pdf_against_ledger(
    pdf_path: Union[str, Path],
    ledger: Ledger,
    *,
    expected_keys: Optional[Iterable[str]] = None,
    d_min: int = 1,
    strict_untraced: bool = True,
) -> PDFAuditReport:
    """Audit extracted text of a rendered `.pdf` file against `ledger`.

    - Strips bibliography section after `References` heading.
    - Exempts structural counters (`Table 1`, `Section 2`, `Eq. 3`), arXiv IDs, years, and URLs.
    - Verifies every decimal/percentage/empirical numeral against `ledger` AND checks that
      every key in `expected_keys` (if supplied) appears in the rendered PDF!
    """
    ext = extract_pdf_text(pdf_path)
    text = ext.text

    # Trim bibliography tail if present
    ref_m = re.search(r"\nReferences\b", text)
    body = text[: ref_m.start()] if ref_m else text

    # Mask URLs and arXiv identifiers (e.g., arXiv:2612.08443v1)
    masked = re.sub(r"https?://\S+", " ", body)
    masked = re.sub(r"arXiv:\s*\d{4}\.\d{4,5}(?:v\d+)?", " ", masked, flags=re.IGNORECASE)

    matcher = LedgerMatcherIndex(ledger.numeric_entries(), d_min=d_min)
    matched = 0
    untraced: List[str] = []

    for m in TOKEN_SCAN_RE.finditer(masked):
        s, e = m.start(), m.end()
        raw = m.group(0)
        if s > 0 and (masked[s - 1].isalpha() or masked[s - 1] in ("_", "@")):
            continue
        if e < len(masked) and (masked[e].isalpha() or masked[e] == "_"):
            continue
        if raw.startswith("-") and s > 0 and masked[s - 1].isalnum():
            continue
        prefix_win = masked[max(0, s - 28) : s]
        if "." not in raw and not raw.endswith("%") and STRUCTURAL_COUNTER_PREFIX_RE.search(prefix_win):
            continue
        # In PDFs, skip bare 4-digit publication years (1900-2099) and standalone page numbers 1-30
        if "." not in raw and not raw.endswith("%") and raw.isdigit():
            iv = int(raw)
            if 1900 <= iv <= 2099:
                continue
        try:
            tok = parse_numeric_token(raw)
        except ValueError:
            continue
        if matcher.find_match(tok) is not None:
            matched += 1
        else:
            # Also check ci_half_width
            from numberbank.matcher import match_ci_to_entry

            if any(
                ent.ci_half_width is not None and match_ci_to_entry(tok, ent, d_min=d_min).matched
                for ent in ledger.numeric_entries()
            ):
                matched += 1
            else:
                untraced.append(raw)

    # Check presence of expected headline ledger keys in rendered PDF text
    verified_keys: List[str] = []
    missing_keys: List[str] = []
    if expected_keys is not None:
        from decimal import Decimal

        for k in expected_keys:
            if k not in ledger:
                missing_keys.append(k)
                continue
            ent = ledger[k]
            found = False
            if ent.dtype == DType.INT:
                found = bool(re.search(rf"(?<!\d){int(ent.value)}(?!\d)", text))
            elif ent.dtype in (DType.FLOAT, DType.PCT):
                raw_d = Decimal(str(ent.value))
                scales = [Decimal(100), Decimal(1)] if ent.dtype == DType.PCT else [Decimal(1), Decimal(100)]
                for sc in scales:
                    for dec in (1, 2, 3, 4):
                        cand = f"{round_half_to_even(raw_d * sc, dec):.{dec}f}"
                        if cand in text:
                            found = True
                            break
                    if found:
                        break
            elif ent.dtype == DType.BOOL:
                found = ("true" if ent.value else "false") in text.lower()
            else:
                found = str(ent.value) in text
            if found:
                verified_keys.append(k)
            else:
                missing_keys.append(k)

    blocks = (strict_untraced and len(untraced) > 0) or (len(missing_keys) > 0)
    return PDFAuditReport(
        pdf_path=str(pdf_path),
        extracted_chars=len(text),
        numerals_found=matched + len(untraced),
        matched_count=matched,
        untraced_numerals=tuple(untraced),
        expected_keys_verified=tuple(verified_keys),
        expected_keys_missing=tuple(missing_keys),
        blocks=blocks,
    )


def build_minimal_pdf(lines: Sequence[str], output_path: Union[str, Path]) -> Path:
    """Write a valid single-page PDF 1.4 with a FlateDecode text stream (zero dependencies)."""
    def _esc(s: str) -> str:
        return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

    ops = ["BT", "/F1 11 Tf", "72 740 Td", "15 TL"]
    for idx, line in enumerate(lines):
        if idx == 0:
            ops.append(f"({_esc(line)}) Tj")
        else:
            ops.append(f"T* ({_esc(line)}) Tj")
    ops.append("ET")
    stream_bytes = zlib.compress("\n".join(ops).encode("latin1", errors="replace"))

    objects: List[bytes] = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n",
        (
            f"4 0 obj\n<< /Length {len(stream_bytes)} /Filter /FlateDecode >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"\nendstream\nendobj\n"
        ),
        b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
    ]

    buf = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(buf))
        buf.extend(obj)
    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets[1:]:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.extend(
        f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(bytes(buf))
    return out
