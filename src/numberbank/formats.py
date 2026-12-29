"""Multi-Format Scientific Manuscript Adapters (Markdown, Quarto, Jupyter, Typst).

Extends NumberBank's two-tier AST context partitioning (C_struct vs. C_emp)
beyond LaTeX to modern scientific authoring formats:
  - Markdown & Quarto (`.md`, `.qmd`)
  - Jupyter Notebooks (`.ipynb`) — gates narrative Markdown cells while exempting code cells
  - Typst (`.typ`) — exempts comments, raw code, `#set`/`#show`/`#import` layout rules, and units

All adapters feed into `NumberBankGate.check_text(...)`, inheriting exact IEEE-754
round-half-to-even verification, `±` CI half-width checks, `LedgerMatcherIndex`
O(1) acceleration, and Unicode/zero-width adversarial evasion blocking.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import List, Optional, Tuple, Union

from numberbank.ast_lexer import (
    LATEX_SCI_RE,
    STRUCTURAL_COUNTER_PREFIX_RE,
    TOKEN_SCAN_RE,
    ContextKind,
    NumericOccurrence,
    _line_col_table,
    _offset_to_line_col,
)
from numberbank.compiler import format_entry_value
from numberbank.gate import GateReport, NumberBankGate
from numberbank.ledger import Ledger
from numberbank.matcher import parse_numeric_token

# Forward macro syntaxes for non-LaTeX formats
MD_MACRO_RE = re.compile(
    r"\{\{\s*(?P<macro>nb|nbval|nbpct|nbci|nbexpr)(?:\[(?P<fmt>[^\]]*)\])?\s*:\s*(?P<key>[^}\s]+)\s*\}\}"
)
TYPST_MACRO_RE = re.compile(
    r"#(?P<macro>nb|nbval|nbpct|nbci|nbexpr)\(\s*\"(?P<key>[^\"]+)\"(?:\s*,\s*fmt\s*:\s*\"(?P<fmt>[^\"]+)\")?\s*\)"
)

CSS_OR_TYPST_UNIT_RE = re.compile(
    r"^(?:px|pt|pc|in|bp|cm|mm|em|ex|rem|vw|vh|fr|deg|rad|sp)\b"
)


def _snippet(source: str, start: int, end: int, radius: int = 32) -> str:
    lo = max(0, start - radius)
    hi = min(len(source), end + radius)
    return source[lo:hi].replace("\n", " ").strip()


def _extract_occurrences_with_mask(
    source: str,
    exempt: List[bool],
    *,
    line_offset: int = 0,
    snippet_prefix: str = "",
) -> List[NumericOccurrence]:
    """Shared Eq. (2) numeral scanner over a precomputed non-LaTeX exemption mask."""
    n = len(source)
    line_starts = _line_col_table(source)
    consumed = list(exempt)
    occurrences: List[NumericOccurrence] = []

    # 1. Scientific notation inside math blocks (e.g. `1.09 \times 10^{-18}`)
    for m in LATEX_SCI_RE.finditer(source):
        s, e = m.start(), m.end()
        if any(consumed[k] for k in range(s, e)):
            continue
        sign = m.group("sign") or ""
        if sign == "\u2212":
            sign = "-"
        sci_raw = f"{sign}{m.group('mantissa')}e{m.group('exp')}"
        try:
            parsed = parse_numeric_token(sci_raw)
        except ValueError:
            continue
        for k in range(s, e):
            consumed[k] = True
        line, col = _offset_to_line_col(s, line_starts)
        occurrences.append(
            NumericOccurrence(
                raw=m.group(0),
                parsed=parsed,
                start=s,
                end=e,
                line=line + line_offset,
                column=col,
                context=ContextKind.EMPIRICAL,
                reason="scientific_notation",
                snippet=f"{snippet_prefix}{_snippet(source, s, e)}",
            )
        )

    # 2. Standard Eq. (2) numeric literals
    for m in TOKEN_SCAN_RE.finditer(source):
        s, e = m.start(), m.end()
        if any(consumed[k] for k in range(s, e)):
            continue
        raw = m.group(0)
        sign = m.group("sign") or ""

        # Hyphenated identifiers (GPT-4, CIFAR-10, ETTh1-720, IEEE-754) vs numeric ranges
        if sign in ("-", "+") and s > 0:
            prev_ch = source[s - 1]
            if prev_ch.isalnum() or prev_ch == "_":
                if sign == "-":
                    k = s - 1
                    while k >= 0 and (source[k].isalnum() or source[k] == "_"):
                        k -= 1
                    if any(ch.isalpha() for ch in source[k + 1 : s]):
                        continue
                s = s + 1
                raw = source[s:e]

        # Embedded inside words/identifiers (F1, v2, x_1, #1234ff) or rank cutoffs (NDCG@10, Pass@1)
        if s > 0 and (source[s - 1].isalpha() or source[s - 1] in ("_", "\\", "#")):
            continue
        if s >= 2 and source[s - 1] == "@" and source[s - 2].isalpha():
            continue
        if e < n and (source[e].isalpha() or source[e] == "_"):
            if CSS_OR_TYPST_UNIT_RE.match(source[e:]):
                continue
            tail_word = re.match(r"^[A-Za-z]+", source[e:])
            if tail_word and tail_word.group(0).lower() in ("st", "nd", "rd", "th", "d"):
                continue
            continue

        # Structural counter prefixes: Table 1, Figure 2, Section 3, Eq. 4
        prefix_window = source[max(0, s - 28) : s]
        if (
            "." not in raw
            and not raw.endswith("%")
            and not raw.startswith(("-", "+"))
            and STRUCTURAL_COUNTER_PREFIX_RE.search(prefix_window)
        ):
            continue

        # Markdown ordered list marker at line start: e.g. `1. First item` or `  2) Second`
        line_start_pos = source.rfind("\n", 0, s) + 1
        if (
            "." not in raw
            and not raw.endswith("%")
            and source[line_start_pos:s].strip() == ""
            and e < n
            and source[e] in (".", ")")
            and (e + 1 >= n or source[e + 1] in (" ", "\t"))
        ):
            continue

        # Markdown / ISO date literal e.g. 2026-12-28
        if (
            "." not in raw
            and len(raw) == 4
            and e < n
            and source[e] == "-"
            and re.match(r"^-\d{2}-\d{2}\b", source[e:])
        ):
            continue

        # Single-index math subscript/superscript like x_{1}
        if s >= 2 and source[s - 2 : s] in ("_{", "^{") and e < n and source[e] == "}":
            if "." not in raw and not raw.endswith("%") and len(raw.lstrip("+-")) <= 2:
                continue

        try:
            parsed = parse_numeric_token(raw)
        except ValueError:
            continue

        line, col = _offset_to_line_col(s, line_starts)
        occurrences.append(
            NumericOccurrence(
                raw=raw,
                parsed=parsed,
                start=s,
                end=e,
                line=line + line_offset,
                column=col,
                context=ContextKind.EMPIRICAL,
                reason="empirical_literal",
                snippet=f"{snippet_prefix}{_snippet(source, s, e)}",
            )
        )

    occurrences.sort(key=lambda occ: occ.start)
    return occurrences


class MarkdownASTLexer:
    """Context partitioner for Markdown (`.md`) and Quarto (`.qmd`) manuscripts."""

    def compute_exempt_mask(self, source: str) -> List[bool]:
        n = len(source)
        exempt = [False] * n

        def mark(start: int, end: int) -> None:
            for idx in range(max(0, start), min(n, end)):
                exempt[idx] = True

        # 1. YAML frontmatter at top of file (--- ... ---)
        fm = re.match(r"\A---[ \t]*\r?\n.*?\r?\n---[ \t]*(?:\r?\n|\Z)", source, re.DOTALL)
        if fm:
            mark(fm.start(), fm.end())

        # 2. Fenced code blocks (``` or ~~~)
        for m in re.finditer(
            r"(?m)^[ \t]*(`{3,}|~{3,})[^\n]*\n.*?\n[ \t]*\1[ \t]*(?:\r?\n|\Z)",
            source,
            re.DOTALL,
        ):
            mark(m.start(), m.end())

        # 3. HTML comments <!-- ... -->
        for m in re.finditer(r"<!--.*?-->", source, re.DOTALL):
            mark(m.start(), m.end())

        # 4. Inline code spans (`...`)
        for m in re.finditer(r"(`+)([^`\n]+?)\1", source):
            if not exempt[m.start()]:
                mark(m.start(), m.end())

        # 5. HTML tags (<img width="400" ...>, <a href="...">)
        for m in re.finditer(r"<[A-Za-z/!][^>]*>", source):
            if not exempt[m.start()]:
                mark(m.start(), m.end())

        # 6. Markdown link / image URL targets: ](https://...) or ](fig1.png)
        for m in re.finditer(r"\]\(([^)]+)\)", source):
            if not exempt[m.start()]:
                mark(m.start(1), m.end(1))

        # 7. Reference link definitions: [ref1]: https://...
        for m in re.finditer(r"(?m)^[ \t]*\[[^\]]+\]:[ \t]*\S+.*$", source):
            if not exempt[m.start()]:
                mark(m.start(), m.end())

        # 8. Quarto / Pandoc citations [@smith2026; @jones2025] and cross-refs @fig-1, @tbl-2
        for m in re.finditer(r"\[[^\]]*@[A-Za-z0-9_:\-][^\]]*\]|@[A-Za-z][A-Za-z0-9_:\-]*", source):
            if not exempt[m.start()]:
                mark(m.start(), m.end())

        # 9. Bare URLs (https://arxiv.org/abs/2612.08443)
        for m in re.finditer(r"https?://[^\s)\]>\"']+", source):
            if not exempt[m.start()]:
                mark(m.start(), m.end())

        # 10. Quarto / Markdown NumberBank forward macros {{nb:key}}
        for m in MD_MACRO_RE.finditer(source):
            if not exempt[m.start()]:
                mark(m.start(), m.end())

        # 11. Markdown headings numeric prefix like `## 1. Introduction` or `### 2.3 Methods`
        for m in re.finditer(r"(?m)^[ \t]*#{1,6}[ \t]+([0-9]+(?:\.[0-9]+)*\.?)\s+", source):
            if not exempt[m.start()]:
                mark(m.start(1), m.end(1))

        # 12. Quarto attributes `{#fig-1 width=80%}`
        for m in re.finditer(r"\{[#.][^{}]+\}", source):
            if not exempt[m.start()]:
                mark(m.start(), m.end())

        return exempt

    def extract_macro_keys(self, source: str) -> List[str]:
        exempt_blocks = [False] * len(source)
        for m in re.finditer(
            r"(?m)^[ \t]*(`{3,}|~{3,})[^\n]*\n.*?\n[ \t]*\1[ \t]*(?:\r?\n|\Z)",
            source,
            re.DOTALL,
        ):
            for idx in range(m.start(), m.end()):
                exempt_blocks[idx] = True
        return [
            m.group("key").strip()
            for m in MD_MACRO_RE.finditer(source)
            if not exempt_blocks[m.start()]
        ]

    def extract_empirical_numerals(
        self,
        source: str,
        *,
        line_offset: int = 0,
        snippet_prefix: str = "",
    ) -> List[NumericOccurrence]:
        exempt = self.compute_exempt_mask(source)
        return _extract_occurrences_with_mask(
            source,
            exempt,
            line_offset=line_offset,
            snippet_prefix=snippet_prefix,
        )


def compile_markdown_template(
    template_source: str,
    ledger: Ledger,
    *,
    default_decimals: int = 3,
    default_pct_decimals: int = 2,
) -> Tuple[str, int]:
    """Expand `{{nb:key}}`, `{{nbpct:key}}`, `{{nbci:key}}`, `{{nbexpr:key}}` in Markdown/Quarto."""
    count = 0

    def _replace(m: re.Match) -> str:
        nonlocal count
        key = m.group("key").strip()
        if key not in ledger:
            raise KeyError(f"Unknown NumberBank ledger key {key!r} in Markdown template.")
        macro = m.group("macro")
        fmt = m.group("fmt")
        rendered = format_entry_value(
            ledger[key],
            macro=macro,
            fmt=fmt,
            default_decimals=default_decimals,
            default_pct_decimals=default_pct_decimals,
        )
        # Convert LaTeX escapes to clean Markdown Unicode/ASCII
        rendered = rendered.replace(r"\%", "%").replace(r"\pm", "±")
        count += 1
        return rendered

    return MD_MACRO_RE.sub(_replace, template_source), count


class TypstASTLexer:
    """Context partitioner for Typst (`.typ`) scientific manuscripts."""

    def compute_exempt_mask(self, source: str) -> List[bool]:
        n = len(source)
        exempt = [False] * n

        def mark(start: int, end: int) -> None:
            for idx in range(max(0, start), min(n, end)):
                exempt[idx] = True

        # 1. Block comments /* ... */ and line comments // ...
        i = 0
        while i < n:
            if source[i : i + 2] == "/*":
                start = i
                depth = 1
                i += 2
                while i < n and depth > 0:
                    if source[i : i + 2] == "/*":
                        depth += 1
                        i += 2
                    elif source[i : i + 2] == "*/":
                        depth -= 1
                        i += 2
                    else:
                        i += 1
                mark(start, i)
            elif source[i : i + 2] == "//":
                nl = source.find("\n", i)
                end = n if nl == -1 else nl
                mark(i, end)
                i = end + 1
            else:
                i += 1

        # 2. Raw code blocks ```...``` and inline `...`
        for m in re.finditer(r"```.*?```", source, re.DOTALL):
            if not exempt[m.start()]:
                mark(m.start(), m.end())
        for m in re.finditer(r"`[^`\n]+`", source):
            if not exempt[m.start()]:
                mark(m.start(), m.end())

        # 3. Structural directives (#set, #show, #import, #include, #bibliography, #image)
        for m in re.finditer(
            r"(?m)^[ \t]*#(?:set|show|import|include|bibliography|page|par|text)\b[^\n]*",
            source,
        ):
            if not exempt[m.start()]:
                mark(m.start(), m.end())

        # 4. Inline Typst layout function args: #image(..., width: 80%), #h(10pt), #v(4pt)
        for m in re.finditer(r"#(?:image|h|v|box|block|rect|circle|line|rgb|luma)\([^)]*\)", source):
            if not exempt[m.start()]:
                mark(m.start(), m.end())

        # 5. Labels <fig:1> and references @fig:1 / @smith2026
        for m in re.finditer(r"<[A-Za-z0-9_:\-]+>|@[A-Za-z][A-Za-z0-9_:\-]*", source):
            if not exempt[m.start()]:
                mark(m.start(), m.end())

        # 6. Bare URLs
        for m in re.finditer(r"https?://[^\s)\]>\"']+", source):
            if not exempt[m.start()]:
                mark(m.start(), m.end())

        # 7. Typst forward NumberBank macros #nb("key")
        for m in TYPST_MACRO_RE.finditer(source):
            if not exempt[m.start()]:
                mark(m.start(), m.end())

        return exempt

    def extract_macro_keys(self, source: str) -> List[str]:
        return [m.group("key").strip() for m in TYPST_MACRO_RE.finditer(source)]

    def extract_empirical_numerals(self, source: str) -> List[NumericOccurrence]:
        exempt = self.compute_exempt_mask(source)
        return _extract_occurrences_with_mask(source, exempt)


def gate_markdown_text(
    source: str,
    ledger: Ledger,
    *,
    manuscript_path: str = "<memory>.md",
    gate: Optional[NumberBankGate] = None,
) -> GateReport:
    """Gate a Markdown or Quarto string against `ledger`."""
    active_gate = gate or NumberBankGate()
    lexer = MarkdownASTLexer()
    occs = lexer.extract_empirical_numerals(source)
    macro_keys = lexer.extract_macro_keys(source)
    return active_gate.check_text(
        source,
        ledger,
        manuscript_path=manuscript_path,
        is_latex=False,
        custom_occurrences=occs,
        custom_macro_keys=macro_keys,
    )


def gate_typst_text(
    source: str,
    ledger: Ledger,
    *,
    manuscript_path: str = "<memory>.typ",
    gate: Optional[NumberBankGate] = None,
) -> GateReport:
    """Gate a Typst manuscript string against `ledger`."""
    active_gate = gate or NumberBankGate()
    lexer = TypstASTLexer()
    occs = lexer.extract_empirical_numerals(source)
    macro_keys = lexer.extract_macro_keys(source)
    return active_gate.check_text(
        source,
        ledger,
        manuscript_path=manuscript_path,
        is_latex=False,
        custom_occurrences=occs,
        custom_macro_keys=macro_keys,
    )


def gate_jupyter_notebook(
    notebook_source: str,
    ledger: Ledger,
    *,
    manuscript_path: str = "<memory>.ipynb",
    gate: Optional[NumberBankGate] = None,
) -> GateReport:
    """Gate all Markdown narrative cells in a Jupyter `.ipynb` notebook (exempting code cells)."""
    active_gate = gate or NumberBankGate()
    nb = json.loads(notebook_source)
    cells = nb.get("cells", [])
    lexer = MarkdownASTLexer()

    # Concatenate markdown cells with clear delimiters so exact positions + ± CI checks work
    md_chunks: List[str] = []
    all_occs: List[NumericOccurrence] = []
    all_macros: List[str] = []
    char_offset = 0
    line_offset = 0

    for cell_idx, cell in enumerate(cells):
        if cell.get("cell_type") != "markdown":
            continue
        raw_src = cell.get("source", "")
        cell_text = "".join(raw_src) if isinstance(raw_src, list) else str(raw_src)
        if not cell_text.endswith("\n"):
            cell_text += "\n"
        cell_occs = lexer.extract_empirical_numerals(
            cell_text,
            line_offset=line_offset,
            snippet_prefix=f"[cell {cell_idx}] ",
        )
        for occ in cell_occs:
            all_occs.append(
                NumericOccurrence(
                    raw=occ.raw,
                    parsed=occ.parsed,
                    start=occ.start + char_offset,
                    end=occ.end + char_offset,
                    line=occ.line,
                    column=occ.column,
                    context=occ.context,
                    reason=occ.reason,
                    snippet=occ.snippet,
                )
            )
        all_macros.extend(lexer.extract_macro_keys(cell_text))
        md_chunks.append(cell_text)
        char_offset += len(cell_text)
        line_offset += cell_text.count("\n")

    combined_md = "".join(md_chunks)
    return active_gate.check_text(
        combined_md,
        ledger,
        manuscript_path=manuscript_path,
        is_latex=False,
        custom_occurrences=all_occs,
        custom_macro_keys=all_macros,
    )


def gate_multiformat_file(
    path: Union[str, Path],
    ledger: Ledger,
    *,
    gate: Optional[NumberBankGate] = None,
) -> GateReport:
    """Auto-dispatch `.md`, `.qmd`, `.ipynb`, `.typ` (or `.tex`) to the appropriate AST gate."""
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    suffix = p.suffix.lower()
    if suffix in (".md", ".qmd"):
        return gate_markdown_text(text, ledger, manuscript_path=str(p), gate=gate)
    if suffix == ".ipynb":
        return gate_jupyter_notebook(text, ledger, manuscript_path=str(p), gate=gate)
    if suffix == ".typ":
        return gate_typst_text(text, ledger, manuscript_path=str(p), gate=gate)
    active_gate = gate or NumberBankGate()
    return active_gate.check_text(text, ledger, manuscript_path=str(p), source_dir=p.parent)
