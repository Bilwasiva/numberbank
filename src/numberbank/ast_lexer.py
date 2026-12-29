"""Definition 2 (Pass 2) and Definition 4: LaTeX AST Lexer & Context Partitioner.

Parses a LaTeX manuscript D into an Abstract Syntax Tree T(D), partitions every
token span into either:
  - C_struct (Exempted Structural Context): comments, preamble, dimensional &
    layout arguments, label/ref/cite/url identifiers, bibliography blocks, and
    structural section/table/figure/equation counters.
  - C_emp (Strictly Gated Empirical Context): prose paragraphs, table cells,
    captions, and mathematical expressions outside structural declarations.

Then extracts the complete ordered sequence of empirical numeric literals
X_emp(D) = {(x_1, [a_1, b_1]), ..., (x_N, [a_N, b_N])} using Eq. (2).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from typing import Dict, List, Optional, Set, Tuple

from numberbank.matcher import ParsedNumericToken, parse_numeric_token


class ContextKind(str, Enum):
    """Syntactic partition (Definition 4)."""

    EMPIRICAL = "C_emp"
    STRUCTURAL = "C_struct"


@dataclass(frozen=True)
class TokenSpan:
    """A classified character span [start, end) inside manuscript source D."""

    start: int
    end: int
    context: ContextKind
    reason: str


@dataclass(frozen=True)
class NumericOccurrence:
    """An extracted numeric literal (x_j, [a_j, b_j]) from C_emp (or C_struct for inspection)."""

    raw: str
    parsed: ParsedNumericToken
    start: int
    end: int
    line: int
    column: int
    context: ContextKind
    reason: str
    snippet: str


@dataclass(frozen=True)
class MacroReference:
    """An unexpanded NumberBank macro invocation (e.g., \\nb{key} or \\nb[2]{key})."""

    macro: str
    key: str
    fmt: Optional[str]
    start: int
    end: int
    line: int
    column: int


# Commands whose ENTIRE optional + mandatory arguments belong to C_struct.
FULLY_EXEMPT_COMMANDS: Dict[str, Tuple[int, int]] = {
    # (max_optional_args, mandatory_args)
    "documentclass": (1, 1),
    "usepackage": (1, 1),
    "RequirePackage": (1, 1),
    "bibliographystyle": (0, 1),
    "bibliography": (0, 1),
    "addbibresource": (1, 1),
    "graphicspath": (0, 1),
    "input": (0, 1),
    "include": (0, 1),
    "label": (0, 1),
    "ref": (0, 1),
    "eqref": (0, 1),
    "pageref": (0, 1),
    "autoref": (0, 1),
    "nameref": (0, 1),
    "cref": (0, 1),
    "Cref": (0, 1),
    "vref": (0, 1),
    "cite": (2, 1),
    "citep": (2, 1),
    "citet": (2, 1),
    "citealt": (2, 1),
    "citealp": (2, 1),
    "citeauthor": (2, 1),
    "citeyear": (2, 1),
    "autocite": (2, 1),
    "textcite": (2, 1),
    "parencite": (2, 1),
    "footcite": (2, 1),
    "nocite": (0, 1),
    "bibitem": (1, 1),
    "url": (0, 1),
    "doi": (0, 1),
    "vspace": (0, 1),
    "vspace*": (0, 1),
    "hspace": (0, 1),
    "hspace*": (0, 1),
    "rule": (1, 2),
    "includegraphics": (1, 1),
    "setlength": (0, 2),
    "addtolength": (0, 2),
    "setcounter": (0, 2),
    "addtocounter": (0, 2),
    "stepcounter": (0, 1),
    "refstepcounter": (0, 1),
    "fontsize": (0, 2),
    "linespread": (0, 1),
    "definecolor": (0, 3),
    "color": (1, 1),
    "rowcolor": (1, 1),
    "cellcolor": (1, 1),
    "cline": (0, 1),
    "cmidrule": (1, 1),
    "geometry": (0, 1),
    "hypersetup": (0, 1),
    "pagestyle": (0, 1),
    "thispagestyle": (0, 1),
    "pagenumbering": (0, 1),
    "date": (0, 1),
    "author": (0, 1),
    "affil": (1, 1),
    "address": (0, 1),
    "email": (0, 1),
    "orcid": (0, 1),
    "newcommand": (2, 2),
    "renewcommand": (2, 2),
    "providecommand": (2, 2),
    "DeclareMathOperator": (0, 2),
    "newtheorem": (1, 2),
    "numberwithin": (0, 2),
    "phantom": (0, 1),
    "hphantom": (0, 1),
    "vphantom": (0, 1),
    "arraystretch": (0, 0),
    "tabcolsep": (0, 0),
}

# Commands where ONLY the leading layout/URL/color mandatory arguments are exempt,
# while the final content argument remains strictly gated in C_emp!
# Value: (max_optional_args, exempt_mandatory_count)
PARTIALLY_EXEMPT_COMMANDS: Dict[str, Tuple[int, int]] = {
    "multicolumn": (0, 2),  # \multicolumn{cols}{align}{CONTENT}
    "multirow": (1, 2),     # \multirow{rows}{width}{CONTENT}
    "textcolor": (1, 1),    # \textcolor{color}{CONTENT}
    "colorbox": (1, 1),     # \colorbox{color}{CONTENT}
    "fcolorbox": (1, 2),    # \fcolorbox{border}{bg}{CONTENT}
    "href": (0, 1),         # \href{URL}{DISPLAY_TEXT}
    "scalebox": (0, 1),     # \scalebox{factor}{CONTENT}
    "resizebox": (0, 2),    # \resizebox{w}{h}{CONTENT}
    "rotatebox": (1, 1),    # \rotatebox{angle}{CONTENT}
    "raisebox": (2, 1),     # \raisebox{lift}{CONTENT}
    "parbox": (3, 1),       # \parbox[pos]{width}{CONTENT}
    "makebox": (2, 0),      # \makebox[width][pos]{CONTENT}
    "framebox": (2, 0),     # \framebox[width][pos]{CONTENT}
}

# Environments whose entire body belongs to C_struct.
EXEMPT_ENVIRONMENTS: Set[str] = {
    "thebibliography",
    "comment",
    "filecontents",
    "filecontents*",
    "tikzpicture",
    "lstlisting",
    "minted",
    "verbatim",
    "Verbatim",
}

# Environments whose header arguments immediately after \begin{env} are layout specs (C_struct),
# while their body remains in C_emp. Mapping: env_name -> (max_opt_args, mandatory_layout_args)
LAYOUT_HEADER_ENVIRONMENTS: Dict[str, Tuple[int, int]] = {
    "tabular": (1, 1),
    "tabular*": (1, 2),
    "tabularx": (1, 2),
    "tabulary": (1, 2),
    "longtable": (1, 1),
    "array": (1, 1),
    "minipage": (3, 1),
    "figure": (1, 0),
    "figure*": (1, 0),
    "table": (1, 0),
    "table*": (1, 0),
    "wrapfigure": (1, 2),
    "subfigure": (1, 1),
    "subtable": (1, 1),
    "algorithm": (1, 0),
    "algorithm*": (1, 0),
    "adjustbox": (0, 1),
    "itemize": (1, 0),
    "enumerate": (1, 0),
}

# TeX dimension units and length macros indicating a layout dimension (Definition 4(ii)).
TEX_UNIT_RE = re.compile(
    r"^(?:(?:pt|bp|pc|dd|cc|sp|in|cm|mm|em|ex|mu|px)(?![A-Za-z])"
    r"|\\(?:textwidth|linewidth|columnwidth|textheight|paperwidth|paperheight|"
    r"baselineskip|parskip|parindent|fill|hsize|vsize|tabcolsep|arraycolsep)\b)"
)

# Structural counter keywords (Definition 4(v)).
STRUCTURAL_COUNTER_PREFIX_RE = re.compile(
    r"(?:Section|Sections|Sec\.|Secs\.|Table|Tables|Tab\.|Tabs\.|Figure|Figures|Fig\.|Figs\.|"
    r"Equation|Equations|Eq\.|Eqs\.|Definition|Definitions|Def\.|Proposition|Propositions|Prop\.|"
    r"Theorem|Theorems|Thm\.|Lemma|Lemmas|Corollary|Algorithm|Alg\.|Appendix|Listing|Part|Chapter|Ch\.|"
    r"Experiment|Experiments|Exp\.|Pass|Stage|Phase|Tier|Paper)"
    r"(?:~|\s)+\(?$"
)

# Scientific notation written in LaTeX math: e.g. `1.09 \times 10^{-18}`
LATEX_SCI_RE = re.compile(
    r"(?P<sign>[+\-\u2212])?"
    r"(?P<mantissa>(?:[0-9]+(?:\.[0-9]+)?|\.[0-9]+))"
    r"\s*\\times\s*10\^\{\s*(?P<exp>[+\-]?[0-9]+)\s*\}"
)

# Standard Eq. (2) NumLiteral scanner.
TOKEN_SCAN_RE = re.compile(
    r"(?P<sign>[+\-\u2212])?"
    r"(?P<mantissa>(?:[0-9]+(?:\.[0-9]+)?|\.[0-9]+))"
    r"(?:[eE](?P<exp>[+\-]?[0-9]+))?"
    r"(?P<pct>\\%|%)?"
)

# NumberBank forward macro references: \nb{key}, \nb[fmt]{key}, \nbpct{key}, \nbci{key}, \nbexpr{key}
NB_MACRO_RE = re.compile(
    r"\\(?P<macro>nb|nbval|nbpct|nbci|nbexpr)(?:\[(?P<fmt>[^\]]*)\])?\{(?P<key>[^{}]+)\}"
)

# siunitx commands: optional [opts] and unit args are C_struct, while numeric values stay C_emp
SIUNITX_VALUE_UNIT_COMMANDS: Set[str] = {"SI", "qty", "SIrange", "qtyrange"}
SIUNITX_VALUE_ONLY_COMMANDS: Set[str] = {"num", "ang"}


from bisect import bisect_right


def _line_col_table(text: str) -> List[int]:
    """Return sorted character offsets of every line start (0-indexed)."""
    starts = [0]
    idx = 0
    while True:
        pos = text.find("\n", idx)
        if pos == -1:
            break
        starts.append(pos + 1)
        idx = pos + 1
    return starts


def _offset_to_line_col(offset: int, line_starts: List[int]) -> Tuple[int, int]:
    """Convert 0-based character offset to 1-based (line, column) via C-level bisect."""
    line_idx = max(0, bisect_right(line_starts, offset) - 1)
    return line_idx + 1, (offset - line_starts[line_idx]) + 1


def _is_escaped(text: str, pos: int) -> bool:
    """Return True if text[pos] is preceded by an odd number of backslashes."""
    backslashes = 0
    i = pos - 1
    while i >= 0 and text[i] == "\\":
        backslashes += 1
        i -= 1
    return (backslashes % 2) == 1


def _skip_ws_and_comments(text: str, pos: int) -> int:
    n = len(text)
    while pos < n:
        ch = text[pos]
        if ch in " \t\r\n":
            pos += 1
        elif ch == "%" and not _is_escaped(text, pos):
            nl = text.find("\n", pos)
            pos = n if nl == -1 else nl + 1
        else:
            break
    return pos


def _consume_balanced(text: str, pos: int, open_ch: str, close_ch: str) -> int:
    """Given text[pos] == open_ch, return index immediately after matching close_ch."""
    n = len(text)
    if pos >= n or text[pos] != open_ch:
        return pos
    depth = 0
    i = pos
    while i < n:
        ch = text[i]
        if ch == "%" and not _is_escaped(text, i):
            nl = text.find("\n", i)
            i = n if nl == -1 else nl + 1
            continue
        if ch == open_ch and not _is_escaped(text, i):
            depth += 1
        elif ch == close_ch and not _is_escaped(text, i):
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return n


class LatexASTLexer:
    """Two-tier LaTeX AST context partitioner and Eq. (2) numeral extractor."""

    def __init__(self, *, extra_exempt_commands: Optional[Set[str]] = None) -> None:
        self.extra_exempt_commands: Set[str] = set(extra_exempt_commands or ())

    def compute_exempt_mask(self, source: str) -> Tuple[List[bool], Dict[int, str]]:
        """Return (is_exempt_char_mask, start_offset -> reason) for C_struct spans."""
        n = len(source)
        exempt = [False] * n
        reasons: Dict[int, str] = {}

        def mark(start: int, end: int, reason: str) -> None:
            s = max(0, start)
            e = min(n, end)
            if s < e:
                reasons[s] = reason
                for idx in range(s, e):
                    exempt[idx] = True

        # 1. Mark all unescaped LaTeX comments first (Definition 4(i)).
        i = 0
        while i < n:
            if source[i] == "%" and not _is_escaped(source, i):
                nl = source.find("\n", i)
                end = n if nl == -1 else nl
                mark(i, end, "comment")
                i = end + 1
            else:
                i += 1

        # 2. Mark preamble (before \begin{document}) and postamble (from \end{document}).
        begin_doc = self._find_uncommented(source, r"\begin{document}", exempt)
        if begin_doc != -1:
            mark(0, begin_doc + len(r"\begin{document}"), "preamble")
        end_doc = self._find_uncommented(source, r"\end{document}", exempt)
        if end_doc != -1:
            mark(end_doc, n, "postamble")

        # 3. Walk AST tokens to exempt structural environments and command arguments.
        i = 0
        while i < n:
            if exempt[i]:
                i += 1
                continue

            if source[i] != "\\":
                i += 1
                continue

            # Parse control sequence name
            cmd_start = i
            j = i + 1
            if j >= n:
                break
            if source[j].isalpha():
                while j < n and source[j].isalpha():
                    j += 1
                if j < n and source[j] == "*":
                    j += 1
                cmd_name = source[cmd_start + 1 : j]
            else:
                # Single-char escape like \%, \{, \\
                i = j + 1
                continue

            # Handle \begin{env}
            if cmd_name == "begin":
                pos = _skip_ws_and_comments(source, j)
                if pos < n and source[pos] == "{":
                    env_end = _consume_balanced(source, pos, "{", "}")
                    env_name = source[pos + 1 : env_end - 1].strip()
                    mark(cmd_start, env_end, f"env_tag:{env_name}")

                    if env_name in EXEMPT_ENVIRONMENTS:
                        close_tag = f"\\end{{{env_name}}}"
                        close_pos = self._find_uncommented(source, close_tag, exempt, start=env_end)
                        if close_pos != -1:
                            mark(env_end, close_pos + len(close_tag), f"exempt_env:{env_name}")
                            i = close_pos + len(close_tag)
                            continue
                        mark(env_end, n, f"exempt_env:{env_name}")
                        break

                    if env_name in LAYOUT_HEADER_ENVIRONMENTS:
                        max_opt, req_layout = LAYOUT_HEADER_ENVIRONMENTS[env_name]
                        cur = env_end
                        for _ in range(max_opt):
                            nxt = _skip_ws_and_comments(source, cur)
                            if nxt < n and source[nxt] == "[":
                                arg_end = _consume_balanced(source, nxt, "[", "]")
                                mark(nxt, arg_end, f"env_layout:{env_name}")
                                cur = arg_end
                            else:
                                break
                        for _ in range(req_layout):
                            nxt = _skip_ws_and_comments(source, cur)
                            if nxt < n and source[nxt] == "{":
                                arg_end = _consume_balanced(source, nxt, "{", "}")
                                mark(nxt, arg_end, f"env_layout:{env_name}")
                                cur = arg_end
                            else:
                                break
                        i = cur
                        continue
                    i = env_end
                    continue

            if cmd_name == "end":
                pos = _skip_ws_and_comments(source, j)
                if pos < n and source[pos] == "{":
                    env_end = _consume_balanced(source, pos, "{", "}")
                    mark(cmd_start, env_end, "env_end_tag")
                    i = env_end
                    continue

            # Handle NumberBank macros \nb{...}, \nbval{...}, \nbpct{...}, \nbci{...}, \nbexpr{...}
            # Their key string may contain digits (e.g., \nb{metric/f1_score}); exempt the key identifier.
            if cmd_name in ("nb", "nbval", "nbpct", "nbci", "nbexpr"):
                cur = j
                nxt = _skip_ws_and_comments(source, cur)
                if nxt < n and source[nxt] == "[":
                    opt_end = _consume_balanced(source, nxt, "[", "]")
                    mark(nxt, opt_end, "nb_macro_fmt")
                    cur = opt_end
                nxt = _skip_ws_and_comments(source, cur)
                if nxt < n and source[nxt] == "{":
                    key_end = _consume_balanced(source, nxt, "{", "}")
                    mark(cmd_start, key_end, "nb_macro_ref")
                    i = key_end
                    continue

            # Handle siunitx \num[opts]{value} and \SI[opts]{value}{unit} / \qty[opts]{value}{unit}:
            # exempt optional formatting options and unit argument, while KEEPING the numeric value strictly gated!
            if cmd_name in SIUNITX_VALUE_ONLY_COMMANDS or cmd_name in SIUNITX_VALUE_UNIT_COMMANDS:
                mark(cmd_start, j, f"siunitx_cmd:{cmd_name}")
                cur = j
                nxt = _skip_ws_and_comments(source, cur)
                if nxt < n and source[nxt] == "[":
                    opt_end = _consume_balanced(source, nxt, "[", "]")
                    mark(nxt, opt_end, f"siunitx_opt:{cmd_name}")
                    cur = opt_end
                if cmd_name in SIUNITX_VALUE_UNIT_COMMANDS:
                    # Skip over value arg(s) WITHOUT exempting them, then exempt the unit arg
                    val_args = 2 if cmd_name.endswith("range") else 1
                    for _ in range(val_args):
                        nxt = _skip_ws_and_comments(source, cur)
                        if nxt < n and source[nxt] == "{":
                            cur = _consume_balanced(source, nxt, "{", "}")
                    nxt = _skip_ws_and_comments(source, cur)
                    if nxt < n and source[nxt] == "{":
                        unit_end = _consume_balanced(source, nxt, "{", "}")
                        mark(nxt, unit_end, f"siunitx_unit:{cmd_name}")
                        i = unit_end
                        continue
                i = cur
                continue

            # Fully exempted structural commands
            if cmd_name in FULLY_EXEMPT_COMMANDS or cmd_name in self.extra_exempt_commands:
                max_opt, req_args = FULLY_EXEMPT_COMMANDS.get(cmd_name, (1, 1))
                cur = j
                # Consume interleaved optional and mandatory arguments
                opts_seen = 0
                reqs_seen = 0
                while True:
                    nxt = _skip_ws_and_comments(source, cur)
                    if nxt < n and source[nxt] == "[" and opts_seen < max_opt:
                        arg_end = _consume_balanced(source, nxt, "[", "]")
                        mark(nxt, arg_end, f"cmd_arg:{cmd_name}")
                        cur = arg_end
                        opts_seen += 1
                    elif nxt < n and source[nxt] == "{" and reqs_seen < req_args:
                        arg_end = _consume_balanced(source, nxt, "{", "}")
                        mark(nxt, arg_end, f"cmd_arg:{cmd_name}")
                        cur = arg_end
                        reqs_seen += 1
                    else:
                        break
                mark(cmd_start, j, f"cmd:{cmd_name}")
                i = cur
                continue

            # Partially exempted commands (exempt leading layout/color/URL args, gate body)
            if cmd_name in PARTIALLY_EXEMPT_COMMANDS:
                max_opt, exempt_reqs = PARTIALLY_EXEMPT_COMMANDS[cmd_name]
                cur = j
                opts_seen = 0
                reqs_seen = 0
                while True:
                    nxt = _skip_ws_and_comments(source, cur)
                    if nxt < n and source[nxt] == "[" and opts_seen < max_opt:
                        arg_end = _consume_balanced(source, nxt, "[", "]")
                        mark(nxt, arg_end, f"partial_cmd_arg:{cmd_name}")
                        cur = arg_end
                        opts_seen += 1
                    elif nxt < n and source[nxt] == "{" and reqs_seen < exempt_reqs:
                        arg_end = _consume_balanced(source, nxt, "{", "}")
                        mark(nxt, arg_end, f"partial_cmd_arg:{cmd_name}")
                        cur = arg_end
                        reqs_seen += 1
                    else:
                        break
                mark(cmd_start, j, f"partial_cmd:{cmd_name}")
                i = cur
                continue

            # Handle \verb|...| (exempted inline verbatim)
            if cmd_name in ("verb", "verb*"):
                if j < n:
                    delim = source[j]
                    end_delim = source.find(delim, j + 1)
                    end_pos = n if end_delim == -1 else end_delim + 1
                    mark(cmd_start, end_pos, "verb")
                    i = end_pos
                    continue

            # Handle optional argument of \\[4pt] line breaks
            i = j

        # 4. Exempt optional vertical spacing on LaTeX linebreaks: \\[4pt], \\*[0.5em]
        for m in re.finditer(r"\\\\\*?\s*\[[^\]]*\]", source):
            if not exempt[m.start()]:
                mark(m.start(), m.end(), "linebreak_spacing")

        return exempt, reasons

    def _find_uncommented(
        self, source: str, needle: str, exempt: List[bool], start: int = 0
    ) -> int:
        pos = start
        while True:
            idx = source.find(needle, pos)
            if idx == -1:
                return -1
            if not exempt[idx]:
                return idx
            pos = idx + 1

    def extract_macro_references(self, source: str) -> List[MacroReference]:
        """Extract all unexpanded \\nb{...}, \\nbval{...}, \\nbpct{...}, \\nbci{...} references."""
        n = len(source)
        # Only skip comments and preamble/postamble
        comment_mask = [False] * n
        i = 0
        while i < n:
            if source[i] == "%" and not _is_escaped(source, i):
                nl = source.find("\n", i)
                end = n if nl == -1 else nl
                for k in range(i, end):
                    comment_mask[k] = True
                i = end + 1
            else:
                i += 1

        line_starts = _line_col_table(source)
        refs: List[MacroReference] = []
        for m in NB_MACRO_RE.finditer(source):
            if comment_mask[m.start()]:
                continue
            line, col = _offset_to_line_col(m.start(), line_starts)
            refs.append(
                MacroReference(
                    macro=m.group("macro"),
                    key=m.group("key").strip(),
                    fmt=m.group("fmt").strip() if m.group("fmt") is not None else None,
                    start=m.start(),
                    end=m.end(),
                    line=line,
                    column=col,
                )
            )
        return refs

    def extract_empirical_numerals(self, source: str) -> List[NumericOccurrence]:
        """Extract X_emp(D): all empirical numeric literals inside C_emp."""
        exempt, _ = self.compute_exempt_mask(source)
        line_starts = _line_col_table(source)
        n = len(source)
        occurrences: List[NumericOccurrence] = []

        # Collect LaTeX scientific notation spans first (e.g., 1.09 \times 10^{-18})
        consumed = list(exempt)
        sci_spans: List[Tuple[int, int, str, str]] = []
        for m in LATEX_SCI_RE.finditer(source):
            s, e = m.start(), m.end()
            if any(consumed[k] for k in range(s, e)):
                continue
            sign = m.group("sign") or ""
            if sign == "\u2212":
                sign = "-"
            mantissa = m.group("mantissa")
            exp = m.group("exp")
            sci_raw = f"{sign}{mantissa}e{exp}"
            sci_spans.append((s, e, m.group(0), sci_raw))
            for k in range(s, e):
                consumed[k] = True

        for s, e, display_raw, sci_raw in sci_spans:
            parsed = parse_numeric_token(sci_raw)
            line, col = _offset_to_line_col(s, line_starts)
            occurrences.append(
                NumericOccurrence(
                    raw=display_raw,
                    parsed=parsed,
                    start=s,
                    end=e,
                    line=line,
                    column=col,
                    context=ContextKind.EMPIRICAL,
                    reason="latex_scientific_notation",
                    snippet=self._snippet(source, s, e),
                )
            )

        # Scan Eq. (2) numeric literals across all non-exempt, non-consumed spans
        for m in TOKEN_SCAN_RE.finditer(source):
            s, e = m.start(), m.end()
            if any(consumed[k] for k in range(s, e)):
                continue

            raw = m.group(0)
            sign = m.group("sign") or ""

            # If a leading + or - is attached directly to a preceding word/identifier
            # without whitespace (e.g., CIFAR-10, ETTh1-720, Llama3-8B, IEEE-754),
            # distinguish hyphenated identifiers from numeric ranges like 10-20.
            if sign in ("-", "+") and s > 0:
                prev_ch = source[s - 1]
                if prev_ch.isalnum() or prev_ch == "_":
                    if sign == "+" and prev_ch == "U" and (s == 1 or not source[s - 2].isalnum()):
                        # Unicode codepoint notation like U+2060, U+200B
                        continue
                    if sign == "-":
                        k = s - 1
                        while k >= 0 and (source[k].isalnum() or source[k] == "_"):
                            k -= 1
                        if any(ch.isalpha() for ch in source[k + 1 : s]):
                            continue
                    # Arithmetic subtraction / range like `10-20`: strip the binary operator
                    # and keep the unsigned numeral starting at s+1.
                    s = s + 1
                    raw = source[s:e]

            # Exempt asymptotic constant-time notation O(1)
            if raw == "1" and s >= 2 and source[s - 2 : s] in ("O(", "o(") and e < n and source[e] == ")":
                continue

            # Identifier boundary check: ignore digits embedded inside identifiers
            # (e.g., F1, L2, interp4disc, x_1, v2) or rank cutoffs (NDCG@10, Pass@1, Recall@20)
            if s > 0 and (source[s - 1].isalpha() or source[s - 1] in ("_", "\\")):
                continue
            if s >= 2 and source[s - 1] == "@" and source[s - 2].isalpha():
                continue
            if e < n and (source[e].isalpha() or source[e] == "_"):
                # Could be a TeX unit (10pt, 3.2cm) or identifier suffix (2nd, 3rd, 1st, 4th, 2x)
                if TEX_UNIT_RE.match(source[e:]):
                    continue
                # Ordinal suffixes (1st, 2nd, 3rd, 4th) are prose ordinals
                tail_word = re.match(r"^[A-Za-z]+", source[e:])
                if tail_word and tail_word.group(0).lower() in ("st", "nd", "rd", "th"):
                    continue
                # Trailing unit like 10x or 2d or 3D -> if pure alphanumeric identifier like `2D`
                if tail_word and tail_word.group(0) in ("D", "d"):
                    continue
                # Otherwise an identifier like `5G` or `4disc`
                continue

            # Check TeX length macro immediately following (e.g., 0.85\textwidth)
            if e < n and TEX_UNIT_RE.match(source[e:]):
                continue

            # Check structural counter prefix (Definition 4(v)): "Table 1", "Section 3", "Figure 2", "Eq. (3)"
            prefix_window = source[max(0, s - 28) : s]
            if (
                "." not in raw
                and not raw.endswith("%")
                and not raw.startswith(("-", "+"))
                and STRUCTURAL_COUNTER_PREFIX_RE.search(prefix_window)
            ):
                continue

            # Check subscript/superscript index inside math like x_{1}, e_{m}, 10^{-2}, \chi^2, R^2
            if s >= 2 and source[s - 2 : s] in ("_{", "^{"):
                if e < n and source[e] == "}":
                    # Single-index math subscript like x_{1} or d_{1} (not a decimal metric)
                    if "." not in raw and not raw.endswith("%") and len(raw.lstrip("+-")) <= 2:
                        continue
            if (
                s >= 2
                and source[s - 1] == "^"
                and (source[s - 2].isalpha() or source[s - 2] == "}")
                and "." not in raw
                and not raw.endswith("%")
                and len(raw) == 1
            ):
                continue

            # Detect siunitx percent unit immediately following value argument:
            # e.g. \qty{84.21}{\percent}, \SI{84.21}{\percent}, \qtyrange{10.5}{20.5}{\percent}
            parse_str = raw
            if not raw.endswith("%") and e < n and re.match(
                r"^\s*\}\s*(?:\{[^{}]*\}\s*)?\{\s*\\percent\s*\}", source[e:]
            ):
                parse_str = raw + "%"

            try:
                parsed = parse_numeric_token(parse_str)
            except ValueError:
                continue

            line, col = _offset_to_line_col(s, line_starts)
            occurrences.append(
                NumericOccurrence(
                    raw=raw if parse_str == raw else f"{raw}%",
                    parsed=parsed,
                    start=s,
                    end=e,
                    line=line,
                    column=col,
                    context=ContextKind.EMPIRICAL,
                    reason="siunitx_percent_literal" if parse_str != raw else "empirical_literal",
                    snippet=self._snippet(source, s, e),
                )
            )

        occurrences.sort(key=lambda occ: occ.start)
        return occurrences

    @staticmethod
    def _snippet(source: str, start: int, end: int, radius: int = 32) -> str:
        lo = max(0, start - radius)
        hi = min(len(source), end + radius)
        return source[lo:hi].replace("\n", " ").strip()
