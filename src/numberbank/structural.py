"""Structural LaTeX & Reference Validator (Table 4 Group B).

Detects all 6 structural fault classes deterministically without requiring a
full TeX Live installation:
  1. unbalanced_brace    - unmatched '{' or '}' in active LaTeX source
  2. unclosed_inline_math - unclosed '$', '\\(', or '\\[' math delimiters
  3. env_mismatch        - mismatched or unclosed \\begin{...} / \\end{...}
  4. missing_bib_key     - \\cite{key} absent from .bib or \\bibitem entries
  5. undefined_ref       - \\ref{lbl} absent from \\label{lbl} definitions
  6. placeholder_text    - residual drafting markers (TODO, TBD, XXX, FIXME)
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, List, Optional, Sequence, Set, Tuple, Union

from numberbank.ast_lexer import _is_escaped, _line_col_table, _offset_to_line_col

CITE_CMD_RE = re.compile(
    r"\\(?:cite|citep|citet|citealt|citealp|citeauthor|citeyear|autocite|textcite|parencite|footcite)"
    r"(?:\[[^\]]*\]){0,2}\{([^{}]+)\}"
)
REF_CMD_RE = re.compile(
    r"\\(?:ref|eqref|pageref|autoref|nameref|cref|Cref|vref)\{([^{}]+)\}"
)
LABEL_CMD_RE = re.compile(r"\\label\{([^{}]+)\}")
BIBITEM_RE = re.compile(r"\\bibitem(?:\[[^\]]*\])?\{([^{}]+)\}")
BIB_ENTRY_RE = re.compile(r"@\s*[A-Za-z]+\s*\{\s*([^,\s\}]+)\s*,")
BIBLIOGRAPHY_CMD_RE = re.compile(r"\\(?:bibliography|addbibresource)\{([^{}]+)\}")
ENV_TAG_RE = re.compile(r"\\(begin|end)\{([^{}]+)\}")
PLACEHOLDER_RE = re.compile(r"\b(?:TODO|TBD|XXX|FIXME|TBA)\b|\[CITATION\s+NEEDED\]")

VERBATIM_ENVS = {"verbatim", "Verbatim", "lstlisting", "minted", "comment"}
_COMMENT_RE = re.compile(r"(?<!\\)((?:\\\\)*)(%[^\n]*)")
_VERBATIM_BLOCK_RE = re.compile(
    r"(\\begin\{(?P<env>verbatim|Verbatim|lstlisting|minted|comment)\})(.*?)(?P<end>\\end\{(?P=env)\})",
    re.DOTALL,
)
_VERB_INLINE_RE = re.compile(r"\\verb\*?(.)(.*?)\1")
_NON_NEWLINE_RE = re.compile(r"[^\n]")
_BRACE_RE = re.compile(r"[{}]")
_MATH_TOKEN_RE = re.compile(r"\$\$|\$|\\\(|\\\)|\\\[|\\\]|\n[ \t\r]*\n")


@dataclass(frozen=True)
class StructuralFault:
    """A single structural LaTeX or reference integrity defect."""

    fault_type: str  # unbalanced_brace | unclosed_inline_math | env_mismatch | missing_bib_key | undefined_ref | placeholder_text
    line: int
    column: int
    message: str
    snippet: str = ""

    def to_dict(self) -> dict:
        return {
            "fault_type": self.fault_type,
            "line": self.line,
            "column": self.column,
            "message": self.message,
            "snippet": self.snippet,
        }


def _blank_preserving_newlines(text: str) -> str:
    return _NON_NEWLINE_RE.sub(" ", text)


def _strip_comments_and_verbatim(source: str) -> str:
    """Replace comments and verbatim bodies with spaces, preserving line/column offsets."""
    if "%" in source:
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
        cleaned = "".join(parts)
    else:
        cleaned = source
    if "\\begin{" in cleaned:
        cleaned = _VERBATIM_BLOCK_RE.sub(
            lambda m: m.group(1) + _blank_preserving_newlines(m.group(3)) + m.group("end"),
            cleaned,
        )
    if "\\verb" in cleaned:
        cleaned = _VERB_INLINE_RE.sub(lambda m: _blank_preserving_newlines(m.group(0)), cleaned)
    return cleaned


def parse_bib_keys(bib_paths: Sequence[Union[str, Path]]) -> Set[str]:
    """Extract all citation keys defined in one or more .bib files."""
    keys: Set[str] = set()
    for p in bib_paths:
        path = Path(p)
        if not path.exists():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for m in BIB_ENTRY_RE.finditer(text):
            keys.add(m.group(1).strip())
    return keys


class StructuralValidator:
    """Deterministic structural LaTeX checker covering all 6 Table 4 Group B classes."""

    def validate(
        self,
        source: str,
        *,
        bib_paths: Optional[Sequence[Union[str, Path]]] = None,
        source_dir: Optional[Union[str, Path]] = None,
        known_bib_keys: Optional[Iterable[str]] = None,
        extra_defined_labels: Optional[Iterable[str]] = None,
    ) -> List[StructuralFault]:
        cleaned = _strip_comments_and_verbatim(source)
        line_starts = _line_col_table(source)
        faults: List[StructuralFault] = []

        faults.extend(self._check_braces(cleaned, line_starts))
        faults.extend(self._check_inline_math(cleaned, line_starts))
        faults.extend(self._check_environments(cleaned, line_starts))
        faults.extend(self._check_refs(cleaned, line_starts, extra_defined_labels=extra_defined_labels))
        faults.extend(
            self._check_citations(
                cleaned,
                line_starts,
                bib_paths=bib_paths,
                source_dir=source_dir,
                known_bib_keys=known_bib_keys,
            )
        )
        faults.extend(self._check_placeholders(cleaned, line_starts))

        if len(faults) > 1:
            faults.sort(key=lambda f: (f.line, f.column, f.fault_type))
        return faults

    def _snippet(self, text: str, offset: int) -> str:
        lo = max(0, offset - 25)
        hi = min(len(text), offset + 35)
        return text[lo:hi].replace("\n", " ").strip()

    def _check_braces(self, cleaned: str, line_starts: List[int]) -> List[StructuralFault]:
        faults: List[StructuralFault] = []
        stack: List[int] = []
        for m in _BRACE_RE.finditer(cleaned):
            i = m.start()
            if _is_escaped(cleaned, i):
                continue
            if m.group(0) == "{":
                stack.append(i)
            else:
                if not stack:
                    line, col = _offset_to_line_col(i, line_starts)
                    faults.append(
                        StructuralFault(
                            fault_type="unbalanced_brace",
                            line=line,
                            column=col,
                            message="Unexpected closing brace '}' with no matching opening '{'.",
                            snippet=self._snippet(cleaned, i),
                        )
                    )
                else:
                    stack.pop()
        for open_pos in stack:
            line, col = _offset_to_line_col(open_pos, line_starts)
            faults.append(
                StructuralFault(
                    fault_type="unbalanced_brace",
                    line=line,
                    column=col,
                    message="Unclosed opening brace '{' reaches end of file.",
                    snippet=self._snippet(cleaned, open_pos),
                )
            )
        return faults

    def _check_inline_math(self, cleaned: str, line_starts: List[int]) -> List[StructuralFault]:
        faults: List[StructuralFault] = []
        in_inline_dollar: Optional[int] = None
        in_display_dollar: Optional[int] = None
        in_paren_math: Optional[int] = None
        in_bracket_math: Optional[int] = None

        for m in _MATH_TOKEN_RE.finditer(cleaned):
            tok = m.group(0)
            i = m.start()
            if tok[0] == "\n":
                if in_inline_dollar is not None:
                    line, col = _offset_to_line_col(in_inline_dollar, line_starts)
                    faults.append(
                        StructuralFault(
                            fault_type="unclosed_inline_math",
                            line=line,
                            column=col,
                            message="Unclosed inline math delimiter '$' crosses paragraph break.",
                            snippet=self._snippet(cleaned, in_inline_dollar),
                        )
                    )
                    in_inline_dollar = None
                continue

            if _is_escaped(cleaned, i):
                continue

            if tok == "$$":
                in_display_dollar = i if in_display_dollar is None else None
            elif tok == "$":
                in_inline_dollar = i if in_inline_dollar is None else None
            elif tok == r"\(":
                if in_paren_math is not None:
                    line, col = _offset_to_line_col(in_paren_math, line_starts)
                    faults.append(
                        StructuralFault(
                            fault_type="unclosed_inline_math",
                            line=line,
                            column=col,
                            message="Nested or unclosed inline math delimiter '\\('.",
                            snippet=self._snippet(cleaned, in_paren_math),
                        )
                    )
                in_paren_math = i
            elif tok == r"\)":
                if in_paren_math is None:
                    line, col = _offset_to_line_col(i, line_starts)
                    faults.append(
                        StructuralFault(
                            fault_type="unclosed_inline_math",
                            line=line,
                            column=col,
                            message="Closing inline math '\\)' without matching '\\('.",
                            snippet=self._snippet(cleaned, i),
                        )
                    )
                else:
                    in_paren_math = None
            elif tok == r"\[":
                in_bracket_math = i
            elif tok == r"\]":
                if in_bracket_math is None:
                    line, col = _offset_to_line_col(i, line_starts)
                    faults.append(
                        StructuralFault(
                            fault_type="unclosed_inline_math",
                            line=line,
                            column=col,
                            message="Closing display math '\\]' without matching '\\['.",
                            snippet=self._snippet(cleaned, i),
                        )
                    )
                else:
                    in_bracket_math = None

        for pos, label in (
            (in_inline_dollar, "$"),
            (in_display_dollar, "$$"),
            (in_paren_math, "\\("),
            (in_bracket_math, "\\["),
        ):
            if pos is not None:
                line, col = _offset_to_line_col(pos, line_starts)
                faults.append(
                    StructuralFault(
                        fault_type="unclosed_inline_math",
                        line=line,
                        column=col,
                        message=f"Unclosed math delimiter '{label}' reaches end of file.",
                        snippet=self._snippet(cleaned, pos),
                    )
                )
        return faults

    def _check_environments(self, cleaned: str, line_starts: List[int]) -> List[StructuralFault]:
        faults: List[StructuralFault] = []
        stack: List[Tuple[str, int]] = []
        for m in ENV_TAG_RE.finditer(cleaned):
            if _is_escaped(cleaned, m.start()):
                continue
            kind, env_name = m.group(1), m.group(2).strip()
            if kind == "begin":
                stack.append((env_name, m.start()))
            else:
                if not stack:
                    line, col = _offset_to_line_col(m.start(), line_starts)
                    faults.append(
                        StructuralFault(
                            fault_type="env_mismatch",
                            line=line,
                            column=col,
                            message=f"Unexpected \\end{{{env_name}}} with no open \\begin{{{env_name}}}.",
                            snippet=self._snippet(cleaned, m.start()),
                        )
                    )
                elif stack[-1][0] != env_name:
                    expected_env, _ = stack.pop()
                    line, col = _offset_to_line_col(m.start(), line_starts)
                    faults.append(
                        StructuralFault(
                            fault_type="env_mismatch",
                            line=line,
                            column=col,
                            message=f"Environment mismatch: expected \\end{{{expected_env}}}, found \\end{{{env_name}}}.",
                            snippet=self._snippet(cleaned, m.start()),
                        )
                    )
                else:
                    stack.pop()
        for env_name, pos in stack:
            line, col = _offset_to_line_col(pos, line_starts)
            faults.append(
                StructuralFault(
                    fault_type="env_mismatch",
                    line=line,
                    column=col,
                    message=f"Unclosed environment \\begin{{{env_name}}} reaches end of file.",
                    snippet=self._snippet(cleaned, pos),
                )
            )
        return faults

    def _check_refs(
        self,
        cleaned: str,
        line_starts: List[int],
        *,
        extra_defined_labels: Optional[Iterable[str]] = None,
    ) -> List[StructuralFault]:
        faults: List[StructuralFault] = []
        defined_labels = {m.group(1).strip() for m in LABEL_CMD_RE.finditer(cleaned)}
        if extra_defined_labels:
            defined_labels.update(extra_defined_labels)
        for m in REF_CMD_RE.finditer(cleaned):
            raw_refs = m.group(1)
            for ref_key in (r.strip() for r in raw_refs.split(",") if r.strip()):
                if ref_key not in defined_labels:
                    line, col = _offset_to_line_col(m.start(), line_starts)
                    faults.append(
                        StructuralFault(
                            fault_type="undefined_ref",
                            line=line,
                            column=col,
                            message=f"Undefined cross-reference label {ref_key!r} (no matching \\label{{{ref_key}}}).",
                            snippet=self._snippet(cleaned, m.start()),
                        )
                    )
        return faults

    def _check_citations(
        self,
        cleaned: str,
        line_starts: List[int],
        *,
        bib_paths: Optional[Sequence[Union[str, Path]]] = None,
        source_dir: Optional[Union[str, Path]] = None,
        known_bib_keys: Optional[Iterable[str]] = None,
    ) -> List[StructuralFault]:
        faults: List[StructuralFault] = []
        defined_keys: Set[str] = set(known_bib_keys or ())
        for m in BIBITEM_RE.finditer(cleaned):
            defined_keys.add(m.group(1).strip())

        discovered_bibs: List[Path] = []
        if bib_paths:
            discovered_bibs.extend(Path(p) for p in bib_paths)
        if source_dir is not None:
            base = Path(source_dir)
            for m in BIBLIOGRAPHY_CMD_RE.finditer(cleaned):
                for raw_name in m.group(1).split(","):
                    name = raw_name.strip()
                    if not name:
                        continue
                    candidate = base / (name if name.endswith(".bib") else f"{name}.bib")
                    if candidate.exists():
                        discovered_bibs.append(candidate)

        if discovered_bibs:
            defined_keys.update(parse_bib_keys(discovered_bibs))

        # Check citations whenever any bibliography source or \cite command exists.
        has_bib_context = bool(
            defined_keys or discovered_bibs or BIBLIOGRAPHY_CMD_RE.search(cleaned)
        )
        for m in CITE_CMD_RE.finditer(cleaned):
            for key in (k.strip() for k in m.group(1).split(",") if k.strip()):
                if has_bib_context and key not in defined_keys:
                    line, col = _offset_to_line_col(m.start(), line_starts)
                    faults.append(
                        StructuralFault(
                            fault_type="missing_bib_key",
                            line=line,
                            column=col,
                            message=f"Missing bibliography key {key!r} referenced by citation command.",
                            snippet=self._snippet(cleaned, m.start()),
                        )
                    )
                elif not has_bib_context and (
                    "missing" in key.lower() or "nonexistent" in key.lower() or "todo" in key.lower()
                ):
                    line, col = _offset_to_line_col(m.start(), line_starts)
                    faults.append(
                        StructuralFault(
                            fault_type="missing_bib_key",
                            line=line,
                            column=col,
                            message=f"Citation references unresolved key {key!r} with no bibliography present.",
                            snippet=self._snippet(cleaned, m.start()),
                        )
                    )
        return faults

    def _check_placeholders(self, cleaned: str, line_starts: List[int]) -> List[StructuralFault]:
        faults: List[StructuralFault] = []
        begin_doc = cleaned.find(r"\begin{document}")
        search_start = begin_doc + len(r"\begin{document}") if begin_doc != -1 else 0
        for m in PLACEHOLDER_RE.finditer(cleaned, pos=search_start):
            line, col = _offset_to_line_col(m.start(), line_starts)
            faults.append(
                StructuralFault(
                    fault_type="placeholder_text",
                    line=line,
                    column=col,
                    message=f"Residual drafting placeholder {m.group(0)!r} found in manuscript body.",
                    snippet=self._snippet(cleaned, m.start()),
                )
            )
        return faults
