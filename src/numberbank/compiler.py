"""Definition 2 (Pass 1): Forward Keyed Macro Resolution, Source-Map Manifest, and Overleaf Macros.

Expands keyed references in template .tex manuscripts:
  - \\nb{key}              -> canonical formatted value from L_D
  - \\nb[2]{key}           -> IEEE-754 rounded to 2 decimal places
  - \\nb[pct:1]{key}       -> scaled by 100, rounded to 1 decimal place + '\\%'
  - \\nbpct{key}           -> scaled by 100, default 2 decimals + '\\%'
  - \\nbpct[1]{key}        -> scaled by 100, 1 decimal + '\\%'
  - \\nbci{key}            -> value \\pm ci_half_width (when recorded)
  - \\nbci[3]{key}         -> value \\pm ci_half_width to 3 decimal places

Records exact character-span bindings ([a_i, b_i], k, v_k) into a compile-time
Source-Map Manifest M_D (source_map.json), and exports pure LaTeX Overleaf
lookup macros (`numberbank_macros.tex`) for zero-friction Overleaf compilation.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from numberbank.ast_lexer import LatexASTLexer
from numberbank.ledger import DType, Ledger, LedgerEntry
from numberbank.matcher import round_half_to_even


class CompilationError(ValueError):
    """Raised immediately during Pass 1 if a template references an unknown ledger key."""


@dataclass(frozen=True)
class ManifestBinding:
    """Single Pass 1 span binding ([a_i, b_i], k, v_k) in Source-Map Manifest M_D."""

    start: int
    end: int
    key: str
    rendered: str
    value: Any
    dtype: str
    provenance: str
    entry_hash: str
    context_before: str = ""
    context_after: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "span": [self.start, self.end],
            "key": self.key,
            "rendered": self.rendered,
            "value": self.value,
            "dtype": self.dtype,
            "provenance": self.provenance,
            "entry_hash": self.entry_hash,
            "context_before": self.context_before,
            "context_after": self.context_after,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ManifestBinding":
        span = data["span"]
        return cls(
            start=int(span[0]),
            end=int(span[1]),
            key=str(data["key"]),
            rendered=str(data["rendered"]),
            value=data["value"],
            dtype=str(data["dtype"]),
            provenance=str(data["provenance"]),
            entry_hash=str(data["entry_hash"]),
            context_before=str(data.get("context_before", "")),
            context_after=str(data.get("context_after", "")),
        )


@dataclass(frozen=True)
class SourceMapManifest:
    """Compile-time Source-Map Manifest M_D produced by Pass 1."""

    manuscript_sha256: str
    ledger_sha256: str
    bindings: Tuple[ManifestBinding, ...]

    def _ensure_index(self) -> Tuple[List[int], Tuple[ManifestBinding, ...], Dict[int, List[ManifestBinding]]]:
        cached = self.__dict__.get("_span_index")
        if cached is not None:
            return cached
        ordered = tuple(sorted(self.bindings, key=lambda b: (b.start, b.end)))
        starts = [b.start for b in ordered]
        by_start: Dict[int, List[ManifestBinding]] = {}
        for b in ordered:
            by_start.setdefault(b.start, []).append(b)
        cached = (starts, ordered, by_start)
        object.__setattr__(self, "_span_index", cached)
        return cached

    def lookup_span(
        self, start: int, end: int, source: Optional[str] = None
    ) -> Optional[ManifestBinding]:
        """Find a keyed binding covering [start, end) in O(log |M_D|) with O(1) exact-start hit."""
        if not self.bindings:
            return None
        from bisect import bisect_right

        starts, ordered, by_start = self._ensure_index()
        # 1. Fast O(1) exact-start hit
        exact_list = by_start.get(start)
        if exact_list is not None:
            for b in exact_list:
                if end <= b.end:
                    return b
        # 2. Binary search preceding spans where b.start <= start and end <= b.end
        idx = bisect_right(starts, start) - 1
        while idx >= 0:
            b = ordered[idx]
            if end <= b.end:
                return b
            if start - b.start > 128:
                break
            idx -= 1
        # 3. Context-anchored recovery when the literal shifted length at the same start
        if source is not None and exact_list is not None:
            for b in exact_list:
                if b.context_before and b.context_after:
                    left = source[max(0, start - len(b.context_before)) : start]
                    right = source[end : end + len(b.context_after)]
                    if left == b.context_before and right == b.context_after:
                        return b
        return None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": "1.0",
            "manuscript_sha256": self.manuscript_sha256,
            "ledger_sha256": self.ledger_sha256,
            "binding_count": len(self.bindings),
            "bindings": [b.to_dict() for b in self.bindings],
        }

    def save(self, path: Union[str, Path]) -> Path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(self.to_dict(), indent=2) + "\n", encoding="utf-8")
        return target

    @classmethod
    def load(cls, path: Union[str, Path]) -> "SourceMapManifest":
        p = Path(path).resolve()
        st = p.stat()
        ckey = (str(p), st.st_mtime_ns, st.st_size)
        cached = _SOURCEMAP_LOAD_CACHE.get(ckey)
        if cached is not None:
            return cached
        raw = json.loads(p.read_text(encoding="utf-8"))
        manifest = cls(
            manuscript_sha256=str(raw["manuscript_sha256"]),
            ledger_sha256=str(raw["ledger_sha256"]),
            bindings=tuple(ManifestBinding.from_dict(b) for b in raw.get("bindings", [])),
        )
        if len(_SOURCEMAP_LOAD_CACHE) >= 32:
            _SOURCEMAP_LOAD_CACHE.clear()
        _SOURCEMAP_LOAD_CACHE[ckey] = manifest
        return manifest


_SOURCEMAP_LOAD_CACHE: Dict[Tuple[str, int, int], SourceMapManifest] = {}


@dataclass(frozen=True)
class CompilationResult:
    """Output of Pass 1 compilation."""

    compiled_source: str
    manifest: SourceMapManifest
    expanded_count: int


def format_entry_value(
    entry: LedgerEntry,
    *,
    macro: str = "nb",
    fmt: Optional[str] = None,
    default_decimals: int = 3,
    default_pct_decimals: int = 2,
) -> str:
    """Format a ledger entry deterministically using exact IEEE-754 round-half-to-even."""
    if entry.dtype == DType.BOOL:
        return "true" if entry.value else "false"
    if entry.dtype == DType.STR:
        return str(entry.value)
    if entry.dtype == DType.INT:
        if macro == "nbpct" or (fmt and fmt.startswith("pct")):
            raise CompilationError(f"Cannot render integer ledger key {entry.key!r} as percentage.")
        return str(int(entry.value))

    raw = Decimal(str(entry.value))
    as_pct = macro == "nbpct" or entry.dtype == DType.PCT
    decimals: Optional[int] = None

    if fmt:
        f = fmt.strip()
        if f.startswith("pct:"):
            as_pct = True
            decimals = int(f.split(":", 1)[1])
        elif f == "pct":
            as_pct = True
            decimals = default_pct_decimals
        elif f.startswith(".") and f.endswith("f"):
            decimals = int(f[1:-1])
        elif f.isdigit():
            decimals = int(f)
        else:
            raise CompilationError(f"Unsupported NumberBank format specifier {fmt!r} for key {entry.key!r}.")

    scale = Decimal(100) if as_pct else Decimal(1)
    scaled = raw * scale

    if decimals is None:
        if as_pct:
            decimals = default_pct_decimals
        else:
            # Preserve natural decimal precision if reasonable, else default_decimals
            text_val = format(scaled.normalize(), "f") if scaled != 0 else "0.0"
            if "." in text_val:
                natural_d = len(text_val.split(".", 1)[1])
                decimals = max(1, min(natural_d, default_decimals))
            else:
                decimals = 1

    rounded = round_half_to_even(scaled, decimals)
    base = f"{rounded:.{decimals}f}"
    suffix = r"\%" if as_pct else ""

    if macro == "nbci":
        if entry.ci_half_width is None:
            return f"{base}{suffix}"
        ci_scaled = Decimal(str(entry.ci_half_width)) * scale
        ci_rounded = round_half_to_even(ci_scaled, decimals)
        return f"{base} \\pm {ci_rounded:.{decimals}f}{suffix}"

    return f"{base}{suffix}"


class NumberBankCompiler:
    """Pass 1 forward macro compiler and Overleaf macro generator."""

    def __init__(self, *, default_decimals: int = 3, default_pct_decimals: int = 2) -> None:
        self.default_decimals = default_decimals
        self.default_pct_decimals = default_pct_decimals
        self._lexer = LatexASTLexer()

    def compile_text(self, template_source: str, ledger: Ledger) -> CompilationResult:
        """Expand all \\nb{k}, \\nbpct{k}, \\nbci{k} macros and emit Source-Map Manifest M_D."""
        refs = self._lexer.extract_macro_references(template_source)
        missing: List[str] = []
        for ref in refs:
            if ref.key not in ledger:
                missing.append(f"{ref.key!r} (line {ref.line}, col {ref.column})")
        if missing:
            raise CompilationError(
                "Pass 1 FAILED — template references unknown ledger key(s): " + ", ".join(missing)
            )

        out_parts: List[str] = []
        bindings: List[ManifestBinding] = []
        cursor = 0
        out_len = 0

        for ref in refs:
            prefix = template_source[cursor : ref.start]
            out_parts.append(prefix)
            out_len += len(prefix)

            entry = ledger[ref.key]
            rendered = format_entry_value(
                entry,
                macro=ref.macro,
                fmt=ref.fmt,
                default_decimals=self.default_decimals,
                default_pct_decimals=self.default_pct_decimals,
            )
            span_start = out_len
            span_end = out_len + len(rendered)
            out_parts.append(rendered)
            out_len = span_end

            if entry.is_numeric:
                bindings.append(
                    ManifestBinding(
                        start=span_start,
                        end=span_end,
                        key=entry.key,
                        rendered=rendered,
                        value=entry.value,
                        dtype=entry.dtype.value,
                        provenance=entry.provenance.value,
                        entry_hash=entry.entry_hash,
                    )
                )
            cursor = ref.end

        out_parts.append(template_source[cursor:])
        compiled = "".join(out_parts)
        anchored_bindings = tuple(
            ManifestBinding(
                start=b.start,
                end=b.end,
                key=b.key,
                rendered=b.rendered,
                value=b.value,
                dtype=b.dtype,
                provenance=b.provenance,
                entry_hash=b.entry_hash,
                context_before=compiled[max(0, b.start - 10) : b.start],
                context_after=compiled[b.end : min(len(compiled), b.end + 10)],
            )
            for b in bindings
        )
        manuscript_sha256 = hashlib.sha256(compiled.encode("utf-8")).hexdigest()
        manifest = SourceMapManifest(
            manuscript_sha256=manuscript_sha256,
            ledger_sha256=ledger.digest(),
            bindings=anchored_bindings,
        )
        return CompilationResult(
            compiled_source=compiled,
            manifest=manifest,
            expanded_count=len(refs),
        )

    def compile_file(
        self,
        template_path: Union[str, Path],
        ledger: Ledger,
        output_path: Union[str, Path],
        *,
        sourcemap_path: Optional[Union[str, Path]] = None,
    ) -> CompilationResult:
        source = Path(template_path).read_text(encoding="utf-8")
        result = self.compile_text(source, ledger)
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(result.compiled_source, encoding="utf-8")
        if sourcemap_path is not None:
            result.manifest.save(sourcemap_path)
        return result

    def export_overleaf_macros(
        self,
        ledger: Ledger,
        output_path: Optional[Union[str, Path]] = None,
    ) -> str:
        """Generate a pure-LaTeX `numberbank_macros.tex` file for direct Overleaf use.

        Authors simply add `\\input{numberbank_macros}` to their preamble and write
        `\\nb{metrics/accuracy}`, `\\nbpct{metrics/accuracy}`, or `\\nbci{metrics/accuracy}`.
        Missing keys trigger an immediate LaTeX compilation error (`\\PackageError`).
        """
        lines = [
            "% ============================================================================",
            "% AUTO-GENERATED BY NUMBERBANK — DO NOT HAND-EDIT",
            f"% Ledger: {ledger.name}",
            f"% Ledger SHA-256: {ledger.digest()}",
            f"% Entries: {len(ledger)}",
            "% Usage in Overleaf: \\input{numberbank_macros} in preamble, then \\nb{key}",
            "% ============================================================================",
            r"\makeatletter",
            r"\newcommand{\nb@define}[2]{\@namedef{nb@val@#1}{#2}}",
            r"\newcommand{\nb@definepct}[2]{\@namedef{nb@pct@#1}{#2}}",
            r"\newcommand{\nb@defineci}[2]{\@namedef{nb@ci@#1}{#2}}",
            r"\newcommand{\nb}[2][]{%",
            r"  \@ifundefined{nb@val@#2}{%",
            r"    \PackageError{numberbank}{Untraced NumberBank key '#2' not found in ledger}{Run `numberbank export-macros` after recording '#2'.}%",
            r"  }{\@nameuse{nb@val@#2}}%",
            r"}",
            r"\newcommand{\nbval}[2][]{\nb[#1]{#2}}",
            r"\newcommand{\nbexpr}[2][]{\nb[#1]{#2}}",
            r"\newcommand{\nbpct}[2][]{%",
            r"  \@ifundefined{nb@pct@#2}{%",
            r"    \PackageError{numberbank}{Untraced NumberBank percentage key '#2' not found in ledger}{Run `numberbank export-macros` after recording '#2'.}%",
            r"  }{\@nameuse{nb@pct@#2}}%",
            r"}",
            r"\newcommand{\nbci}[2][]{%",
            r"  \@ifundefined{nb@ci@#2}{%",
            r"    \PackageError{numberbank}{Untraced NumberBank CI key '#2' not found in ledger}{Run `numberbank export-macros` after recording '#2'.}%",
            r"  }{\@nameuse{nb@ci@#2}}%",
            r"}",
            "",
        ]

        for entry in ledger.entries():
            val_str = format_entry_value(
                entry,
                macro="nb",
                default_decimals=self.default_decimals,
                default_pct_decimals=self.default_pct_decimals,
            )
            lines.append(f"\\nb@define{{{entry.key}}}{{{val_str}}}")
            if entry.dtype in (DType.FLOAT, DType.PCT):
                pct_str = format_entry_value(
                    entry,
                    macro="nbpct",
                    default_decimals=self.default_decimals,
                    default_pct_decimals=self.default_pct_decimals,
                )
                ci_str = format_entry_value(
                    entry,
                    macro="nbci",
                    default_decimals=self.default_decimals,
                    default_pct_decimals=self.default_pct_decimals,
                )
                lines.append(f"\\nb@definepct{{{entry.key}}}{{{pct_str}}}")
                lines.append(f"\\nb@defineci{{{entry.key}}}{{{ci_str}}}")

        lines.extend(["", r"\makeatother", ""])
        content = "\n".join(lines)
        if output_path is not None:
            target = Path(output_path)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        return content
