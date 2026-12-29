"""LaTeX Table Algebra, Best-in-Column Bolding & Mathematical Axiom Verifier (v4.0).

Deterministically parses LaTeX `tabular` / `tabularx` environments and verifies
internal mathematical and visual-emphasis invariants WITHOUT requiring an LLM
(works both WITH a ledger and in standalone ledger-free forensics mode):

  1. `table_false_bold_best`          - Detects deceptive \\textbf / \\mathbf highlighting
                                        on a suboptimal model when another row in the same
                                        directed metric column achieves a strictly better score.
  2. `table_summary_arithmetic_lie`   - Verifies that `Mean` / `Average` / `Avg` and
                                        `Total` / `Sum` rows equal the exact arithmetic
                                        mean/sum of preceding data rows within IEEE-754
                                        rounding ULP propagation bounds.
  3. `table_percentage_sum_lie`       - Verifies that partition/share columns (`Share (%)`,
                                        `Proportion (%)`, `Composition (%)`) sum to 100%
                                        within exact rounding propagation bounds.
  4. `table_f1_harmonic_contradiction`- Verifies F1 = 2*P*R / (P+R) (and F1-Integrity =
                                        2*Rec*Spec / (Rec+Spec)) with interval arithmetic
                                        over cell rounding half-ULPs.
  5. `table_domain_axiom_violation`   - Flags mathematically impossible metric values
                                        (e.g., Accuracy > 100%, negative Latency/SD/Loss,
                                        or p-value outside [0, 1]).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple

from numberbank.ast_lexer import _is_escaped, _line_col_table, _offset_to_line_col

_TABULAR_BLOCK_RE = re.compile(
    r"\\begin\{tabular\*?|\\begin\{tabularx\}"
)
_TABULAR_ENV_RE = re.compile(
    r"\\begin\{(tabularx?|tabular\*)\}(?:\[[^\]]*\])?(?:\{[^{}]*\})?\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}(.*?)\\end\{\1\}",
    re.DOTALL,
)
_RULE_LINE_RE = re.compile(
    r"\\(?:toprule|midrule|bottomrule|hline|cline\{[^{}]*\}|cmidrule(?:\([^)]*\))?\{[^{}]*\}|addlinespace(?:\[[^\]]*\])?)"
)
_BOLD_CMD_RE = re.compile(r"\\(?:textbf|mathbf|bm|boldsymbol)\s*\{")
_LATEX_CMD_STRIP_RE = re.compile(r"\\[A-Za-z]+\*?(?:\[[^\]]*\])?\{([^{}]*)\}")
_NUM_IN_CELL_RE = re.compile(
    r"(?<!\w)(?P<val>[+\-]?(?:\d+(?:\.\d+)?|\.\d+))(?P<pct>\s*\\%|%)?"
)
_FRACTION_PCT_RE = re.compile(
    r"\d+\s*/\s*\d+\s*\(\s*(?P<val>\d+(?:\.\d+)?)\s*(?:\\?%)\s*\)"
)
_PM_VAL_RE = re.compile(
    r"(?P<val>[+\-]?(?:\d+(?:\.\d+)?|\.\d+))\s*(?:\\pm|\u00b1)\s*(?:\d+(?:\.\d+)?|\.\d+)(?P<pct>\s*\\%|%)?"
)
_SIUNITX_CELL_RE = re.compile(
    r"\\(?:qty|SI)(?:\[[^\]]*\])?\{\s*(?P<val>[+\-]?(?:\d+(?:\.\d+)?|\.\d+))\s*\}\{\s*(?P<unit>[^{}]*)\}"
)

_HIGHER_BETTER_TOKENS = (
    "accuracy", "acc", "f1", "auc", "auroc", "auprc", "bleu", "rouge", "ndcg",
    "recall", "precision", "specificity", "sensitivity", "pass@", "mrr", "map",
    "speedup", "throughput", "r2", "r^2", "c-index", "dice", "iou", "miou",
    "f1-integrity", "detection",
)
_LOWER_BETTER_TOKENS = (
    "loss", "latency", "wer", "cer", "mae", "mse", "rmse", "perplexity", "ppl",
    "far", "fpr", "fnr", "error", "err", "ece", "brier", "runtime", "time", "ms",
    "false alarm",
)
_BOUNDED_0_100_TOKENS = (
    "accuracy", "acc", "f1", "precision", "recall", "specificity", "sensitivity",
    "auc", "auroc", "auprc", "far", "fpr", "fnr", "detection", "f1-integrity",
    "pass@", "ndcg", "dice", "iou", "miou", "wer",
)
_NON_NEGATIVE_TOKENS = (
    "latency", "runtime", "time", "ms", "loss", "rmse", "mae", "mse", "perplexity",
    "ppl", "std", "sd", "variance", "ece", "brier", "memory", "speedup",
)
_SHARE_COL_TOKENS = (
    "share", "proportion", "composition", "breakdown", "distribution", "weight (%)", "% of total",
)
_MEAN_ROW_LABELS = {"mean", "average", "avg", "avg.", "macro avg", "macro average"}
_SUM_ROW_LABELS = {"total", "sum"}

_WS_RE = re.compile(r"\s+")
_INTERVAL_CELL_RE = re.compile(r"\[[^\[\]]+,[^\[\]]+\]")
_PURE_FRAC_RE = re.compile(r"\d+\s*/\s*\d+")
_VER_STRIP_RE = re.compile(r"\bv\d+(?:\.\d+)*\b", re.IGNORECASE)
_CODE_STRIP_RE = re.compile(r"\b[A-Za-z]+[-@]\d+\b")
_WORD3_RE = re.compile(r"[A-Za-z]{3,}")
_ROW_SPLIT_RE = re.compile(r"\\\\(?:\s*\[[^\]]*\])?")
_PAREN_STRIP_RE = re.compile(r"\([^)]*\)")
_PVAL_HDR_RE = re.compile(r"p(?:-val(?:ue)?)?")

_HIGHER_BETTER_RE = re.compile(
    r"(?<![a-z])(?:" + "|".join(re.escape(t) for t in _HIGHER_BETTER_TOKENS) + r")(?![a-z])"
)
_LOWER_BETTER_RE = re.compile(
    r"(?<![a-z])(?:" + "|".join(re.escape(t) for t in _LOWER_BETTER_TOKENS) + r")(?![a-z])"
)
_BOUNDED_0_100_RE = re.compile(
    r"(?<![a-z])(?:" + "|".join(re.escape(t) for t in _BOUNDED_0_100_TOKENS) + r")(?![a-z])"
)
_NON_NEGATIVE_RE = re.compile(
    r"(?<![a-z])(?:" + "|".join(re.escape(t) for t in _NON_NEGATIVE_TOKENS) + r")(?![a-z])"
)


@dataclass(frozen=True)
class TableAlgebraFault:
    """Single mathematical, bolding, or domain-axiom fault inside a LaTeX table."""

    fault_type: str  # table_false_bold_best | table_summary_arithmetic_lie | table_percentage_sum_lie | table_f1_harmonic_contradiction | table_domain_axiom_violation
    line: int
    column: int
    table_index: int
    message: str
    snippet: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "fault_type": self.fault_type,
            "line": self.line,
            "column": self.column,
            "table_index": self.table_index,
            "message": self.message,
            "snippet": self.snippet,
        }


@dataclass(frozen=True)
class ParsedCell:
    raw: str
    plain: str
    is_bold: bool
    value: Optional[float]
    is_percent: bool
    decimals: int
    is_vacuous: bool
    is_fraction_only: bool


@dataclass(frozen=True)
class ParsedLatexTable:
    table_index: int
    start_offset: int
    line: int
    headers: Tuple[str, ...]
    rows: Tuple[Tuple[ParsedCell, ...], ...]
    row_offsets: Tuple[int, ...]


def _strip_latex_comments_fast(source: str) -> str:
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


def _strip_tex_markup(text: str) -> str:
    s = text.strip()
    if "\\" in s:
        for _ in range(4):
            nxt = _LATEX_CMD_STRIP_RE.sub(r"\1", s)
            if nxt == s:
                break
            s = nxt
    s = s.replace("$", "").replace("\\_", "_").replace("\\%", "%").replace("~", " ")
    s = _WS_RE.sub(" ", s).strip()
    return s


def _decimals_of(num_str: str) -> int:
    s = num_str.strip().lstrip("+-")
    return len(s.split(".", 1)[1]) if "." in s else 0


def _parse_cell(raw_cell: str) -> ParsedCell:
    raw = raw_cell.strip()
    is_bold = ("\\" in raw) and bool(_BOLD_CMD_RE.search(raw))
    plain = _strip_tex_markup(raw)
    low = plain.lower()
    is_vacuous = "vacuous" in low or "n/a" in low or plain in ("--", "-", "—")

    # Skip interval cells like "[99.2%, 100.0%]" or "[0.89, 1.00]"
    if plain.startswith("[") and _INTERVAL_CELL_RE.fullmatch(plain):
        return ParsedCell(raw, plain, is_bold, None, False, 0, is_vacuous, False)

    # Check siunitx \qty{val}{\percent}
    if "\\" in raw and ("\\qty" in raw or "\\SI" in raw):
        ms = _SIUNITX_CELL_RE.search(raw)
        if ms:
            vs = ms.group("val")
            is_pct = "percent" in ms.group("unit")
            return ParsedCell(raw, plain, is_bold, float(vs), is_pct, _decimals_of(vs), is_vacuous, False)

    # Check fraction + percentage like "90 / 450 (20.0%)" -> primary metric is 20.0%
    if "/" in raw and "(" in raw:
        mf = _FRACTION_PCT_RE.search(raw)
        if mf:
            vs = mf.group("val")
            return ParsedCell(raw, plain, is_bold, float(vs), True, _decimals_of(vs), is_vacuous, False)

    # Pure fraction like "32/32" or "0/7" without percentage -> do not treat numerator as scalar
    if "/" in plain and _PURE_FRAC_RE.fullmatch(plain):
        return ParsedCell(raw, plain, is_bold, None, False, 0, is_vacuous, True)

    # Value ± CI -> primary value is the mean before \pm
    if "\\pm" in raw or "\u00b1" in raw:
        mp = _PM_VAL_RE.search(raw)
        if mp:
            vs = mp.group("val")
            is_pct = bool(mp.group("pct")) or "\\%" in raw or "%" in plain
            return ParsedCell(raw, plain, is_bold, float(vs), is_pct, _decimals_of(vs), is_vacuous, False)

    # Standard scalar cell (skip cells that are clearly prose/labels with embedded version like "NumberBank v3.0")
    stripped_for_num = _VER_STRIP_RE.sub("", plain)
    stripped_for_num = _CODE_STRIP_RE.sub("", stripped_for_num)
    if len(_WORD3_RE.findall(stripped_for_num)) <= 1:
        mn = _NUM_IN_CELL_RE.search(stripped_for_num)
        if mn:
            vs = mn.group("val")
            is_pct = bool(mn.group("pct"))
            return ParsedCell(raw, plain, is_bold, float(vs), is_pct, _decimals_of(vs), is_vacuous, False)

    return ParsedCell(raw, plain, is_bold, None, False, 0, is_vacuous, False)


def _split_unescaped_cells(row_str: str) -> List[str]:
    if "&" not in row_str:
        return [row_str]
    cells: List[str] = []
    start = 0
    pos = 0
    while True:
        idx = row_str.find("&", pos)
        if idx == -1:
            cells.append(row_str[start:])
            break
        if not _is_escaped(row_str, idx):
            cells.append(row_str[start:idx])
            start = idx + 1
            pos = idx + 1
        else:
            pos = idx + 1
    return cells


def parse_latex_tables(source: str) -> List[ParsedLatexTable]:
    """Parse every `tabular`/`tabularx` table in a LaTeX manuscript."""
    if "\\begin{tabular" not in source:
        return []
    cleaned = _strip_latex_comments_fast(source)
    if "\\begin{tabular" not in cleaned:
        return []
    line_starts = _line_col_table(source)
    tables: List[ParsedLatexTable] = []

    for tidx, m in enumerate(_TABULAR_ENV_RE.finditer(cleaned)):
        body = m.group(2)
        body_start = m.start(2)
        line, _ = _offset_to_line_col(m.start(), line_starts)

        # Split rows on \\ (not followed by another backslash)
        raw_rows: List[Tuple[str, int]] = []
        pos = 0
        for rm in _ROW_SPLIT_RE.finditer(body):
            chunk = body[pos : rm.start()]
            raw_rows.append((chunk, body_start + pos))
            pos = rm.end()
        tail = body[pos:]
        if tail.strip():
            raw_rows.append((tail, body_start + pos))

        headers: Tuple[str, ...] = ()
        parsed_rows: List[Tuple[ParsedCell, ...]] = []
        row_offsets: List[int] = []

        for chunk, roff in raw_rows:
            cleaned_row = _RULE_LINE_RE.sub("", chunk).strip()
            if not cleaned_row or "\\multicolumn" in cleaned_row:
                continue
            cell_strs = _split_unescaped_cells(cleaned_row)
            if len(cell_strs) < 2:
                continue
            if not headers:
                headers = tuple(_strip_tex_markup(c) for c in cell_strs)
                continue
            cells = tuple(_parse_cell(c) for c in cell_strs)
            parsed_rows.append(cells)
            row_offsets.append(roff)

        if headers and parsed_rows:
            tables.append(
                ParsedLatexTable(
                    table_index=tidx + 1,
                    start_offset=m.start(),
                    line=line,
                    headers=headers,
                    rows=tuple(parsed_rows),
                    row_offsets=tuple(row_offsets),
                )
            )
    return tables


def _column_direction(header: str) -> Optional[str]:
    """Return 'higher', 'lower', or None for a table column header."""
    low = header.lower()
    if "↓" in low or "\\downarrow" in low or "lower is better" in low:
        return "lower"
    if "↑" in low or "\\uparrow" in low or "higher is better" in low:
        return "higher"
    if _LOWER_BETTER_RE.search(low):
        return "lower"
    if _HIGHER_BETTER_RE.search(low):
        return "higher"
    return None


def _is_summary_label(label: str) -> Optional[str]:
    low = _PAREN_STRIP_RE.sub("", label).strip().lower()
    if low in _MEAN_ROW_LABELS:
        return "mean"
    if low in _SUM_ROW_LABELS:
        return "sum"
    return None


def _half_ulp(decimals: int) -> float:
    return 0.5 * (10.0 ** (-decimals))


def scan_table_algebra_faults(
    source: str,
    *,
    tables: Optional[Sequence[ParsedLatexTable]] = None,
) -> List[TableAlgebraFault]:
    """Run all 5 deterministic table algebra, bolding, and axiom checks on a LaTeX source."""
    parsed_tables = list(tables) if tables is not None else parse_latex_tables(source)
    if not parsed_tables:
        return []
    line_starts = _line_col_table(source)
    faults: List[TableAlgebraFault] = []

    for tbl in parsed_tables:
        n_cols = len(tbl.headers)
        data_rows: List[Tuple[int, Tuple[ParsedCell, ...]]] = []
        summary_rows: List[Tuple[str, int, Tuple[ParsedCell, ...]]] = []

        for r_idx, row in enumerate(tbl.rows):
            if len(row) != n_cols:
                continue
            skind = _is_summary_label(row[0].plain)
            if skind is not None:
                summary_rows.append((skind, r_idx, row))
            else:
                data_rows.append((r_idx, row))

        # Precompute column metadata ONCE per table (instead of per cell)
        col_meta = []
        for c_idx in range(n_cols):
            hdr_low = tbl.headers[c_idx].lower()
            col_meta.append(
                (
                    "%" in hdr_low,
                    bool(_BOUNDED_0_100_RE.search(hdr_low)),
                    bool(_NON_NEGATIVE_RE.search(hdr_low)),
                    bool(_PVAL_HDR_RE.fullmatch(hdr_low.strip())),
                )
            )

        # 1. Domain Axiom Violations across all rows & columns
        for r_idx, row in enumerate(tbl.rows):
            if len(row) != n_cols:
                continue
            rline, rcol = _offset_to_line_col(tbl.row_offsets[r_idx], line_starts)
            for c_idx in range(1, n_cols):
                cell = row[c_idx]
                if cell.value is None:
                    continue
                hdr_has_pct, is_bounded, is_nonneg, is_pval_col = col_meta[c_idx]
                is_pct_col = cell.is_percent or hdr_has_pct

                if is_pval_col and (cell.value < 0.0 or cell.value > 1.0 + 1e-9):
                    faults.append(
                        TableAlgebraFault(
                            fault_type="table_domain_axiom_violation",
                            line=rline,
                            column=rcol,
                            table_index=tbl.table_index,
                            message=(
                                f"Table {tbl.table_index} col '{tbl.headers[c_idx]}': impossible p-value "
                                f"{cell.value} outside [0, 1]."
                            ),
                            snippet=cell.plain,
                        )
                    )
                elif is_bounded and is_pct_col and (cell.value < -1e-9 or cell.value > 100.0 + 1e-6):
                    faults.append(
                        TableAlgebraFault(
                            fault_type="table_domain_axiom_violation",
                            line=rline,
                            column=rcol,
                            table_index=tbl.table_index,
                            message=(
                                f"Table {tbl.table_index} col '{tbl.headers[c_idx]}': bounded metric "
                                f"{cell.value}% violates [0%, 100%] axiom."
                            ),
                            snippet=cell.plain,
                        )
                    )
                elif is_bounded and not is_pct_col and (cell.value < -1e-9 or cell.value > 100.0 + 1e-6):
                    faults.append(
                        TableAlgebraFault(
                            fault_type="table_domain_axiom_violation",
                            line=rline,
                            column=rcol,
                            table_index=tbl.table_index,
                            message=(
                                f"Table {tbl.table_index} col '{tbl.headers[c_idx]}': bounded metric "
                                f"{cell.value} violates non-negativity / upper bound."
                            ),
                            snippet=cell.plain,
                        )
                    )
                elif is_nonneg and cell.value < -1e-9:
                    faults.append(
                        TableAlgebraFault(
                            fault_type="table_domain_axiom_violation",
                            line=rline,
                            column=rcol,
                            table_index=tbl.table_index,
                            message=(
                                f"Table {tbl.table_index} col '{tbl.headers[c_idx]}': non-negative physical "
                                f"metric has negative value {cell.value}."
                            ),
                            snippet=cell.plain,
                        )
                    )

        # 2. Best-in-Column Bolding Verifier (catches deceptive \textbf on non-best row in method tables)
        col0_low = tbl.headers[0].lower()
        is_sweep_axis_table = any(
            tok in col0_low
            for tok in ("scale", "size", "keys", "distortion", "budget", "epoch", "parameter", "step", "shrink")
        )
        if len(data_rows) >= 2 and not is_sweep_axis_table:
            for c_idx in range(1, n_cols):
                direction = _column_direction(tbl.headers[c_idx])
                if direction is None:
                    continue
                valid_entries = [
                    (r_idx, row[c_idx], row[0].plain, row)
                    for r_idx, row in data_rows
                    if row[c_idx].value is not None and not row[c_idx].is_vacuous
                ]
                if len(valid_entries) < 2:
                    continue
                pct_flags = {c.is_percent for _, c, _, _ in valid_entries}
                if len(pct_flags) > 1:
                    continue
                best_val = (
                    max(c.value for _, c, _, _ in valid_entries)  # type: ignore[type-var]
                    if direction == "higher"
                    else min(c.value for _, c, _, _ in valid_entries)  # type: ignore[type-var]
                )
                for r_idx, cell, row_name, _full_row in valid_entries:
                    if not cell.is_bold or cell.value is None:
                        continue
                    tol = _half_ulp(cell.decimals) + 1e-6
                    is_strictly_worse = (
                        (best_val - cell.value > tol)
                        if direction == "higher"
                        else (cell.value - best_val > tol)
                    )
                    if is_strictly_worse:
                        rline, rcol = _offset_to_line_col(tbl.row_offsets[r_idx], line_starts)
                        faults.append(
                            TableAlgebraFault(
                                fault_type="table_false_bold_best",
                                line=rline,
                                column=rcol,
                                table_index=tbl.table_index,
                                message=(
                                    f"Table {tbl.table_index} col '{tbl.headers[c_idx]}' ({direction} is better): "
                                    f"row '{row_name}' bolds {cell.value}, but another row achieves strictly better {best_val}."
                                ),
                                snippet=f"{row_name}: {cell.plain}",
                            )
                        )

        # 3. Summary Row Arithmetic Verifier (`Mean` / `Average` and `Total` / `Sum`)
        if len(data_rows) >= 2 and summary_rows:
            for skind, s_ridx, s_row in summary_rows:
                sline, scol = _offset_to_line_col(tbl.row_offsets[s_ridx], line_starts)
                for c_idx in range(1, n_cols):
                    scell = s_row[c_idx]
                    if scell.value is None:
                        continue
                    col_cells = [row[c_idx] for _, row in data_rows if row[c_idx].value is not None]
                    if len(col_cells) < 2:
                        continue
                    vals = [c.value for c in col_cells if c.value is not None]
                    if skind == "mean":
                        expected = sum(vals) / len(vals)
                        prop_tol = (sum(_half_ulp(c.decimals) for c in col_cells) / len(col_cells)) + _half_ulp(scell.decimals) + 1e-5
                    else:
                        expected = sum(vals)
                        prop_tol = sum(_half_ulp(c.decimals) for c in col_cells) + _half_ulp(scell.decimals) + 1e-5
                    if abs(scell.value - expected) > prop_tol:
                        faults.append(
                            TableAlgebraFault(
                                fault_type="table_summary_arithmetic_lie",
                                line=sline,
                                column=scol,
                                table_index=tbl.table_index,
                                message=(
                                    f"Table {tbl.table_index} '{s_row[0].plain}' row col '{tbl.headers[c_idx]}': "
                                    f"reported {scell.value}, but exact {skind} of {len(vals)} rows is "
                                    f"{expected:.4f} (tol ±{prop_tol:.4f})."
                                ),
                                snippet=f"{s_row[0].plain}: {scell.plain}",
                            )
                        )

        # 4. Percentage Share / Composition Sum-to-100% Verifier
        if len(data_rows) >= 2:
            for c_idx in range(1, n_cols):
                hdr_low = tbl.headers[c_idx].lower()
                if not any(tok in hdr_low for tok in _SHARE_COL_TOKENS):
                    continue
                col_cells = [row[c_idx] for _, row in data_rows if row[c_idx].value is not None]
                if len(col_cells) < 2:
                    continue
                total_v = sum(c.value for c in col_cells if c.value is not None)
                is_pct_scale = any(c.is_percent for c in col_cells) or "%" in hdr_low or total_v > 2.0
                target = 100.0 if is_pct_scale else 1.0
                prop_tol = sum(_half_ulp(c.decimals) for c in col_cells) + (0.5 if is_pct_scale else 0.005)
                if abs(total_v - target) > prop_tol:
                    faults.append(
                        TableAlgebraFault(
                            fault_type="table_percentage_sum_lie",
                            line=tbl.line,
                            column=1,
                            table_index=tbl.table_index,
                            message=(
                                f"Table {tbl.table_index} share column '{tbl.headers[c_idx]}' sums to "
                                f"{total_v:.2f} instead of {target:.1f} (tol ±{prop_tol:.2f})."
                            ),
                            snippet=tbl.headers[c_idx],
                        )
                    )

        # 5. Harmonic-Mean F1 Consistency: Precision + Recall -> F1 (and Recall + Specificity -> F1-Integrity)
        hdr_lower = [h.lower() for h in tbl.headers]
        prec_idx = next((i for i, h in enumerate(hdr_lower) if re.search(r"\bprec(?:ision)?\b", h)), None)
        rec_idx = next((i for i, h in enumerate(hdr_lower) if re.search(r"\brec(?:all)?\b", h)), None)
        spec_idx = next((i for i, h in enumerate(hdr_lower) if "specificity" in h), None)
        f1_idx = next((i for i, h in enumerate(hdr_lower) if re.search(r"\bf1\b", h) and "integrity" not in h), None)
        f1_int_idx = next((i for i, h in enumerate(hdr_lower) if "f1-integrity" in h), None)

        harmonic_triples: List[Tuple[int, int, int, str]] = []
        if prec_idx is not None and rec_idx is not None and f1_idx is not None:
            harmonic_triples.append((prec_idx, rec_idx, f1_idx, "F1(Precision, Recall)"))
        if rec_idx is not None and spec_idx is not None and f1_int_idx is not None:
            harmonic_triples.append((rec_idx, spec_idx, f1_int_idx, "F1-Integrity(Recall, Specificity)"))

        for a_i, b_i, h_i, label_name in harmonic_triples:
            for r_idx, row in data_rows:
                ca, cb, ch = row[a_i], row[b_i], row[h_i]
                if ca.value is None or cb.value is None or ch.value is None or ca.is_vacuous or cb.is_vacuous:
                    continue
                # Normalize all three onto [0, 1] if percent-formatted
                a_v = ca.value / 100.0 if ca.is_percent else ca.value
                b_v = cb.value / 100.0 if cb.is_percent else cb.value
                h_v = ch.value / 100.0 if ch.is_percent else ch.value
                if a_v > 1.0 or b_v > 1.0 or h_v > 1.0:
                    a_v = ca.value / 100.0
                    b_v = cb.value / 100.0
                    h_v = ch.value / 100.0
                if a_v < 0 or b_v < 0:
                    continue
                da = _half_ulp(ca.decimals) / (100.0 if ca.is_percent or ca.value > 1.0 else 1.0)
                db = _half_ulp(cb.decimals) / (100.0 if cb.is_percent or cb.value > 1.0 else 1.0)
                dh = _half_ulp(ch.decimals) / (100.0 if ch.is_percent or ch.value > 1.0 else 1.0)

                def _harm(x: float, y: float) -> float:
                    return (2.0 * x * y / (x + y)) if (x + y) > 1e-12 else 0.0

                lo_h = _harm(max(0.0, a_v - da), max(0.0, b_v - db))
                hi_h = _harm(min(1.0, a_v + da), min(1.0, b_v + db))
                if h_v < lo_h - dh - 1e-4 or h_v > hi_h + dh + 1e-4:
                    rline, rcol = _offset_to_line_col(tbl.row_offsets[r_idx], line_starts)
                    true_h = _harm(a_v, b_v)
                    faults.append(
                        TableAlgebraFault(
                            fault_type="table_f1_harmonic_contradiction",
                            line=rline,
                            column=rcol,
                            table_index=tbl.table_index,
                            message=(
                                f"Table {tbl.table_index} row '{row[0].plain}': {label_name} reports "
                                f"{ch.plain}, which is mathematically inconsistent with components "
                                f"({ca.plain}, {cb.plain}) -> true harmonic mean {true_h:.4f} (or {true_h*100:.2f}%)."
                            ),
                            snippet=f"{row[0].plain}: {ca.plain}, {cb.plain} -> {ch.plain}",
                        )
                    )

    if len(faults) > 1:
        faults.sort(key=lambda f: (f.line, f.column, f.fault_type))
    return faults
