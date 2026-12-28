"""Publication-Ready LaTeX Table & Appendix A Provenance Audit Table Generators.

Deterministically synthesizes:
  1. `generate_booktabs_table`: Groups hierarchical ledger keys (`prefix/row/col`)
     into a publication-ready `booktabs` LaTeX table with automatic best-in-column
     bolding, IEEE-754 rounding, optional `\\pm` 95% CIs, and `\\nb{...}` bindings.
  2. `generate_provenance_table`: Emits the exact Appendix A provenance audit
     table from arXiv:2612.08443v1 listing every ledger key, exact value,
     provenance class, measurement description, and SHA-256 prefix.
"""

from __future__ import annotations

from collections import OrderedDict
from decimal import Decimal
from typing import Dict, List, Optional, Tuple

from numberbank.compiler import format_entry_value
from numberbank.ledger import DType, Ledger, LedgerEntry

LOWER_IS_BETTER_TOKENS = (
    "loss",
    "error",
    "err",
    "latency",
    "time",
    "runtime",
    "perplexity",
    "ppl",
    "rmse",
    "mae",
    "mse",
    "false_alarm",
    "untraced",
    "missed",
    "fpr",
    "wer",
    "cer",
)


def _escape_latex(text: str) -> str:
    return (
        text.replace("\\", r"\textbackslash{}")
        .replace("_", r"\_")
        .replace("%", r"\%")
        .replace("&", r"\&")
        .replace("#", r"\#")
    )


def _pretty_label(token: str) -> str:
    return _escape_latex(token.replace("_", " ").replace("-", " ").title())


def _is_higher_better(col_name: str, overrides: Optional[Dict[str, bool]] = None) -> bool:
    if overrides and col_name in overrides:
        return overrides[col_name]
    low = col_name.lower()
    return not any(tok in low for tok in LOWER_IS_BETTER_TOKENS)


def generate_booktabs_table(
    ledger: Ledger,
    *,
    prefix: str = "",
    caption: str = "Ledger-verified benchmark results.",
    label: str = "tab:results",
    decimals: int = 2,
    pct_decimals: int = 2,
    bold_best: bool = True,
    include_ci: bool = False,
    use_macros: bool = False,
    higher_is_better: Optional[Dict[str, bool]] = None,
) -> str:
    """Generate a `booktabs` LaTeX table from hierarchical `<prefix><row>/<col>` keys."""
    norm_prefix = prefix.strip("/")
    prefix_slash = f"{norm_prefix}/" if norm_prefix else ""

    grid: "OrderedDict[str, Dict[str, LedgerEntry]]" = OrderedDict()
    columns: List[str] = []

    for entry in ledger.entries():
        if not entry.is_numeric:
            continue
        key = entry.key
        if prefix_slash:
            if not key.startswith(prefix_slash):
                continue
            rel = key[len(prefix_slash) :]
        else:
            rel = key
        if "/" not in rel:
            continue
        row_name, col_name = rel.rsplit("/", 1)
        if row_name not in grid:
            grid[row_name] = {}
        grid[row_name][col_name] = entry
        if col_name not in columns:
            columns.append(col_name)

    if not grid or not columns:
        raise ValueError(
            f"No hierarchical '<row>/<col>' numeric ledger keys found for prefix {prefix!r}."
        )

    # Identify best numeric value per column
    best_per_col: Dict[str, Decimal] = {}
    if bold_best:
        for col in columns:
            vals: List[Decimal] = []
            for row_cells in grid.values():
                if col in row_cells:
                    vals.append(Decimal(str(row_cells[col].value)))
            if len(vals) >= 2:
                higher = _is_higher_better(col, higher_is_better)
                best_per_col[col] = max(vals) if higher else min(vals)

    col_spec = "l" + "c" * len(columns)
    header_cells = ["Method"] + [_pretty_label(c) for c in columns]

    lines = [
        r"\begin{table}[htbp]",
        r"\centering",
        f"\\caption{{{caption}}}\\label{{{label}}}",
        f"\\begin{{tabular}}{{{col_spec}}}",
        r"\toprule",
        " & ".join(header_cells) + r" \\",
        r"\midrule",
    ]

    for row_name, row_cells in grid.items():
        rendered_row = [_pretty_label(row_name)]
        for col in columns:
            entry = row_cells.get(col)
            if entry is None:
                rendered_row.append("---")
                continue

            if use_macros:
                if entry.dtype == DType.INT:
                    cell = f"\\nb{{{entry.key}}}"
                elif include_ci and entry.ci_half_width is not None:
                    d = pct_decimals if entry.dtype == DType.PCT else decimals
                    cell = f"$\\nbci[{d}]{{{entry.key}}}$"
                elif entry.dtype == DType.PCT:
                    cell = f"\\nbpct[{pct_decimals}]{{{entry.key}}}"
                else:
                    cell = f"\\nb[{decimals}]{{{entry.key}}}"
            else:
                if include_ci and entry.ci_half_width is not None and entry.dtype != DType.INT:
                    d = pct_decimals if entry.dtype == DType.PCT else decimals
                    cell = (
                        "$"
                        + format_entry_value(
                            entry,
                            macro="nbci",
                            fmt=f"pct:{d}" if entry.dtype == DType.PCT else str(d),
                        )
                        + "$"
                    )
                elif entry.dtype == DType.PCT:
                    cell = format_entry_value(entry, macro="nbpct", fmt=f"pct:{pct_decimals}")
                elif entry.dtype == DType.FLOAT:
                    cell = format_entry_value(entry, macro="nb", fmt=str(decimals))
                else:
                    cell = format_entry_value(entry, macro="nb")

            if bold_best and col in best_per_col and Decimal(str(entry.value)) == best_per_col[col]:
                if cell.startswith("$") and cell.endswith("$"):
                    cell = f"$\\mathbf{{{cell[1:-1]}}}$"
                else:
                    cell = f"\\textbf{{{cell}}}"
            rendered_row.append(cell)
        lines.append(" & ".join(rendered_row) + r" \\")

    lines.extend(
        [
            r"\bottomrule",
            r"\end{tabular}",
            r"\end{table}",
            "",
        ]
    )
    return "\n".join(lines)


def generate_provenance_table(
    ledger: Ledger,
    *,
    caption: str = "Provenance of every reported number (auto-generated from cryptographic ledger).",
    label: str = "tab:provenance",
    include_hash: bool = True,
    decimals: int = 4,
) -> str:
    """Emit the exact Appendix A provenance audit LaTeX table (arXiv:2612.08443v1)."""
    counts = ledger.provenance_counts()
    counts_summary = ", ".join(f"{k}: {v}" for k, v in counts.items() if v > 0)

    col_spec = "lllp{5.2cm}l" if include_hash else "lllp{6.2cm}"
    headers = (
        ["Ledger key", "Value", "Class", "How measured", "SHA-256"]
        if include_hash
        else ["Ledger key", "Value", "Class", "How measured"]
    )

    lines = [
        f"% Auto-generated by NumberBank | Ledger SHA-256: {ledger.digest()}",
        f"% Provenance counts: {counts_summary}",
        r"\begin{table}[htbp]",
        r"\centering",
        r"\small",
        f"\\caption{{{caption} Counts: {_escape_latex(counts_summary)}.}}\\label{{{label}}}",
        f"\\begin{{tabular}}{{{col_spec}}}",
        r"\toprule",
        " & ".join(headers) + r" \\",
        r"\midrule",
    ]

    for entry in ledger.entries():
        val_str = format_entry_value(
            entry,
            macro="nb",
            default_decimals=decimals,
            default_pct_decimals=2,
        )
        desc = _escape_latex(str(entry.metadata.get("description", ""))) or "---"
        row = [
            f"\\texttt{{{_escape_latex(entry.key)}}}",
            val_str if entry.dtype != DType.STR else _escape_latex(val_str),
            f"\\texttt{{{_escape_latex(entry.provenance.value)}}}",
            desc,
        ]
        if include_hash:
            row.append(f"\\texttt{{{entry.entry_hash[:10]}}}")
        lines.append(" & ".join(row) + r" \\")

    lines.extend(
        [
            r"\bottomrule",
            r"\end{tabular}",
            r"\end{table}",
            "",
        ]
    )
    return "\n".join(lines)
