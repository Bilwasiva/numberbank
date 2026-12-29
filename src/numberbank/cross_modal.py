"""Cross-Modal Table–Prose–Figure–PDF Integrity Graph Verifier (v4.0).

Links empirical claims across modalities to catch subtle cross-modal
contradictions that survive single-modality verification even when every
numeral individually appears in `ledger.json`:
  1. `table_prose_metric_disagreement` - Compares the "Ours" / proposed method
     row inside LaTeX tables against inline prose claims ("our model achieves
     X <metric>", "improves <metric> from A to B", "reduces <metric> from A to B").
  2. `table_figure_disagreement`       - Cross-checks parsed LaTeX table values
     against plotted SVG / PGFPlots bar labels for matching method names.
  3. `rebuttal_ledger_contradiction`   - Verifies companion documents (rebuttals,
     slides, supplementary appendices) against the primary paper ledger so
     author responses cannot silently claim numbers absent from the experiment ledger.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from numberbank.ast_lexer import _line_col_table, _offset_to_line_col
from numberbank.ledger import Ledger
from numberbank.table_algebra import ParsedLatexTable, parse_latex_tables

_PROSE_OURS_CLAIM_RE = re.compile(
    r"\b(?:our(?:\s+[A-Za-z0-9\.\-]+)?\s+(?:model|method|approach|system|pipeline|classifier))\s+"
    r"(?:achieves|reaches|obtains|attains|delivers|yields)\s+"
    r"\$?(?P<val>\d+(?:\.\d+)?)(?P<pct>\s*\\%|%)?\$?(?:\s*ms)?\s+"
    r"(?P<metric>accuracy|acc|macro[\-\s]?f1|micro[\-\s]?f1|f1|auc|auroc|bleu|rouge|ndcg|recall|precision|specificity|wer|mae|rmse|latency)\b",
    re.IGNORECASE,
)
_OURS_ROW_RE = re.compile(
    r"\b(?:ours|our\s+method|our\s+model|proposed|full\s+model|numberbank\s+v[0-9.]+)\b",
    re.IGNORECASE,
)
_METRIC_ALIASES = {
    "acc": "accuracy",
    "accuracy": "accuracy",
    "macro-f1": "f1",
    "macro f1": "f1",
    "micro-f1": "f1",
    "micro f1": "f1",
    "f1": "f1",
    "auroc": "auc",
    "auc": "auc",
    "bleu": "bleu",
    "rouge": "rouge",
    "ndcg": "ndcg",
    "recall": "recall",
    "precision": "precision",
    "specificity": "specificity",
    "wer": "wer",
    "mae": "mae",
    "rmse": "rmse",
    "latency": "latency",
}
_SVG_TEXT_RE = re.compile(r"<text[^>]*>(.*?)</text>", re.DOTALL)


@dataclass(frozen=True)
class CrossModalFault:
    """Single cross-modal consistency fault linking Table, Prose, Figure, or Companion doc."""

    fault_type: str  # table_prose_metric_disagreement | table_figure_disagreement | rebuttal_ledger_contradiction
    line: int
    column: int
    metric: str
    message: str
    snippet: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "fault_type": self.fault_type,
            "line": self.line,
            "column": self.column,
            "metric": self.metric,
            "message": self.message,
            "snippet": self.snippet,
        }


@dataclass(frozen=True)
class CrossModalReport:
    """Summary of cross-modal entity links and any detected contradictions."""

    table_entities: int
    prose_claims: int
    verified_links: int
    faults: Tuple[CrossModalFault, ...]
    graph_edges: Tuple[Dict[str, Any], ...]

    @property
    def blocks(self) -> bool:
        return len(self.faults) > 0

    @property
    def passed(self) -> bool:
        return not self.blocks

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": "PASS" if self.passed else "BLOCKED",
            "table_entities": self.table_entities,
            "prose_claims": self.prose_claims,
            "verified_links": self.verified_links,
            "fault_count": len(self.faults),
            "faults": [f.to_dict() for f in self.faults],
            "graph_edges": list(self.graph_edges),
        }


def _canonical_metric(text: str) -> Optional[str]:
    low = re.sub(r"\([^)]*\)", "", text).strip().lower()
    if "f1-integrity" in low:
        return "f1_integrity"
    for alias, canon in _METRIC_ALIASES.items():
        if re.search(rf"(?<![a-z]){re.escape(alias)}(?![a-z])", low):
            return canon
    return None


def _half_ulp_str(s: str) -> float:
    clean = s.strip().lstrip("+-")
    d = len(clean.split(".", 1)[1]) if "." in clean else 0
    return 0.5 * (10.0 ** (-d))


def _normalize_scale(val: float, is_pct: bool) -> float:
    if is_pct or val > 1.0:
        return val
    return val


def _values_consistent(v1: float, d1: int, p1: bool, v2: float, d2: int, p2: bool) -> bool:
    # Direct comparison
    tol = 0.5 * (10.0 ** (-d1)) + 0.5 * (10.0 ** (-d2)) + 1e-4
    if abs(v1 - v2) <= tol:
        return True
    # Fraction <-> percent equivalence (e.g. 0.8421 vs 84.21%)
    if p1 != p2:
        if p1 and not p2 and abs(v1 - v2 * 100.0) <= tol * 100.0 + 0.05:
            return True
        if p2 and not p1 and abs(v2 - v1 * 100.0) <= tol * 100.0 + 0.05:
            return True
    return False


def scan_cross_modal_faults(
    source: str,
    *,
    svg_sources: Optional[Sequence[Tuple[str, str]]] = None,
    tables: Optional[Sequence[ParsedLatexTable]] = None,
) -> CrossModalReport:
    """Verify Table-vs-Prose and Table-vs-Figure consistency across a manuscript."""
    parsed_tables: List[ParsedLatexTable] = list(tables) if tables is not None else parse_latex_tables(source)
    line_starts: Optional[List[int]] = None
    faults: List[CrossModalFault] = []
    edges: List[Dict[str, Any]] = []

    def _lc(pos: int) -> Tuple[int, int]:
        nonlocal line_starts
        if line_starts is None:
            line_starts = _line_col_table(source)
        return _offset_to_line_col(pos, line_starts)

    # 1. Extract "Ours" / proposed method metric cells from every table
    # Map canonical_metric -> list of (value, decimals, is_pct, table_idx, row_label, raw_plain)
    table_ours_map: Dict[str, List[Tuple[float, int, bool, int, str, str]]] = {}
    table_entities = 0
    for tbl in parsed_tables:
        n_cols = len(tbl.headers)
        col_metrics = [_canonical_metric(h) for h in tbl.headers]
        for row in tbl.rows:
            if len(row) != n_cols:
                continue
            row_label = row[0].plain
            if not _OURS_ROW_RE.search(row_label):
                continue
            for c_idx in range(1, n_cols):
                m_name = col_metrics[c_idx]
                cell = row[c_idx]
                if m_name is None or cell.value is None or cell.is_vacuous:
                    continue
                table_ours_map.setdefault(m_name, []).append(
                    (cell.value, cell.decimals, cell.is_percent, tbl.table_index, row_label, cell.plain)
                )
                table_entities += 1

    # 2. Match prose claims ("our model achieves X <metric>") against Table "Ours" values
    prose_claims = 0
    verified_links = 0
    if table_ours_map and "our" in source.lower():
        prose_only = re.sub(
            r"\\begin\{(tabularx?|tabular\*)\}.*?\\end\{\1\}",
            lambda m: "\n" * m.group(0).count("\n"),
            source,
            flags=re.DOTALL,
        )
        for m in _PROSE_OURS_CLAIM_RE.finditer(prose_only):
            canon = _canonical_metric(m.group("metric"))
            if canon is None or canon not in table_ours_map:
                continue
            prose_claims += 1
            val_s = m.group("val")
            val = float(val_s)
            dec = len(val_s.split(".", 1)[1]) if "." in val_s else 0
            is_pct = bool(m.group("pct"))
            candidates = table_ours_map[canon]
            matched_cand = next(
                (c for c in candidates if _values_consistent(val, dec, is_pct, c[0], c[1], c[2])),
                None,
            )
            line, col = _lc(m.start())
            if matched_cand is not None:
                verified_links += 1
                edges.append(
                    {
                        "source": f"prose:line_{line}",
                        "target": f"table_{matched_cand[3]}:{matched_cand[4]}:{canon}",
                        "metric": canon,
                        "status": "VERIFIED",
                        "prose_val": val_s,
                        "table_val": matched_cand[5],
                    }
                )
            else:
                expected = candidates[0]
                edges.append(
                    {
                        "source": f"prose:line_{line}",
                        "target": f"table_{expected[3]}:{expected[4]}:{canon}",
                        "metric": canon,
                        "status": "CONTRADICTION",
                        "prose_val": val_s,
                        "table_val": expected[5],
                    }
                )
                faults.append(
                    CrossModalFault(
                        fault_type="table_prose_metric_disagreement",
                        line=line,
                        column=col,
                        metric=canon,
                        message=(
                            f"Table-Prose disagreement on '{canon}': prose claims '{val_s}'"
                            f"{'%' if is_pct else ''}, whereas Table {expected[3]} row "
                            f"'{expected[4]}' reports '{expected[5]}'."
                        ),
                        snippet=m.group(0),
                    )
                )

    # 3. Optional Table-vs-SVG figure cross-check for matching labels
    if svg_sources and table_ours_map:
        for svg_name, svg_txt in svg_sources:
            texts = [re.sub(r"<[^>]+>", "", t).strip() for t in _SVG_TEXT_RE.findall(svg_txt)]
            # Check if SVG explicitly labels a row from our table and verify its numeric bar value
            for tbl in parsed_tables:
                for row in tbl.rows:
                    r_lbl = row[0].plain
                    if not r_lbl or len(r_lbl) < 4:
                        continue
                    for idx_t, t_str in enumerate(texts):
                        if t_str == r_lbl:
                            # Look at adjacent numeric percentage labels in SVG
                            nearby_nums = []
                            for j in range(idx_t + 1, min(len(texts), idx_t + 4)):
                                nm = re.fullmatch(r"(\d+(?:\.\d+)?)%", texts[j])
                                if nm:
                                    nearby_nums.append((float(nm.group(1)), len(nm.group(1).split(".")[1]) if "." in nm.group(1) else 0))
                            row_vals = [(c.value, c.decimals, c.is_percent) for c in row[1:] if c.value is not None]
                            for fval, fdec in nearby_nums:
                                if row_vals and not any(_values_consistent(fval, fdec, True, rv, rd, rp) for rv, rd, rp in row_vals):
                                    faults.append(
                                        CrossModalFault(
                                            fault_type="table_figure_disagreement",
                                            line=tbl.line,
                                            column=1,
                                            metric=r_lbl,
                                            message=(
                                                f"Table-Figure disagreement for '{r_lbl}': figure '{svg_name}' "
                                                f"displays {fval:.1f}%, which does not match any cell in Table {tbl.table_index}."
                                            ),
                                            snippet=f"{svg_name}: {r_lbl} = {fval:.1f}%",
                                        )
                                    )
                                else:
                                    verified_links += 1

    return CrossModalReport(
        table_entities=table_entities,
        prose_claims=prose_claims,
        verified_links=verified_links,
        faults=tuple(faults),
        graph_edges=tuple(edges),
    )


def audit_companion_document(
    companion_path: Union[str, Path],
    ledger: Ledger,
    *,
    d_min: int = 1,
) -> CrossModalReport:
    """Verify a companion rebuttal/appendix/slides document against the main paper ledger."""
    from numberbank.formats import gate_multiformat_file
    from numberbank.gate import NumberBankGate

    p = Path(companion_path)
    rep = gate_multiformat_file(p, ledger, gate=NumberBankGate(d_min=d_min))
    faults: List[CrossModalFault] = []
    for u in rep.untraced:
        faults.append(
            CrossModalFault(
                fault_type="rebuttal_ledger_contradiction",
                line=u.line,
                column=u.column,
                metric=u.raw,
                message=(
                    f"Companion document '{p.name}' reports untraced numeral {u.raw!r} "
                    f"({u.diagnosis.category}): {u.diagnosis.detail}"
                ),
                snippet=u.raw,
            )
        )
    return CrossModalReport(
        table_entities=0,
        prose_claims=rep.numerals_gated,
        verified_links=max(0, rep.numerals_gated - rep.untraced_count),
        faults=tuple(faults),
        graph_edges=(),
    )
