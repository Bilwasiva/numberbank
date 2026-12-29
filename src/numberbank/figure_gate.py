"""Vector Figure & Visual Integrity Gate (PGFPlots / TikZ + SVG + Tufte Lie Factor).

Closes the visual-verification gap highlighted by SciClaimEval (LREC 2026) and
MisVisAgentBench (EMNLP 2026) deterministically with zero external dependencies:
  1. LaTeX PGFPlots (`\\addplot coordinates { ... }`, `\\addplot table { ... }`):
     - Extracts every plotted empirical y-value and verifies it against the Ledger
       via exact IEEE-754 matching (`pgfplots_coordinate_tamper`).
     - Flags deceptive truncated bar-chart baselines (`ybar`/`xbar` with `ymin > 0`
       or `xmin > 0` -> `pgfplots_truncated_axis_lie`).
  2. SVG Vector Figures (`.svg`):
     - Extracts plotted numeric data labels and verifies them against the Ledger
       (`svg_bar_label_tamper`).
     - Pairs rendered `<rect>` bar geometries with their adjacent numeric labels
       and computes Tufte's exact Lie Factor:
           LF(i, j) = (visual_ratio) / (data_ratio) = (g_i / g_j) / (v_i / v_j)
       blocking deceptive geometric distortion (`|LF - 1.0| > lie_factor_tol` ->
       `svg_bar_geometry_lie`) even when all text labels remain truthful!
     - Verifies embedded `Ledger SHA-256:` comments against `ledger.digest()`
       (`svg_stale_ledger_hash`) to catch stale figures from earlier runs.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from numberbank.ast_lexer import _line_col_table, _offset_to_line_col
from numberbank.ledger import Ledger
from numberbank.matcher import LedgerMatcherIndex, parse_numeric_token

_AXIS_ENV_RE = re.compile(
    r"\\begin\{axis\}\s*(?:\[(?P<opts>[^\]]*)\])?(?P<body>.*?)\\end\{axis\}",
    re.DOTALL,
)
_ADDPLOT_COORDS_RE = re.compile(
    r"\\addplot\+?\s*(?:\[[^\]]*\])?\s*coordinates\s*\{(?P<coords>[^}]*)\}",
    re.DOTALL,
)
_COORD_PAIR_RE = re.compile(
    r"\(\s*([^,()]+?)\s*,\s*([+\-]?(?:\d+(?:\.\d+)?|\.\d+)(?:[eE][+\-]?\d+)?)\s*\)"
)
_ADDPLOT_TABLE_RE = re.compile(
    r"\\addplot\+?\s*(?:\[[^\]]*\])?\s*table\s*(?:\[[^\]]*\])?\s*\{(?P<table>[^}]*)\}",
    re.DOTALL,
)
_SVG_NUM_LABEL_RE = re.compile(r"^[+\-]?(?:\d+(?:\.\d+)?|\.\d+)(?:%)?$")
_SVG_LEDGER_COMMENT_RE = re.compile(r"Ledger SHA-256:\s*([0-9a-fA-F]{16,64})")


@dataclass(frozen=True)
class FigureFault:
    """Single visual, coordinate, or Lie-Factor integrity fault detected in a figure."""

    fault_type: str  # pgfplots_coordinate_tamper | pgfplots_truncated_axis_lie | svg_bar_label_tamper | svg_bar_geometry_lie | svg_stale_ledger_hash
    source_path: str
    line: int
    message: str
    observed: str = ""
    expected: str = ""
    lie_factor: Optional[float] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "fault_type": self.fault_type,
            "source_path": self.source_path,
            "line": self.line,
            "message": self.message,
            "observed": self.observed,
            "expected": self.expected,
            "lie_factor": round(self.lie_factor, 4) if self.lie_factor is not None else None,
        }


@dataclass(frozen=True)
class FigureAuditReport:
    """Complete result of auditing PGFPlots and/or SVG figures against a Ledger."""

    source_path: str
    plotted_values_checked: int
    bar_pairs_checked: int
    max_lie_factor_deviation: float
    faults: Tuple[FigureFault, ...]

    @property
    def blocks(self) -> bool:
        return len(self.faults) > 0

    @property
    def passed(self) -> bool:
        return not self.blocks

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source_path": self.source_path,
            "status": "PASS" if self.passed else "BLOCKED",
            "blocks": self.blocks,
            "plotted_values_checked": self.plotted_values_checked,
            "bar_pairs_checked": self.bar_pairs_checked,
            "max_lie_factor_deviation": round(self.max_lie_factor_deviation, 4),
            "fault_count": len(self.faults),
            "faults": [f.to_dict() for f in self.faults],
        }


def audit_pgfplots_in_latex(
    source: str,
    ledger: Ledger,
    *,
    source_path: str = "<memory>.tex",
    d_min: int = 1,
) -> FigureAuditReport:
    """Audit all PGFPlots `axis` / `\\addplot` data series inside a LaTeX manuscript."""
    matcher = LedgerMatcherIndex(ledger.numeric_entries(), d_min=d_min)
    line_starts = _line_col_table(source)
    faults: List[FigureFault] = []
    checked = 0

    for ax in _AXIS_ENV_RE.finditer(source):
        opts = ax.group("opts") or ""
        body = ax.group("body")
        ax_line, _ = _offset_to_line_col(ax.start(), line_starts)

        # Check for truncated bar-chart axis baseline (Tufte Lie Factor violation)
        is_ybar = bool(re.search(r"\bybar\b", opts))
        is_xbar = bool(re.search(r"\bxbar\b", opts))
        if is_ybar:
            m_ymin = re.search(r"\bymin\s*=\s*([+\-]?\d+(?:\.\d+)?)", opts)
            if m_ymin and float(m_ymin.group(1)) > 0.0:
                faults.append(
                    FigureFault(
                        fault_type="pgfplots_truncated_axis_lie",
                        source_path=source_path,
                        line=ax_line,
                        message=(
                            f"Bar chart (`ybar`) truncates y-axis baseline at ymin={m_ymin.group(1)} > 0, "
                            "creating visual Lie-Factor distortion."
                        ),
                        observed=f"ymin={m_ymin.group(1)}",
                        expected="ymin=0",
                    )
                )
        if is_xbar:
            m_xmin = re.search(r"\bxmin\s*=\s*([+\-]?\d+(?:\.\d+)?)", opts)
            if m_xmin and float(m_xmin.group(1)) > 0.0:
                faults.append(
                    FigureFault(
                        fault_type="pgfplots_truncated_axis_lie",
                        source_path=source_path,
                        line=ax_line,
                        message=(
                            f"Horizontal bar chart (`xbar`) truncates x-axis baseline at xmin={m_xmin.group(1)} > 0."
                        ),
                        observed=f"xmin={m_xmin.group(1)}",
                        expected="xmin=0",
                    )
                )

        # Detect whether percentages are plotted on a 0..100 scale
        axis_is_pct = bool(re.search(r"ylabel\s*=\s*\{[^}]*(?:%|\\percent|pct)", opts, re.IGNORECASE))

        # 1. Audit \addplot coordinates { (x, y) ... }
        for plot_m in _ADDPLOT_COORDS_RE.finditer(body):
            coords_str = plot_m.group("coords")
            abs_base = ax.start("body") + plot_m.start("coords")
            for pair in _COORD_PAIR_RE.finditer(coords_str):
                y_raw = pair.group(2).strip()
                checked += 1
                line, _ = _offset_to_line_col(abs_base + pair.start(2), line_starts)
                tok = parse_numeric_token(y_raw)
                matched = matcher.find_match(tok)
                if matched is None and axis_is_pct:
                    matched = matcher.find_match(parse_numeric_token(y_raw + "%"))
                if matched is None:
                    faults.append(
                        FigureFault(
                            fault_type="pgfplots_coordinate_tamper",
                            source_path=source_path,
                            line=line,
                            message=(
                                f"Plotted PGFPlots coordinate ({pair.group(1).strip()}, {y_raw}) "
                                f"has unbacked y-value {y_raw!r} not traceable to ledger."
                            ),
                            observed=y_raw,
                        )
                    )

        # 2. Audit \addplot table { x y \n ... }
        for tbl_m in _ADDPLOT_TABLE_RE.finditer(body):
            tbl_str = tbl_m.group("table")
            abs_base = ax.start("body") + tbl_m.start("table")
            rows = [r.strip() for r in tbl_str.splitlines() if r.strip()]
            for row_idx, row in enumerate(rows):
                cols = row.split()
                if len(cols) < 2:
                    continue
                # Skip header row if non-numeric
                if row_idx == 0 and not re.match(r"^[+\-]?\d", cols[1]):
                    continue
                y_raw = cols[1]
                if not re.match(r"^[+\-]?(?:\d+(?:\.\d+)?|\.\d+)(?:[eE][+\-]?\d+)?$", y_raw):
                    continue
                checked += 1
                line, _ = _offset_to_line_col(abs_base, line_starts)
                tok = parse_numeric_token(y_raw)
                matched = matcher.find_match(tok)
                if matched is None and axis_is_pct:
                    matched = matcher.find_match(parse_numeric_token(y_raw + "%"))
                if matched is None:
                    faults.append(
                        FigureFault(
                            fault_type="pgfplots_coordinate_tamper",
                            source_path=source_path,
                            line=line,
                            message=(
                                f"PGFPlots table row {row!r} plots unbacked value {y_raw!r} "
                                "not traceable to ledger."
                            ),
                            observed=y_raw,
                        )
                    )

    return FigureAuditReport(
        source_path=source_path,
        plotted_values_checked=checked,
        bar_pairs_checked=0,
        max_lie_factor_deviation=0.0,
        faults=tuple(faults),
    )


def _strip_ns(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def audit_svg_figure(
    svg_source: str,
    ledger: Ledger,
    *,
    source_path: str = "<memory>.svg",
    d_min: int = 1,
    lie_factor_tol: float = 0.06,
    check_ledger_hash_comment: bool = True,
) -> FigureAuditReport:
    """Audit an SVG vector chart for unbacked data labels, stale ledger hash, and Tufte Lie-Factor lies."""
    faults: List[FigureFault] = []
    matcher = LedgerMatcherIndex(ledger.numeric_entries(), d_min=d_min)

    # 1. Verify embedded NumberBank ledger hash comment if present
    if check_ledger_hash_comment:
        m_hash = _SVG_LEDGER_COMMENT_RE.search(svg_source)
        if m_hash:
            emb = m_hash.group(1).lower()
            actual = ledger.digest().lower()
            if not actual.startswith(emb):
                faults.append(
                    FigureFault(
                        fault_type="svg_stale_ledger_hash",
                        source_path=source_path,
                        line=1,
                        message=(
                            f"SVG figure embeds stale ledger hash {emb[:16]}... "
                            f"(current ledger digest is {actual[:16]}...)."
                        ),
                        observed=emb[:16],
                        expected=actual[:16],
                    )
                )

    try:
        root = ET.fromstring(svg_source)
    except ET.ParseError as exc:
        faults.append(
            FigureFault(
                fault_type="svg_parse_error",
                source_path=source_path,
                line=1,
                message=f"Malformed SVG XML: {exc}",
            )
        )
        return FigureAuditReport(
            source_path=source_path,
            plotted_values_checked=0,
            bar_pairs_checked=0,
            max_lie_factor_deviation=0.0,
            faults=tuple(faults),
        )

    # Collect <rect> bars and <text> numeric labels with coordinates
    rects: List[Dict[str, float]] = []
    text_labels: List[Dict[str, Any]] = []

    for elem in root.iter():
        tag = _strip_ns(elem.tag)
        if tag == "rect":
            try:
                w = float(elem.attrib.get("width", "0"))
                h = float(elem.attrib.get("height", "0"))
                x = float(elem.attrib.get("x", "0"))
                y = float(elem.attrib.get("y", "0"))
            except ValueError:
                continue
            fill = elem.attrib.get("fill", "").lower()
            # Filter out background canvas, highlight bands, and tiny legend swatches
            if fill in ("#ffffff", "white", "#f0fdfa", "none", ""):
                continue
            if (w == 12.0 and h == 12.0) or (w > 700 and h > 200):
                continue
            rects.append({"x": x, "y": y, "w": w, "h": h, "fill": fill})
        elif tag == "text":
            raw = (elem.text or "").strip()
            if not raw:
                continue
            try:
                x = float(elem.attrib.get("x", "0"))
                y = float(elem.attrib.get("y", "0"))
            except ValueError:
                continue
            anchor = elem.attrib.get("text-anchor", "start")
            text_labels.append({"text": raw, "x": x, "y": y, "anchor": anchor})

    # Identify axis scale ticks (e.g., 0%, 25%, 50%, 75%, 100% aligned on same horizontal baseline
    # with text-anchor="middle") vs actual plotted data labels paired with bars.
    AXIS_TICKS = {"0%", "20%", "25%", "40%", "50%", "60%", "75%", "80%", "100%"}

    # Pair horizontal bars (height in [10, 40], same fill series) with their nearest right-side label
    bar_series: Dict[str, List[Tuple[float, float, str]]] = {}  # fill -> [(visual_len, numeric_val, raw_label)]
    paired_label_indices: set = set()
    checked = 0

    for rect in rects:
        if 10.0 <= rect["h"] <= 44.0:
            # Horizontal bar: look for numeric label on same horizontal row (|y_text - (y + h/2)| <= 10)
            # positioned at or to the right of bar start
            bar_cy = rect["y"] + rect["h"] / 2.0
            best_idx: Optional[int] = None
            best_dist = 1e9
            for idx, lbl in enumerate(text_labels):
                if idx in paired_label_indices:
                    continue
                if lbl["anchor"] == "end":
                    continue
                if not _SVG_NUM_LABEL_RE.match(lbl["text"]):
                    continue
                if abs(lbl["y"] - (bar_cy + 4.0)) <= 10.0 and lbl["x"] >= rect["x"] - 4.0:
                    dist = abs(lbl["x"] - (rect["x"] + rect["w"]))
                    if dist < best_dist:
                        best_dist = dist
                        best_idx = idx
            if best_idx is not None:
                paired_label_indices.add(best_idx)
                lbl_text = text_labels[best_idx]["text"]
                checked += 1
                tok = parse_numeric_token(lbl_text)
                if matcher.find_match(tok) is None:
                    faults.append(
                        FigureFault(
                            fault_type="svg_bar_label_tamper",
                            source_path=source_path,
                            line=1,
                            message=(
                                f"SVG bar label {lbl_text!r} does not match any measurement in ledger "
                                "(exact IEEE-754 verification failed)."
                            ),
                            observed=lbl_text,
                        )
                    )
                val_num = float(lbl_text.rstrip("%"))
                bar_series.setdefault(rect["fill"], []).append((rect["w"], val_num, lbl_text))

    # Also check any unpaired standalone numeric labels that are NOT standard axis ticks
    for idx, lbl in enumerate(text_labels):
        if idx in paired_label_indices:
            continue
        raw = lbl["text"]
        if not _SVG_NUM_LABEL_RE.match(raw):
            continue
        if lbl["anchor"] == "middle" and raw in AXIS_TICKS:
            continue
        # Only audit decimal or percent data annotations (avoid axis integer counts like 1,000)
        if "." in raw or raw.endswith("%"):
            checked += 1
            tok = parse_numeric_token(raw)
            if matcher.find_match(tok) is None:
                faults.append(
                    FigureFault(
                        fault_type="svg_bar_label_tamper",
                        source_path=source_path,
                        line=1,
                        message=f"SVG plotted annotation {raw!r} is not traceable to ledger.",
                        observed=raw,
                    )
                )

    # Check Tufte's Lie Factor across every pair of positive bars in each fill series!
    # Under honest linear zero-baseline scaling: visual_len / data_val must be constant across bars!
    bar_pairs_checked = 0
    max_lf_dev = 0.0
    for fill, items in bar_series.items():
        positive = [(w, v, raw) for w, v, raw in items if v > 0.0 and w > 0.0]
        if len(positive) < 2:
            continue
        # Check pairwise Lie Factor relative to the largest-value reference bar in this series
        ref_w, ref_v, ref_raw = max(positive, key=lambda t: t[1])
        for w, v, raw in positive:
            if w == ref_w and v == ref_v:
                continue
            bar_pairs_checked += 1
            visual_ratio = w / ref_w
            data_ratio = v / ref_v
            lf = visual_ratio / data_ratio
            dev = abs(lf - 1.0)
            if dev > max_lf_dev:
                max_lf_dev = dev
            if dev > lie_factor_tol:
                expected_w = ref_w * data_ratio
                faults.append(
                    FigureFault(
                        fault_type="svg_bar_geometry_lie",
                        source_path=source_path,
                        line=1,
                        message=(
                            f"Visual Lie-Factor violation (LF={lf:.3f}, tolerance 1.00±{lie_factor_tol:.2f}): "
                            f"bar labeled {raw!r} has width {w:.1f}px vs expected {expected_w:.1f}px "
                            f"relative to reference bar {ref_raw!r} ({ref_w:.1f}px)."
                        ),
                        observed=f"width={w:.1f}px (LF={lf:.3f})",
                        expected=f"width={expected_w:.1f}px (LF=1.000)",
                        lie_factor=lf,
                    )
                )

    return FigureAuditReport(
        source_path=source_path,
        plotted_values_checked=checked,
        bar_pairs_checked=bar_pairs_checked,
        max_lie_factor_deviation=max_lf_dev,
        faults=tuple(faults),
    )


def audit_svg_file(
    svg_path: Union[str, Path],
    ledger: Ledger,
    *,
    d_min: int = 1,
    lie_factor_tol: float = 0.06,
) -> FigureAuditReport:
    p = Path(svg_path)
    return audit_svg_figure(
        p.read_text(encoding="utf-8"),
        ledger,
        source_path=str(p),
        d_min=d_min,
        lie_factor_tol=lie_factor_tol,
    )
