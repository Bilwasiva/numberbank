"""Experiment-Tracker & Tabular Data Importers (CSV, TSV, JSON, JSONL, Python dicts).

Zero-dependency bridges from common ML workflows (PyTorch, Hugging Face
`eval_results.json` / `trainer_state.json`, scikit-learn, W&B/MLflow JSON
exports, and multi-seed CSV logs) directly into a cryptographic NumberBank Ledger.
"""

from __future__ import annotations

import csv
import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union

from numberbank.ledger import DType, Ledger, LedgerEntry, Provenance

_KEY_CLEAN_RE = re.compile(r"[^A-Za-z0-9_./\-]+")


def _clean_segment(text: str) -> str:
    cleaned = _KEY_CLEAN_RE.sub("_", text.strip()).strip("_/")
    return cleaned or "item"


def _parse_scalar(raw: str) -> Tuple[Any, DType]:
    s = raw.strip()
    low = s.lower()
    if low in ("true", "false"):
        return (low == "true"), DType.BOOL
    if s.endswith("%"):
        try:
            return float(s[:-1]) / 100.0, DType.PCT
        except ValueError:
            pass
    try:
        if "." not in s and "e" not in low:
            return int(s), DType.INT
    except ValueError:
        pass
    try:
        return float(s), DType.FLOAT
    except ValueError:
        return s, DType.STR


def record_dict(
    ledger: Ledger,
    metrics: Dict[str, Any],
    provenance: Union[str, Provenance],
    *,
    prefix: str = "",
    pct_keys: Iterable[str] = (),
    description: str = "",
    allow_overwrite: bool = False,
) -> List[LedgerEntry]:
    """Recursively flatten a nested metrics dictionary into typed ledger entries."""
    prov = Provenance.parse(provenance)
    pct_set = set(pct_keys)
    recorded: List[LedgerEntry] = []

    def _walk(obj: Any, path_parts: List[str]) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                _walk(v, path_parts + [_clean_segment(str(k))])
            return
        if isinstance(obj, list):
            # If list of numbers, record mean +/- 95% CI half-width automatically!
            if obj and all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in obj):
                key = "/".join(path_parts)
                dtype = DType.PCT if (key in pct_set or path_parts[-1] in pct_set) else DType.FLOAT
                recorded.append(
                    ledger.record_repeated(
                        key,
                        obj,
                        prov,
                        dtype=dtype,
                        description=description or f"Aggregated across {len(obj)} repetitions",
                        allow_overwrite=allow_overwrite,
                    )
                )
            return
        if obj is None:
            return
        key = "/".join(path_parts)
        if isinstance(obj, bool):
            dtype = DType.BOOL
        elif isinstance(obj, int):
            dtype = DType.INT
        elif isinstance(obj, float):
            dtype = DType.PCT if (key in pct_set or path_parts[-1] in pct_set) else DType.FLOAT
        elif isinstance(obj, str):
            dtype = DType.STR
        else:
            return
        recorded.append(
            ledger.record(
                key,
                obj,
                prov,
                dtype=dtype,
                description=description,
                allow_overwrite=allow_overwrite,
            )
        )

    base = [_clean_segment(prefix)] if prefix.strip("/") else []
    _walk(metrics, base)
    return recorded


def import_json_metrics(
    path: Union[str, Path],
    ledger: Ledger,
    provenance: Union[str, Provenance],
    *,
    prefix: str = "",
    pct_keys: Iterable[str] = (),
    aggregate_jsonl: bool = False,
    allow_overwrite: bool = False,
) -> List[LedgerEntry]:
    """Import metrics from a `.json` or `.jsonl` file (HF, PyTorch, W&B, MLflow)."""
    src = Path(path)
    if not src.exists():
        raise FileNotFoundError(f"Metrics file not found: {src}")
    text = src.read_text(encoding="utf-8").strip()
    if not text:
        return []

    if src.suffix.lower() == ".jsonl":
        rows = [json.loads(line) for line in text.splitlines() if line.strip()]
        if not rows:
            return []
        if aggregate_jsonl:
            grouped: Dict[str, List[float]] = defaultdict(list)
            for row in rows:
                if isinstance(row, dict):
                    for k, v in row.items():
                        if isinstance(v, (int, float)) and not isinstance(v, bool):
                            grouped[_clean_segment(str(k))].append(float(v))
            return record_dict(
                ledger,
                dict(grouped),
                provenance,
                prefix=prefix,
                pct_keys=pct_keys,
                description=f"Aggregated from {src.name}",
                allow_overwrite=allow_overwrite,
            )
        # Default: take final JSONL snapshot (e.g., final epoch evaluation row)
        final_row = rows[-1]
        if not isinstance(final_row, dict):
            raise ValueError("JSONL rows must be JSON objects.")
        return record_dict(
            ledger,
            final_row,
            provenance,
            prefix=prefix,
            pct_keys=pct_keys,
            description=f"Imported from final row of {src.name}",
            allow_overwrite=allow_overwrite,
        )

    payload = json.loads(text)
    if isinstance(payload, dict):
        # Support Hugging Face trainer_state.json automatically (`log_history[-1]`)
        if "log_history" in payload and isinstance(payload["log_history"], list) and payload["log_history"]:
            eval_rows = [r for r in payload["log_history"] if isinstance(r, dict) and any(k.startswith("eval_") for k in r)]
            target = eval_rows[-1] if eval_rows else payload["log_history"][-1]
            if isinstance(target, dict):
                return record_dict(
                    ledger,
                    target,
                    provenance,
                    prefix=prefix,
                    pct_keys=pct_keys,
                    description=f"Imported from Hugging Face trainer_state ({src.name})",
                    allow_overwrite=allow_overwrite,
                )
        return record_dict(
            ledger,
            payload,
            provenance,
            prefix=prefix,
            pct_keys=pct_keys,
            description=f"Imported from {src.name}",
            allow_overwrite=allow_overwrite,
        )
    raise ValueError(f"Expected top-level JSON object in {src}, got {type(payload).__name__}.")


def import_csv_metrics(
    path: Union[str, Path],
    ledger: Ledger,
    provenance: Union[str, Provenance],
    *,
    prefix: str = "",
    row_col: Optional[str] = None,
    pct_keys: Iterable[str] = (),
    aggregate_seeds: bool = False,
    allow_overwrite: bool = False,
) -> List[LedgerEntry]:
    """Import metrics from a CSV or TSV file (long `key,value` or wide `model,m1,m2` format).

    When `aggregate_seeds=True` and multiple rows share the same `row_col` value
    (e.g., multiple random seeds per model), computes mean +/- exact 95% CI half-width.
    """
    src = Path(path)
    if not src.exists():
        raise FileNotFoundError(f"CSV/TSV file not found: {src}")
    prov = Provenance.parse(provenance)
    pct_set = set(pct_keys)
    delimiter = "\t" if src.suffix.lower() == ".tsv" else ","

    with src.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh, delimiter=delimiter)
        fieldnames = list(reader.fieldnames or ())
        rows = list(reader)

    if not fieldnames or not rows:
        return []

    norm_prefix = _clean_segment(prefix) if prefix.strip("/") else ""
    recorded: List[LedgerEntry] = []

    # Format A: Long key/value schema (`key,value[,dtype,ci_half_width,description]`)
    lower_fields = {f.lower(): f for f in fieldnames}
    if "key" in lower_fields and "value" in lower_fields and row_col is None:
        k_col = lower_fields["key"]
        v_col = lower_fields["value"]
        d_col = lower_fields.get("dtype")
        ci_col = lower_fields.get("ci_half_width") or lower_fields.get("ci")
        desc_col = lower_fields.get("description")
        for row in rows:
            raw_k = (row.get(k_col) or "").strip()
            raw_v = (row.get(v_col) or "").strip()
            if not raw_k or raw_v == "":
                continue
            val, inferred = _parse_scalar(raw_v)
            dtype = DType.parse(row[d_col]) if (d_col and (row.get(d_col) or "").strip()) else inferred
            if dtype == DType.INT and isinstance(val, float) and val.is_integer():
                val = int(val)
            elif dtype in (DType.FLOAT, DType.PCT) and isinstance(val, int) and not isinstance(val, bool):
                val = float(val)
            ci_val = float(row[ci_col]) if (ci_col and (row.get(ci_col) or "").strip()) else None
            desc = (row.get(desc_col) or "").strip() if desc_col else f"Imported from {src.name}"
            full_key = f"{norm_prefix}/{raw_k}" if norm_prefix else raw_k
            recorded.append(
                ledger.record(
                    full_key,
                    val,
                    prov,
                    dtype=dtype,
                    ci_half_width=ci_val,
                    description=desc,
                    allow_overwrite=allow_overwrite,
                )
            )
        return recorded

    # Format B: Wide table (`model,accuracy,f1,latency` — optionally multi-seed!)
    id_col = row_col or fieldnames[0]
    if id_col not in fieldnames:
        raise ValueError(f"Row identifier column {id_col!r} not found in {fieldnames}.")
    metric_cols = [c for c in fieldnames if c != id_col and c.lower() != "seed"]

    if aggregate_seeds:
        buckets: Dict[Tuple[str, str], List[float]] = defaultdict(list)
        col_is_pct: Dict[str, bool] = {}
        for row in rows:
            row_id = _clean_segment(row.get(id_col) or "row")
            for col in metric_cols:
                raw_v = (row.get(col) or "").strip()
                if not raw_v:
                    continue
                val, dt = _parse_scalar(raw_v)
                if isinstance(val, (int, float)) and not isinstance(val, bool):
                    buckets[(row_id, _clean_segment(col))].append(float(val))
                    if dt == DType.PCT or col in pct_set:
                        col_is_pct[_clean_segment(col)] = True
        for (row_id, col_clean), vals in buckets.items():
            full_key = f"{norm_prefix}/{row_id}/{col_clean}" if norm_prefix else f"{row_id}/{col_clean}"
            dt = DType.PCT if col_is_pct.get(col_clean) else DType.FLOAT
            recorded.append(
                ledger.record_repeated(
                    full_key,
                    vals,
                    prov,
                    dtype=dt,
                    description=f"Mean +/- 95% CI across {len(vals)} seeds from {src.name}",
                    allow_overwrite=allow_overwrite,
                )
            )
        return recorded

    for row_idx, row in enumerate(rows):
        row_id = _clean_segment(row.get(id_col) or f"row_{row_idx}")
        for col in metric_cols:
            raw_v = (row.get(col) or "").strip()
            if raw_v == "":
                continue
            val, dt = _parse_scalar(raw_v)
            col_clean = _clean_segment(col)
            if col in pct_set or col_clean in pct_set:
                dt = DType.PCT
                if isinstance(val, int) and not isinstance(val, bool):
                    val = float(val)
            full_key = f"{norm_prefix}/{row_id}/{col_clean}" if norm_prefix else f"{row_id}/{col_clean}"
            recorded.append(
                ledger.record(
                    full_key,
                    val,
                    prov,
                    dtype=dt,
                    description=f"Imported from {src.name} ({id_col}={row.get(id_col)})",
                    allow_overwrite=allow_overwrite,
                )
            )
    return recorded
