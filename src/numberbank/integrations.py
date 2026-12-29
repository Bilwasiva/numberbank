"""Drop-In ML Ecosystem Hooks & Experiment Session Manager (Zero Dependencies).

Provides frictionless one-line integration for real research labs using:
  - `LedgerSession` context manager (auto-runtime, auto-save, Overleaf macros, Boundary I attestation, Merkle root)
  - Weights & Biases (`import_wandb_summary` from `wandb-summary.json`)
  - MLflow (`import_mlflow_run` from MLflow file-store `metrics/` directory)
  - PyTorch Lightning (`import_lightning_csv` from `CSVLogger` `metrics.csv`)
"""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Union

from numberbank.attestation import create_attestation
from numberbank.compiler import NumberBankCompiler
from numberbank.ledger import DType, Ledger, LedgerEntry, Provenance

_WANDB_SKIP_KEYS = {"_runtime", "_step", "_timestamp", "_wandb", "epoch", "global_step"}


class LedgerSession:
    """Zero-boilerplate Python context manager for Boundary I experiment recording.

    Example:
        with LedgerSession("ledger.json", provenance="REAL_DATA", scripts=[__file__]) as nb:
            nb.record("metrics/accuracy", 0.8421)
            nb.derive("derived/gain", "`metrics/accuracy` - 0.75")
    """

    def __init__(
        self,
        ledger_path: Union[str, Path],
        *,
        provenance: Union[str, Provenance] = Provenance.REAL_DATA,
        name: str = "experiment_ledger",
        forbid_llm_env: bool = True,
        sqlite_path: Optional[Union[str, Path]] = None,
        export_macros: Optional[Union[str, Path]] = None,
        attest_out: Optional[Union[str, Path]] = None,
        merkle_receipt_out: Optional[Union[str, Path]] = None,
        scripts: Sequence[Union[str, Path]] = (),
        datasets: Sequence[Union[str, Path]] = (),
        command: str = "",
        record_runtime: bool = True,
    ) -> None:
        self.ledger_path = Path(ledger_path)
        self.default_provenance = Provenance.parse(provenance)
        self.sqlite_path = Path(sqlite_path) if sqlite_path else None
        self.export_macros = Path(export_macros) if export_macros else None
        self.attest_out = Path(attest_out) if attest_out else None
        self.merkle_receipt_out = Path(merkle_receipt_out) if merkle_receipt_out else None
        self.scripts = list(scripts)
        self.datasets = list(datasets)
        self.command = command
        self.record_runtime_flag = record_runtime
        self.ledger = Ledger(name=name, forbid_llm_env=forbid_llm_env)

    def __enter__(self) -> "LedgerSession":
        return self

    def record(
        self,
        key: str,
        value: Any,
        provenance: Optional[Union[str, Provenance]] = None,
        **kwargs: Any,
    ) -> LedgerEntry:
        return self.ledger.record(
            key,
            value,
            provenance or self.default_provenance,
            **kwargs,
        )

    def record_repeated(
        self,
        key: str,
        values: Sequence[Union[int, float]],
        provenance: Optional[Union[str, Provenance]] = None,
        **kwargs: Any,
    ) -> LedgerEntry:
        return self.ledger.record_repeated(
            key,
            values,
            provenance or self.default_provenance,
            **kwargs,
        )

    def derive(self, key: str, formula: str, **kwargs: Any) -> LedgerEntry:
        return self.ledger.define_derived(key, formula, **kwargs)

    def __exit__(self, exc_type: Any, _exc_val: Any, _exc_tb: Any) -> None:
        if exc_type is not None:
            return
        if self.record_runtime_flag:
            self.ledger.record_runtime()
        self.ledger.save(self.ledger_path, sqlite_path=self.sqlite_path)
        if self.export_macros is not None:
            NumberBankCompiler().export_overleaf_macros(self.ledger, self.export_macros)
        if self.attest_out is not None:
            create_attestation(
                self.ledger_path,
                scripts=self.scripts,
                datasets=self.datasets,
                output_path=self.attest_out,
                command=self.command,
            )
        if self.merkle_receipt_out is not None:
            self.ledger.create_merkle_receipt(output_path=self.merkle_receipt_out)


def import_wandb_summary(
    summary_path: Union[str, Path],
    ledger: Ledger,
    provenance: Union[str, Provenance],
    *,
    prefix: str = "wandb",
    pct_keys: Optional[Iterable[str]] = None,
    allow_overwrite: bool = False,
) -> List[LedgerEntry]:
    """Import scalar metrics from a Weights & Biases `wandb-summary.json` file."""
    p = Path(summary_path)
    data = json.loads(p.read_text(encoding="utf-8"))
    pct_set = set(pct_keys or ())
    recorded: List[LedgerEntry] = []

    def _walk(obj: Any, path_parts: List[str]) -> None:
        if isinstance(obj, dict):
            for k, v in sorted(obj.items()):
                if k in _WANDB_SKIP_KEYS or str(k).startswith("_"):
                    continue
                _walk(v, path_parts + [str(k)])
        elif isinstance(obj, bool):
            key = "/".join(path_parts)
            recorded.append(
                ledger.record(
                    key, obj, provenance, dtype=DType.BOOL,
                    description=f"Imported from W&B {p.name}",
                    allow_overwrite=allow_overwrite,
                )
            )
        elif isinstance(obj, (int, float)):
            key = "/".join(path_parts)
            leaf = path_parts[-1] if path_parts else key
            if isinstance(obj, int):
                dt = DType.INT
            elif leaf in pct_set or key in pct_set:
                dt = DType.PCT
            else:
                dt = DType.FLOAT
            recorded.append(
                ledger.record(
                    key, obj, provenance, dtype=dt,
                    description=f"Imported from W&B {p.name}",
                    allow_overwrite=allow_overwrite,
                )
            )

    _walk(data, [prefix] if prefix else [])
    return recorded


def import_mlflow_run(
    run_dir: Union[str, Path],
    ledger: Ledger,
    provenance: Union[str, Provenance],
    *,
    prefix: str = "mlflow",
    pct_keys: Optional[Iterable[str]] = None,
    allow_overwrite: bool = False,
) -> List[LedgerEntry]:
    """Import final-step metrics from an MLflow file-store run directory (`<run_dir>/metrics/*`)."""
    root = Path(run_dir)
    metrics_dir = root / "metrics" if (root / "metrics").is_dir() else root
    if not metrics_dir.is_dir():
        raise FileNotFoundError(f"MLflow metrics directory not found: {metrics_dir}")
    pct_set = set(pct_keys or ())
    recorded: List[LedgerEntry] = []

    for mfile in sorted(p for p in metrics_dir.iterdir() if p.is_file()):
        lines = [ln.strip() for ln in mfile.read_text(encoding="utf-8").splitlines() if ln.strip()]
        if not lines:
            continue
        # MLflow metric format per line: "<timestamp_ms> <value> <step>"
        best_step = -1
        best_val: Optional[float] = None
        for ln in lines:
            parts = ln.split()
            if len(parts) < 2:
                continue
            val = float(parts[1])
            step = int(parts[2]) if len(parts) >= 3 else best_step + 1
            if step >= best_step:
                best_step = step
                best_val = val
        if best_val is None:
            continue
        key = f"{prefix}/{mfile.name}" if prefix else mfile.name
        dt = DType.PCT if (mfile.name in pct_set or key in pct_set) else DType.FLOAT
        recorded.append(
            ledger.record(
                key,
                best_val,
                provenance,
                dtype=dt,
                description=f"Imported from MLflow metric '{mfile.name}' (step={best_step})",
                allow_overwrite=allow_overwrite,
            )
        )
    return recorded


def import_lightning_csv(
    metrics_csv: Union[str, Path],
    ledger: Ledger,
    provenance: Union[str, Provenance],
    *,
    prefix: str = "lightning",
    pct_keys: Optional[Iterable[str]] = None,
    allow_overwrite: bool = False,
) -> List[LedgerEntry]:
    """Import final logged values from a PyTorch Lightning `CSVLogger` `metrics.csv`."""
    p = Path(metrics_csv)
    pct_set = set(pct_keys or ())
    latest: Dict[str, str] = {}
    with p.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            for col, raw_val in row.items():
                if not col or col in ("epoch", "step"):
                    continue
                if raw_val is not None and raw_val.strip() != "":
                    latest[col] = raw_val.strip()

    recorded: List[LedgerEntry] = []
    for col in sorted(latest.keys()):
        raw = latest[col]
        try:
            fval = float(raw)
        except ValueError:
            continue
        key = f"{prefix}/{col}" if prefix else col
        if "." not in raw and "e" not in raw.lower():
            val: Any = int(fval)
            dt = DType.INT
        else:
            val = fval
            dt = DType.PCT if (col in pct_set or key in pct_set) else DType.FLOAT
        recorded.append(
            ledger.record(
                key,
                val,
                provenance,
                dtype=dt,
                description=f"Imported from Lightning {p.name}",
                allow_overwrite=allow_overwrite,
            )
        )
    return recorded
