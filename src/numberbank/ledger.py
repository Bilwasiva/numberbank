"""Definition 1: Cryptographic Measurement Ledger L.

Implements the strictly typed 6-tuple measurement record:
    e_m = <k_m, v_m, tau_m, c_m, sigma_m, eta_m>

with mandatory provenance enforcement (P_valid = {REAL_DATA, SYNTH_GT, SIMULATED}),
Boundary I write-only / SHA-256 tamper-evident integrity digests, optional LLM
API isolation verification, and dual JSON + SQLite persistence.
"""

from __future__ import annotations

import hashlib
import importlib.metadata
import json
import math
import os
import platform
import sqlite3
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union

LEDGER_SCHEMA_VERSION = "1.0"

LLM_ENV_VAR_PREFIXES: Tuple[str, ...] = (
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "COHERE_API_KEY",
    "MISTRAL_API_KEY",
    "TOGETHER_API_KEY",
    "GROQ_API_KEY",
    "DEEPSEEK_API_KEY",
    "HUGGINGFACE_HUB_TOKEN",
    "HF_TOKEN",
)


class ProvenanceViolationError(ValueError):
    """Raised immediately when an invalid provenance class is passed to record()."""


class LedgerIntegrityError(ValueError):
    """Raised when SHA-256 verification detects tampering or corruption in a ledger."""


class DuplicateKeyError(KeyError):
    """Raised in write-once mode when attempting to overwrite an existing ledger key."""


class EnvironmentIsolationError(RuntimeError):
    """Raised when LLM API credentials are detected in a strict measurement run."""


class Provenance(str, Enum):
    """Permitted measurement provenance classes (Definition 1, P_valid)."""

    REAL_DATA = "REAL_DATA"
    SYNTH_GT = "SYNTH_GT"
    SIMULATED = "SIMULATED"

    @classmethod
    def parse(cls, value: Union[str, "Provenance"]) -> "Provenance":
        if isinstance(value, cls):
            return value
        if isinstance(value, str):
            try:
                return cls(value.strip())
            except ValueError:
                pass
        allowed = ", ".join(p.value for p in cls)
        raise ProvenanceViolationError(
            f"Invalid provenance class {value!r}. Permitted classes are: {{{allowed}}}."
        )


class DType(str, Enum):
    """Permitted primitive scalar data types (Definition 1, tau_m)."""

    INT = "int"
    FLOAT = "float"
    PCT = "pct"
    BOOL = "bool"
    STR = "str"

    @classmethod
    def parse(cls, value: Union[str, "DType"]) -> "DType":
        if isinstance(value, cls):
            return value
        if isinstance(value, str):
            try:
                return cls(value.strip().lower())
            except ValueError:
                pass
        allowed = ", ".join(t.value for t in cls)
        raise ValueError(f"Invalid dtype {value!r}. Permitted dtypes are: {{{allowed}}}.")


ScalarValue = Union[int, float, bool, str]


def _canonical_json(payload: Any) -> str:
    """Serialize deterministically for cryptographic SHA-256 hashing."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _compute_entry_hash(
    key: str,
    value: ScalarValue,
    dtype: str,
    provenance: str,
    ci_half_width: Optional[float],
    metadata: Dict[str, Any],
) -> str:
    body = {
        "key": key,
        "value": value,
        "dtype": dtype,
        "provenance": provenance,
        "ci_half_width": ci_half_width,
        "metadata": metadata,
    }
    return hashlib.sha256(_canonical_json(body).encode("utf-8")).hexdigest()


def _compute_ledger_digest(entries: Dict[str, "LedgerEntry"]) -> str:
    pairs = [[k, entries[k].entry_hash] for k in sorted(entries.keys())]
    return hashlib.sha256(_canonical_json(pairs).encode("utf-8")).hexdigest()


def detect_llm_env_vars(env: Optional[Dict[str, str]] = None) -> List[str]:
    """Return any configured LLM text-generation API environment variables."""
    source = env if env is not None else os.environ
    found: List[str] = []
    for name in LLM_ENV_VAR_PREFIXES:
        if source.get(name):
            found.append(name)
    return found


_STATIC_RUNTIME_CACHE: Optional[Tuple[str, str, Dict[str, str]]] = None


def _get_static_runtime_info() -> Tuple[str, str, Dict[str, str]]:
    global _STATIC_RUNTIME_CACHE
    if _STATIC_RUNTIME_CACHE is None:
        libraries: Dict[str, str] = {}
        for pkg in ("numpy", "scipy", "scikit-learn", "torch"):
            try:
                libraries[pkg] = importlib.metadata.version(pkg)
            except importlib.metadata.PackageNotFoundError:
                pass
        _STATIC_RUNTIME_CACHE = (
            platform.python_version(),
            platform.platform(),
            libraries,
        )
    return _STATIC_RUNTIME_CACHE


def capture_runtime_metadata(
    *,
    started_monotonic: Optional[float] = None,
    description: str = "",
    n_seeds: Optional[int] = None,
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Capture runtime telemetry record eta_m (platform, libraries, wall-clock)."""
    py_ver, plat_str, libraries = _get_static_runtime_info()

    wall_clock_sec = (
        round(max(0.0, time.monotonic() - started_monotonic), 6)
        if started_monotonic is not None
        else 0.0
    )
    meta: Dict[str, Any] = {
        "python": py_ver,
        "platform": plat_str,
        "libraries": dict(libraries),
        "wall_clock_sec": wall_clock_sec,
        "recorded_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "llm_env_isolated": len(detect_llm_env_vars()) == 0,
    }
    if description:
        meta["description"] = description
    if n_seeds is not None:
        meta["n_seeds"] = int(n_seeds)
    if extra:
        for k, v in extra.items():
            meta[k] = v
    return meta


@dataclass(frozen=True)
class LedgerEntry:
    """Strictly typed 6-tuple e_m = <k_m, v_m, tau_m, c_m, sigma_m, eta_m>."""

    key: str
    value: ScalarValue
    dtype: DType
    provenance: Provenance
    ci_half_width: Optional[float] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    entry_hash: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.key, str) or not self.key.strip():
            raise ValueError("Ledger key k_m must be a non-empty string.")
        if self.ci_half_width is not None:
            if isinstance(self.ci_half_width, bool) or not isinstance(
                self.ci_half_width, (int, float)
            ):
                raise TypeError("ci_half_width sigma_m must be a non-negative real number or None.")
            if math.isnan(self.ci_half_width) or math.isinf(self.ci_half_width) or self.ci_half_width < 0:
                raise ValueError("ci_half_width sigma_m must be finite and >= 0.")
        expected_hash = self.expected_hash()
        if not self.entry_hash:
            object.__setattr__(self, "entry_hash", expected_hash)

    def expected_hash(self) -> str:
        return _compute_entry_hash(
            key=self.key,
            value=self.value,
            dtype=self.dtype.value,
            provenance=self.provenance.value,
            ci_half_width=self.ci_half_width,
            metadata=self.metadata,
        )

    def is_hash_valid(self) -> bool:
        return self.entry_hash == self.expected_hash()

    @property
    def is_numeric(self) -> bool:
        return self.dtype in (DType.INT, DType.FLOAT, DType.PCT)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "key": self.key,
            "value": self.value,
            "dtype": self.dtype.value,
            "provenance": self.provenance.value,
            "ci_half_width": self.ci_half_width,
            "metadata": self.metadata,
            "entry_hash": self.entry_hash,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "LedgerEntry":
        dtype = DType.parse(data["dtype"])
        provenance = Provenance.parse(data["provenance"])
        value = _validate_value_for_dtype(data["value"], dtype)
        ci = data.get("ci_half_width")
        if ci is not None:
            ci = float(ci)
        return cls(
            key=str(data["key"]),
            value=value,
            dtype=dtype,
            provenance=provenance,
            ci_half_width=ci,
            metadata=dict(data.get("metadata") or {}),
            entry_hash=str(data.get("entry_hash", "")),
        )


def _infer_dtype(value: ScalarValue) -> DType:
    # Check bool BEFORE int because bool subclasses int in Python.
    if isinstance(value, bool):
        return DType.BOOL
    if isinstance(value, int):
        return DType.INT
    if isinstance(value, float):
        return DType.FLOAT
    if isinstance(value, str):
        return DType.STR
    raise TypeError(f"Unsupported scalar type {type(value).__name__} for ledger value.")


def _validate_value_for_dtype(value: Any, dtype: DType) -> ScalarValue:
    if dtype == DType.BOOL:
        if not isinstance(value, bool):
            raise TypeError(f"Expected bool for dtype='bool', got {type(value).__name__}.")
        return value
    if dtype == DType.INT:
        if isinstance(value, bool) or not isinstance(value, int):
            raise TypeError(f"Expected int for dtype='int', got {type(value).__name__}.")
        return int(value)
    if dtype in (DType.FLOAT, DType.PCT):
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise TypeError(
                f"Expected finite number for dtype={dtype.value!r}, got {type(value).__name__}."
            )
        fval = float(value)
        if math.isnan(fval) or math.isinf(fval):
            raise ValueError(f"Non-finite value {value!r} cannot be recorded in ledger.")
        return fval
    if dtype == DType.STR:
        if not isinstance(value, str):
            raise TypeError(f"Expected str for dtype='str', got {type(value).__name__}.")
        return value
    raise ValueError(f"Unknown dtype {dtype!r}.")


@dataclass(frozen=True)
class IntegrityReport:
    """Result of cryptographic verification on a loaded measurement ledger."""

    valid: bool
    entry_count: int
    ledger_sha256: str
    recorded_sha256: Optional[str]
    tampered_keys: Tuple[str, ...] = ()
    invalid_provenance_keys: Tuple[str, ...] = ()
    derived_discrepancies: Tuple[str, ...] = ()
    message: str = ""


class Ledger:
    """Write-only Cryptographic Measurement Ledger (Definition 1).

    Example:
        >>> ledger = Ledger()
        >>> ledger.record("metrics/accuracy", 0.8084, provenance="REAL_DATA", dtype="float", ci_half_width=0.0042)
        >>> ledger.save("ledger.json")
    """

    def __init__(
        self,
        *,
        strict_write_once: bool = True,
        forbid_llm_env: bool = False,
        name: str = "experiment_ledger",
    ) -> None:
        self.name = name
        self.strict_write_once = strict_write_once
        self.forbid_llm_env = forbid_llm_env
        self._started_monotonic = time.monotonic()
        self._created_at_utc = datetime.now(timezone.utc).isoformat(timespec="seconds")
        self._entries: Dict[str, LedgerEntry] = {}
        self._recorded_digest: Optional[str] = None
        if self.forbid_llm_env:
            self.assert_llm_isolated()

    def assert_llm_isolated(self) -> None:
        """Boundary I defense: assert no LLM text-generation API keys exist in env."""
        present = detect_llm_env_vars()
        if present:
            raise EnvironmentIsolationError(
                f"Measurement environment is not isolated from LLM APIs; detected: {', '.join(present)}."
            )

    def record(
        self,
        key: str,
        value: ScalarValue,
        provenance: Union[str, Provenance],
        *,
        dtype: Optional[Union[str, DType]] = None,
        ci_half_width: Optional[float] = None,
        description: str = "",
        n_seeds: Optional[int] = None,
        extra_meta: Optional[Dict[str, Any]] = None,
        allow_overwrite: bool = False,
    ) -> LedgerEntry:
        """Record a strictly typed measurement with mandatory provenance tagging."""
        if self.forbid_llm_env:
            self.assert_llm_isolated()

        prov = Provenance.parse(provenance)
        parsed_dtype = DType.parse(dtype) if dtype is not None else _infer_dtype(value)
        validated_val = _validate_value_for_dtype(value, parsed_dtype)

        if key in self._entries and self.strict_write_once and not allow_overwrite:
            raise DuplicateKeyError(
                f"Key {key!r} already exists in write-once ledger. "
                "Use a distinct hierarchical namespace key or pass allow_overwrite=True."
            )

        meta = capture_runtime_metadata(
            started_monotonic=self._started_monotonic,
            description=description,
            n_seeds=n_seeds,
            extra=extra_meta,
        )
        entry = LedgerEntry(
            key=key,
            value=validated_val,
            dtype=parsed_dtype,
            provenance=prov,
            ci_half_width=float(ci_half_width) if ci_half_width is not None else None,
            metadata=meta,
        )
        self._entries[key] = entry
        self._cached_digest = None
        self._recorded_digest = None
        return entry

    def record_repeated(
        self,
        key: str,
        values: Sequence[Union[int, float]],
        provenance: Union[str, Provenance],
        *,
        dtype: Union[str, DType] = DType.FLOAT,
        description: str = "",
        extra_meta: Optional[Dict[str, Any]] = None,
        allow_overwrite: bool = False,
    ) -> LedgerEntry:
        """Record the mean and exact 95% CI half-width over n_seeds repetitions."""
        if not values:
            raise ValueError("values must contain at least one numeric observation.")
        from numberbank.stats import seed_ci_half_width

        floats = [float(v) for v in values]
        mean_val = sum(floats) / len(floats)
        hw = seed_ci_half_width(floats)
        return self.record(
            key=key,
            value=mean_val,
            provenance=provenance,
            dtype=dtype,
            ci_half_width=hw,
            description=description,
            n_seeds=len(floats),
            extra_meta=extra_meta,
            allow_overwrite=allow_overwrite,
        )

    def record_predicate(
        self,
        key: str,
        holds: bool,
        provenance: Union[str, Provenance] = Provenance.REAL_DATA,
        *,
        description: str = "",
        allow_overwrite: bool = False,
    ) -> LedgerEntry:
        """Record a pre-registered boolean verdict predicate."""
        return self.record(
            key=key,
            value=bool(holds),
            provenance=provenance,
            dtype=DType.BOOL,
            description=description,
            allow_overwrite=allow_overwrite,
        )

    def record_runtime(self, key: str = "ledger/runtime_sec") -> LedgerEntry:
        """Record elapsed harness wall-clock time under SIMULATED provenance."""
        elapsed = round(max(0.0, time.monotonic() - self._started_monotonic), 3)
        return self.record(
            key=key,
            value=elapsed,
            provenance=Provenance.SIMULATED,
            dtype=DType.FLOAT,
            description="wall-clock seconds for this experiment, timed by numberbank.Ledger",
            allow_overwrite=True,
        )

    def define_derived(
        self,
        key: str,
        formula: str,
        *,
        dtype: Union[str, DType] = DType.FLOAT,
        description: str = "",
        provenance: Optional[Union[str, Provenance]] = None,
        allow_overwrite: bool = False,
    ) -> LedgerEntry:
        """Deterministically evaluate and record an algebraic formula over existing keys.

        Closes Section 6.2 ("Derived In-Prose Arithmetic"): every ratio, speedup,
        sum, or uplift becomes a cryptographically verified, auditable ledger key.
        """
        from numberbank.expressions import evaluate_derived_expression

        ev = evaluate_derived_expression(formula, self)
        parsed_dt = DType.parse(dtype)
        val: ScalarValue = int(ev.value) if parsed_dt == DType.INT else float(ev.value)
        prov = Provenance.parse(provenance) if provenance is not None else ev.provenance
        return self.record(
            key,
            val,
            prov,
            dtype=parsed_dt,
            description=description or f"Derived: {ev.formula}",
            extra_meta={
                "derived_formula": ev.formula,
                "depends_on": list(ev.depends_on),
            },
            allow_overwrite=allow_overwrite,
        )

    def hash_chain(self) -> str:
        """Return ordered SHA-256 hash chain across all entries."""
        from numberbank.security import compute_ledger_hash_chain

        return compute_ledger_hash_chain([(k, e.entry_hash) for k, e in self._entries.items()])

    def merkle_root(self) -> str:
        """Return RFC-6962 domain-separated SHA-256 Merkle root over all entries."""
        from numberbank.merkle import LedgerMerkleTree

        return LedgerMerkleTree.from_ledger(self).root

    def create_merkle_receipt(
        self,
        keys: Optional[Iterable[str]] = None,
        *,
        output_path: Optional[Union[str, Path]] = None,
    ):
        """Create a selective-disclosure Merkle inclusion proof receipt for `keys`."""
        from numberbank.merkle import LedgerMerkleTree

        return LedgerMerkleTree.from_ledger(self).create_receipt(keys, output_path=output_path)

    def __contains__(self, key: str) -> bool:
        return key in self._entries

    def __getitem__(self, key: str) -> LedgerEntry:
        return self._entries[key]

    def __len__(self) -> int:
        return len(self._entries)

    def __iter__(self) -> Iterable[LedgerEntry]:
        for k in sorted(self._entries.keys()):
            yield self._entries[k]

    def keys(self) -> List[str]:
        return sorted(self._entries.keys())

    def entries(self) -> List[LedgerEntry]:
        return [self._entries[k] for k in sorted(self._entries.keys())]

    def numeric_entries(self) -> List[LedgerEntry]:
        return [e for e in self.entries() if e.is_numeric]

    def provenance_counts(self) -> Dict[str, int]:
        counts = {p.value: 0 for p in Provenance}
        for e in self._entries.values():
            counts[e.provenance.value] += 1
        return counts

    def digest(self) -> str:
        """Return canonical SHA-256 root digest of all entries in this ledger."""
        cached = self.__dict__.get("_cached_digest")
        if cached is not None and self.__dict__.get("_cached_digest_len") == len(self._entries):
            return cached
        val = _compute_ledger_digest(self._entries)
        self._cached_digest = val
        self._cached_digest_len = len(self._entries)
        return val

    def verify_integrity(self) -> IntegrityReport:
        """Verify entry-level SHA-256 hashes, derived formula consistency, and root digest."""
        from numberbank.expressions import verify_derived_entries

        tampered: List[str] = []
        for k, entry in sorted(self._entries.items()):
            if not entry.is_hash_valid():
                tampered.append(k)
        derived_errors = verify_derived_entries(self)
        computed = _compute_ledger_digest(self._entries)
        self._cached_digest = computed
        self._cached_digest_len = len(self._entries)
        digest_mismatch = (
            self._recorded_digest is not None and self._recorded_digest != computed
        )
        valid = len(tampered) == 0 and not digest_mismatch and len(derived_errors) == 0
        if valid:
            msg = f"Ledger integrity verified ({len(self._entries)} entries, sha256={computed[:12]}...)."
        else:
            parts: List[str] = []
            if tampered:
                parts.append(f"tampered entry hash(es): {', '.join(tampered)}")
            if digest_mismatch:
                parts.append(
                    f"root digest mismatch (recorded={self._recorded_digest[:12]}..., computed={computed[:12]}...)"
                )
            if derived_errors:
                parts.append(f"derived formula mismatch(es): {'; '.join(derived_errors)}")
            msg = "Ledger integrity verification FAILED: " + "; ".join(parts)
        return IntegrityReport(
            valid=valid,
            entry_count=len(self._entries),
            ledger_sha256=computed,
            recorded_sha256=self._recorded_digest,
            tampered_keys=tuple(tampered),
            derived_discrepancies=tuple(derived_errors),
            message=msg,
        )

    def to_dict(self) -> Dict[str, Any]:
        digest = self.digest()
        return {
            "schema_version": LEDGER_SCHEMA_VERSION,
            "name": self.name,
            "created_at_utc": self._created_at_utc,
            "ledger_sha256": digest,
            "provenance_counts": self.provenance_counts(),
            "entries": {k: self._entries[k].to_dict() for k in sorted(self._entries.keys())},
        }

    def save(
        self,
        path: Union[str, Path],
        *,
        sqlite_path: Optional[Union[str, Path]] = None,
    ) -> Path:
        """Persist ledger to JSON (and/or SQLite if path ends with .db/.sqlite or sqlite_path given)."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.suffix.lower() in (".db", ".sqlite", ".sqlite3"):
            self._save_sqlite(target)
            return target
        payload = self.to_dict()
        self._recorded_digest = payload["ledger_sha256"]
        target.write_text(json.dumps(payload, indent=2, sort_keys=False) + "\n", encoding="utf-8")
        if sqlite_path is not None:
            self._save_sqlite(Path(sqlite_path))
        return target

    def _save_sqlite(self, db_path: Path) -> None:
        db_path.parent.mkdir(parents=True, exist_ok=True)
        if db_path.exists():
            db_path.unlink()
        conn = sqlite3.connect(str(db_path))
        try:
            with conn:
                conn.execute(
                    """
                    CREATE TABLE ledger_meta (
                        meta_key TEXT PRIMARY KEY,
                        meta_value TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE ledger_entries (
                        key TEXT PRIMARY KEY,
                        value_json TEXT NOT NULL,
                        dtype TEXT NOT NULL,
                        provenance TEXT NOT NULL,
                        ci_half_width REAL,
                        metadata_json TEXT NOT NULL,
                        entry_hash TEXT NOT NULL
                    )
                    """
                )
                digest = self.digest()
                self._recorded_digest = digest
                conn.executemany(
                    "INSERT INTO ledger_meta (meta_key, meta_value) VALUES (?, ?)",
                    [
                        ("schema_version", LEDGER_SCHEMA_VERSION),
                        ("name", self.name),
                        ("created_at_utc", self._created_at_utc),
                        ("ledger_sha256", digest),
                    ],
                )
                for entry in self.entries():
                    conn.execute(
                        """
                        INSERT INTO ledger_entries
                        (key, value_json, dtype, provenance, ci_half_width, metadata_json, entry_hash)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            entry.key,
                            json.dumps(entry.value),
                            entry.dtype.value,
                            entry.provenance.value,
                            entry.ci_half_width,
                            _canonical_json(entry.metadata),
                            entry.entry_hash,
                        ),
                    )
        finally:
            conn.close()

    @classmethod
    def load(
        cls,
        path: Union[str, Path],
        *,
        verify: bool = True,
        strict_write_once: bool = True,
    ) -> "Ledger":
        """Load a ledger from JSON or SQLite and optionally verify SHA-256 integrity."""
        source = Path(path)
        if not source.exists():
            raise FileNotFoundError(f"Ledger file not found: {source}")
        if source.suffix.lower() in (".db", ".sqlite", ".sqlite3"):
            ledger = cls._load_sqlite(source, strict_write_once=strict_write_once)
        else:
            raw = json.loads(source.read_text(encoding="utf-8"))
            ledger = cls.from_dict(raw, strict_write_once=strict_write_once)
        if verify:
            report = ledger.verify_integrity()
            if not report.valid:
                raise LedgerIntegrityError(report.message)
        return ledger

    @classmethod
    def from_dict(cls, data: Dict[str, Any], *, strict_write_once: bool = True) -> "Ledger":
        ledger = cls(strict_write_once=strict_write_once, name=str(data.get("name", "experiment_ledger")))
        ledger._created_at_utc = str(data.get("created_at_utc", ledger._created_at_utc))
        raw_entries = data.get("entries", {})
        if isinstance(raw_entries, list):
            for item in raw_entries:
                entry = LedgerEntry.from_dict(item)
                ledger._entries[entry.key] = entry
        elif isinstance(raw_entries, dict):
            for k, item in raw_entries.items():
                merged = dict(item)
                merged.setdefault("key", k)
                entry = LedgerEntry.from_dict(merged)
                ledger._entries[entry.key] = entry
        else:
            raise ValueError("Ledger 'entries' must be a dict or list.")
        ledger._recorded_digest = data.get("ledger_sha256")
        return ledger

    @classmethod
    def _load_sqlite(cls, db_path: Path, *, strict_write_once: bool = True) -> "Ledger":
        conn = sqlite3.connect(str(db_path))
        try:
            meta = dict(conn.execute("SELECT meta_key, meta_value FROM ledger_meta").fetchall())
            ledger = cls(strict_write_once=strict_write_once, name=meta.get("name", "experiment_ledger"))
            ledger._created_at_utc = meta.get("created_at_utc", ledger._created_at_utc)
            ledger._recorded_digest = meta.get("ledger_sha256")
            rows = conn.execute(
                """
                SELECT key, value_json, dtype, provenance, ci_half_width, metadata_json, entry_hash
                FROM ledger_entries
                """
            ).fetchall()
            for key, value_json, dtype, provenance, ci_hw, meta_json, entry_hash in rows:
                entry = LedgerEntry.from_dict(
                    {
                        "key": key,
                        "value": json.loads(value_json),
                        "dtype": dtype,
                        "provenance": provenance,
                        "ci_half_width": ci_hw,
                        "metadata": json.loads(meta_json),
                        "entry_hash": entry_hash,
                    }
                )
                ledger._entries[entry.key] = entry
            return ledger
        finally:
            conn.close()
