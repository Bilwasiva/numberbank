"""Boundary I Cryptographic Attestation & Ledger Diff Engine.

1. `create_attestation` / `verify_attestation`:
   Closes Boundary I (Section 3.4 of arXiv:2612.08443v1) by cryptographically
   binding the experiment ledger's SHA-256 digest together with SHA-256 digests
   of the experiment scripts, dataset inputs, git commit SHA / clean status,
   and runtime isolation telemetry into a verifiable `attestation.json` bundle.

2. `diff_ledgers`:
   Compares two measurement ledgers (e.g., before vs. after a rebuttal re-run),
   computing exact numeric deltas, relative changes, added/removed keys, and
   producing crisp terminal and Markdown summaries.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from numberbank.ledger import (
    Ledger,
    LedgerEntry,
    _canonical_json,
    capture_runtime_metadata,
)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _capture_git_state(cwd: Path) -> Dict[str, Any]:
    def _run(args: List[str]) -> Optional[str]:
        try:
            proc = subprocess.run(
                args,
                cwd=str(cwd),
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            if proc.returncode == 0:
                return proc.stdout.strip()
        except (OSError, subprocess.SubprocessError):
            pass
        return None

    commit = _run(["git", "rev-parse", "HEAD"])
    if not commit:
        return {"in_git_repo": False}
    branch = _run(["git", "rev-parse", "--abbrev-ref", "HEAD"]) or ""
    status = _run(["git", "status", "--porcelain"])
    return {
        "in_git_repo": True,
        "commit_sha": commit,
        "branch": branch,
        "working_tree_clean": (status == ""),
    }


@dataclass(frozen=True)
class AttestationVerification:
    """Result of verifying a Boundary I cryptographic attestation bundle."""

    valid: bool
    attestation_sha256: str
    ledger_valid: bool
    mismatched_files: Tuple[str, ...]
    missing_files: Tuple[str, ...]
    message: str


def create_attestation(
    ledger_path: Union[str, Path],
    *,
    scripts: Sequence[Union[str, Path]] = (),
    datasets: Sequence[Union[str, Path]] = (),
    output_path: Optional[Union[str, Path]] = None,
    command: str = "",
) -> Dict[str, Any]:
    """Generate a tamper-evident Boundary I attestation bundle for an experiment run."""
    lp = Path(ledger_path).resolve()
    ledger = Ledger.load(lp, verify=True)

    def _hash_paths(paths: Sequence[Union[str, Path]]) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for raw in paths:
            p = Path(raw).resolve()
            if not p.is_file():
                raise FileNotFoundError(f"Attestation input file not found: {p}")
            out.append(
                {
                    "path": str(raw),
                    "resolved_path": str(p),
                    "size_bytes": p.stat().st_size,
                    "sha256": _sha256_file(p),
                }
            )
        return out

    body: Dict[str, Any] = {
        "schema_version": "1.0",
        "created_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "command": command,
        "ledger": {
            "path": str(ledger_path),
            "resolved_path": str(lp),
            "name": ledger.name,
            "entry_count": len(ledger),
            "ledger_sha256": ledger.digest(),
            "file_sha256": _sha256_file(lp),
            "provenance_counts": ledger.provenance_counts(),
        },
        "scripts": _hash_paths(scripts),
        "datasets": _hash_paths(datasets),
        "git": _capture_git_state(lp.parent),
        "runtime": capture_runtime_metadata(),
    }
    attestation_sha256 = hashlib.sha256(_canonical_json(body).encode("utf-8")).hexdigest()
    bundle = {**body, "attestation_sha256": attestation_sha256}

    if output_path is not None:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")
    return bundle


def verify_attestation(
    attestation_path: Union[str, Path],
    *,
    check_files: bool = True,
) -> AttestationVerification:
    """Verify attestation bundle digest, ledger cryptographic integrity, and input file hashes."""
    ap = Path(attestation_path)
    if not ap.exists():
        raise FileNotFoundError(f"Attestation file not found: {ap}")

    raw = json.loads(ap.read_text(encoding="utf-8"))
    recorded_hash = str(raw.get("attestation_sha256", ""))
    body = {k: v for k, v in raw.items() if k != "attestation_sha256"}
    computed_hash = hashlib.sha256(_canonical_json(body).encode("utf-8")).hexdigest()
    bundle_ok = recorded_hash == computed_hash

    mismatched: List[str] = []
    missing: List[str] = []
    ledger_valid = True

    if check_files:
        def _resolve_entry_path(rec: Dict[str, Any]) -> Path:
            raw_p = rec.get("path", "")
            res_p = rec.get("resolved_path", "")
            candidates: List[Path] = []
            if raw_p:
                p = Path(raw_p)
                candidates.append(p)
                if not p.is_absolute():
                    candidates.append(ap.parent / p)
                    candidates.append(ap.parent.parent / p)
            if res_p:
                candidates.append(Path(res_p))
            for cand in candidates:
                if cand.is_file():
                    return cand
            return candidates[0] if candidates else Path("")

        ledger_info = body.get("ledger", {})
        lp = _resolve_entry_path(ledger_info)
        if not lp.is_file():
            missing.append(str(lp))
            ledger_valid = False
        else:
            if _sha256_file(lp) != ledger_info.get("file_sha256"):
                mismatched.append(str(lp))
                ledger_valid = False
            try:
                loaded = Ledger.load(lp, verify=True)
                if loaded.digest() != ledger_info.get("ledger_sha256"):
                    mismatched.append(f"{lp} (ledger digest mismatch)")
                    ledger_valid = False
            except Exception:
                ledger_valid = False
                mismatched.append(f"{lp} (integrity failure)")

        for group in ("scripts", "datasets"):
            for item in body.get(group, ()):
                fp = _resolve_entry_path(item)
                if not fp.is_file():
                    missing.append(str(fp))
                elif _sha256_file(fp) != item.get("sha256"):
                    mismatched.append(str(fp))

    valid = bundle_ok and ledger_valid and not mismatched and not missing
    if valid:
        msg = f"Boundary I attestation VERIFIED (sha256={computed_hash[:12]}...)."
    else:
        reasons: List[str] = []
        if not bundle_ok:
            reasons.append("attestation_sha256 tamper detected")
        if not ledger_valid:
            reasons.append("ledger integrity mismatch")
        if missing:
            reasons.append(f"missing files: {', '.join(missing)}")
        if mismatched:
            reasons.append(f"modified files: {', '.join(mismatched)}")
        msg = "Boundary I attestation FAILED: " + "; ".join(reasons)

    return AttestationVerification(
        valid=valid,
        attestation_sha256=computed_hash,
        ledger_valid=ledger_valid,
        mismatched_files=tuple(mismatched),
        missing_files=tuple(missing),
        message=msg,
    )


@dataclass(frozen=True)
class EntryDiff:
    """Single key difference between two experiment ledgers."""

    key: str
    old_value: Any
    new_value: Any
    dtype: str
    delta: Optional[float]
    rel_change_pct: Optional[float]
    provenance_changed: bool


@dataclass(frozen=True)
class LedgerDiff:
    """Complete structured comparison between two experiment runs."""

    old_digest: str
    new_digest: str
    added: Tuple[str, ...]
    removed: Tuple[str, ...]
    changed: Tuple[EntryDiff, ...]
    unchanged_count: int

    @property
    def has_changes(self) -> bool:
        return bool(self.added or self.removed or self.changed)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "old_digest": self.old_digest,
            "new_digest": self.new_digest,
            "has_changes": self.has_changes,
            "unchanged_count": self.unchanged_count,
            "added": list(self.added),
            "removed": list(self.removed),
            "changed": [
                {
                    "key": c.key,
                    "old_value": c.old_value,
                    "new_value": c.new_value,
                    "dtype": c.dtype,
                    "delta": c.delta,
                    "rel_change_pct": c.rel_change_pct,
                    "provenance_changed": c.provenance_changed,
                }
                for c in self.changed
            ],
        }

    def format_text(self) -> str:
        lines = [
            "NumberBank Ledger Diff",
            f"  Old SHA-256: {self.old_digest[:16]}...",
            f"  New SHA-256: {self.new_digest[:16]}...",
            f"  Summary:     {len(self.changed)} changed, {len(self.added)} added, "
            f"{len(self.removed)} removed, {self.unchanged_count} unchanged",
        ]
        if self.changed:
            lines.append("")
            lines.append(f"  {'Key':<32} {'Old':>12} {'New':>12} {'Delta':>12} {'Rel %':>9}")
            for c in self.changed:
                d_str = f"{c.delta:+.4f}" if c.delta is not None else "--"
                r_str = f"{c.rel_change_pct:+.2f}%" if c.rel_change_pct is not None else "--"
                lines.append(
                    f"  {c.key:<32} {str(c.old_value):>12} {str(c.new_value):>12} {d_str:>12} {r_str:>9}"
                )
        if self.added:
            lines.append("")
            lines.append("  Added keys:   " + ", ".join(self.added))
        if self.removed:
            lines.append("  Removed keys: " + ", ".join(self.removed))
        return "\n".join(lines)

    def format_markdown(self) -> str:
        lines = [
            "### NumberBank Experiment Ledger Diff",
            "",
            f"- **Changed:** `{len(self.changed)}` | **Added:** `{len(self.added)}` | **Removed:** `{len(self.removed)}` | **Unchanged:** `{self.unchanged_count}`",
            "",
        ]
        if self.changed:
            lines.extend(
                [
                    "| Key | Old | New | Delta | Rel % |",
                    "| :--- | ---: | ---: | ---: | ---: |",
                ]
            )
            for c in self.changed:
                d_str = f"`{c.delta:+.4f}`" if c.delta is not None else "--"
                r_str = f"`{c.rel_change_pct:+.2f}%`" if c.rel_change_pct is not None else "--"
                lines.append(
                    f"| `{c.key}` | `{c.old_value}` | `{c.new_value}` | {d_str} | {r_str} |"
                )
        return "\n".join(lines)


def diff_ledgers(old_ledger: Ledger, new_ledger: Ledger) -> LedgerDiff:
    """Compute exact differences between two experiment ledgers."""
    old_keys = set(old_ledger.keys())
    new_keys = set(new_ledger.keys())
    added = tuple(sorted(new_keys - old_keys))
    removed = tuple(sorted(old_keys - new_keys))
    changed: List[EntryDiff] = []
    unchanged = 0

    for key in sorted(old_keys & new_keys):
        e_old: LedgerEntry = old_ledger[key]
        e_new: LedgerEntry = new_ledger[key]
        prov_changed = e_old.provenance != e_new.provenance
        if e_old.value == e_new.value and e_old.dtype == e_new.dtype and not prov_changed:
            unchanged += 1
            continue
        delta: Optional[float] = None
        rel_pct: Optional[float] = None
        if e_old.is_numeric and e_new.is_numeric:
            d_old = Decimal(str(e_old.value))
            d_new = Decimal(str(e_new.value))
            delta = float(d_new - d_old)
            if d_old != 0:
                rel_pct = float(((d_new - d_old) / abs(d_old)) * Decimal(100))
        changed.append(
            EntryDiff(
                key=key,
                old_value=e_old.value,
                new_value=e_new.value,
                dtype=e_new.dtype.value,
                delta=delta,
                rel_change_pct=rel_pct,
                provenance_changed=prov_changed,
            )
        )

    return LedgerDiff(
        old_digest=old_ledger.digest(),
        new_digest=new_ledger.digest(),
        added=added,
        removed=removed,
        changed=tuple(changed),
        unchanged_count=unchanged,
    )
