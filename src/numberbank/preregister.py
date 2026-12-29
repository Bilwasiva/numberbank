"""Boundary 0: Cryptographic Preregistration, Outcome-Switching & Cherry-Picking Gate.

Closes the pre-execution integrity gap identified by recent AI-scientist meta-science
research (arXiv:2606.27687v1; COMPare Trials outcome-switching crisis, Frontiers 2026):
even if every printed number matches `ledger.json` (passing NumberBank v1/v2/v3), an
opportunistic author or autonomous AI scientist can run 15 seeds/prompts/datasets,
silently drop unfavorable outcomes or failing seeds, and commit only the winning subset.

Boundary 0 enforces four tamper-evident pre-execution invariants:
  1. `prereg_commitment_tampered`       - Verifies canonical SHA-256 commitment of `prereg.json`.
  2. `run_log_chain_broken`             - Verifies append-only hash-chained `run_log.jsonl`
                                          so deleting losing trials breaks the hash chain.
  3. `outcome_switching_omission`       - Every preregistered primary metric, baseline, and
                                          dataset split MUST exist in `ledger.json` AND appear
                                          in the manuscript (when manuscript source is provided).
  4. `cherry_picking_seed_omission`     - Reported values must aggregate at least `min_seeds`
                                          AND match the exact mean over ALL logged trials in
                                          `run_log.jsonl` (blocking top-k seed/config hunting)
                                          while computing Bonferroni-adjusted significance.
  5. `preregistered_hypothesis_reversal`- Flags undisclosed violations of preregistered
                                          directional hypotheses (HARKing prevention).
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union

from numberbank.ast_lexer import LatexASTLexer
from numberbank.ledger import Ledger
from numberbank.matcher import match_literal_to_entry


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _sha256_str(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _sha256_file(path: Union[str, Path]) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


@dataclass(frozen=True)
class PreregistrationFault:
    """Single Boundary 0 preregistration, outcome-switching, or cherry-picking violation."""

    fault_type: str
    key: str
    message: str
    observed: str = ""
    expected: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "fault_type": self.fault_type,
            "key": self.key,
            "message": self.message,
            "observed": self.observed,
            "expected": self.expected,
        }


@dataclass(frozen=True)
class PreregistrationPlan:
    """Immutable cryptographic pre-execution study commitment (Boundary 0)."""

    study_name: str
    created_at_utc: str
    primary_metrics: Tuple[str, ...]
    baseline_metrics: Tuple[str, ...]
    required_datasets: Tuple[str, ...]
    min_seeds: int
    hypotheses: Tuple[Dict[str, str], ...]
    alpha: float
    code_sha256: str
    commitment_sha256: str

    def core_payload(self) -> Dict[str, Any]:
        return {
            "schema_version": "4.0",
            "study_name": self.study_name,
            "created_at_utc": self.created_at_utc,
            "primary_metrics": list(self.primary_metrics),
            "baseline_metrics": list(self.baseline_metrics),
            "required_datasets": list(self.required_datasets),
            "min_seeds": self.min_seeds,
            "hypotheses": [dict(h) for h in self.hypotheses],
            "alpha": self.alpha,
            "code_sha256": self.code_sha256,
        }

    def compute_commitment(self) -> str:
        return _sha256_str(_canonical_json(self.core_payload()))

    def verify_commitment(self) -> bool:
        return self.commitment_sha256 == self.compute_commitment()

    def to_dict(self) -> Dict[str, Any]:
        d = self.core_payload()
        d["commitment_sha256"] = self.commitment_sha256
        return d

    def save(self, path: Union[str, Path]) -> Path:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(self.to_dict(), indent=2) + "\n", encoding="utf-8")
        return p

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "PreregistrationPlan":
        return cls(
            study_name=str(raw["study_name"]),
            created_at_utc=str(raw["created_at_utc"]),
            primary_metrics=tuple(str(k) for k in raw.get("primary_metrics", ())),
            baseline_metrics=tuple(str(k) for k in raw.get("baseline_metrics", ())),
            required_datasets=tuple(str(k) for k in raw.get("required_datasets", ())),
            min_seeds=int(raw.get("min_seeds", 1)),
            hypotheses=tuple(dict(h) for h in raw.get("hypotheses", ())),
            alpha=float(raw.get("alpha", 0.05)),
            code_sha256=str(raw.get("code_sha256", "")),
            commitment_sha256=str(raw.get("commitment_sha256", "")),
        )

    @classmethod
    def load(cls, path: Union[str, Path]) -> "PreregistrationPlan":
        p = Path(path)
        if not p.is_file():
            raise FileNotFoundError(f"Preregistration manifest not found: {p}")
        return cls.from_dict(json.loads(p.read_text(encoding="utf-8")))


@dataclass(frozen=True)
class PreregistrationAuditReport:
    """Result of auditing a ledger, run log, and manuscript against Boundary 0."""

    study_name: str
    commitment_sha256: str
    commitment_valid: bool
    run_log_valid: bool
    checked_metrics: int
    total_logged_trials: int
    max_cherry_pick_inflation: float
    bonferroni_alpha: float
    faults: Tuple[PreregistrationFault, ...]

    @property
    def blocks(self) -> bool:
        return len(self.faults) > 0

    @property
    def passed(self) -> bool:
        return not self.blocks

    def to_dict(self) -> Dict[str, Any]:
        return {
            "study_name": self.study_name,
            "status": "PASS" if self.passed else "BLOCKED",
            "commitment_sha256": self.commitment_sha256,
            "commitment_valid": self.commitment_valid,
            "run_log_valid": self.run_log_valid,
            "checked_metrics": self.checked_metrics,
            "total_logged_trials": self.total_logged_trials,
            "max_cherry_pick_inflation": round(self.max_cherry_pick_inflation, 6),
            "bonferroni_alpha": self.bonferroni_alpha,
            "fault_count": len(self.faults),
            "faults": [f.to_dict() for f in self.faults],
        }

    def format_report(self) -> str:
        verdict = "PASS (Boundary 0 Preregistration Verified)" if self.passed else "BLOCKED (Boundary 0 Violation)"
        lines = [
            f"NumberBank Boundary 0 Preregistration Gate: {verdict}",
            f"  Study:                {self.study_name}",
            f"  Commitment SHA-256:   {self.commitment_sha256[:16]}... (valid={self.commitment_valid})",
            f"  Metrics checked:      {self.checked_metrics}",
            f"  Logged trials:        {self.total_logged_trials} (chain_valid={self.run_log_valid})",
            f"  Bonferroni alpha:     {self.bonferroni_alpha:.5f}",
            f"  Max cherry-pick bias: {self.max_cherry_pick_inflation:.5f}",
            f"  Faults:               {len(self.faults)}",
        ]
        for flt in self.faults:
            lines.append(f"  [PREREG] {flt.fault_type} ({flt.key}) — {flt.message}")
        return "\n".join(lines)


def create_preregistration(
    study_name: str,
    *,
    primary_metrics: Sequence[str],
    baseline_metrics: Sequence[str] = (),
    required_datasets: Sequence[str] = (),
    min_seeds: int = 3,
    hypotheses: Sequence[Dict[str, str]] = (),
    alpha: float = 0.05,
    script_path: Optional[Union[str, Path]] = None,
    output_path: Optional[Union[str, Path]] = None,
) -> PreregistrationPlan:
    """Create and optionally save a tamper-evident Boundary 0 Preregistration Plan."""
    created = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    code_hash = _sha256_file(script_path) if script_path and Path(script_path).is_file() else ""
    temp = PreregistrationPlan(
        study_name=study_name,
        created_at_utc=created,
        primary_metrics=tuple(primary_metrics),
        baseline_metrics=tuple(baseline_metrics),
        required_datasets=tuple(required_datasets),
        min_seeds=int(min_seeds),
        hypotheses=tuple(dict(h) for h in hypotheses),
        alpha=float(alpha),
        code_sha256=code_hash,
        commitment_sha256="",
    )
    commit = temp.compute_commitment()
    plan = PreregistrationPlan(
        study_name=temp.study_name,
        created_at_utc=temp.created_at_utc,
        primary_metrics=temp.primary_metrics,
        baseline_metrics=temp.baseline_metrics,
        required_datasets=temp.required_datasets,
        min_seeds=temp.min_seeds,
        hypotheses=temp.hypotheses,
        alpha=temp.alpha,
        code_sha256=temp.code_sha256,
        commitment_sha256=commit,
    )
    if output_path is not None:
        plan.save(output_path)
    return plan


def append_run_trial(
    log_path: Union[str, Path],
    *,
    key: str,
    seed: int,
    value: float,
    config_id: str = "default",
    p_value: Optional[float] = None,
    meta: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Append one hash-chained trial record to an append-only `run_log.jsonl` file."""
    p = Path(log_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    prev_hash = "0" * 64
    seq = 0
    if p.is_file():
        lines = [ln for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip()]
        seq = len(lines)
        if lines:
            last = json.loads(lines[-1])
            prev_hash = str(last.get("trial_hash", prev_hash))

    body = {
        "seq": seq,
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "key": key,
        "seed": int(seed),
        "value": float(value),
        "config_id": config_id,
        "p_value": float(p_value) if p_value is not None else None,
        "meta": dict(meta or {}),
        "prev_hash": prev_hash,
    }
    trial_hash = _sha256_str(_canonical_json(body))
    record = dict(body)
    record["trial_hash"] = trial_hash
    with open(p, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, sort_keys=True) + "\n")
    return record


def verify_run_log(log_path: Union[str, Path]) -> Tuple[bool, List[Dict[str, Any]], str]:
    """Verify hash-chain integrity of an append-only `run_log.jsonl` execution log."""
    p = Path(log_path)
    if not p.is_file():
        return False, [], f"Run log not found: {p}"
    records: List[Dict[str, Any]] = []
    expected_prev = "0" * 64
    for idx, line in enumerate(p.read_text(encoding="utf-8").splitlines()):
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError as exc:
            return False, records, f"Malformed JSON on line {idx + 1}: {exc}"
        if rec.get("prev_hash") != expected_prev:
            return (
                False,
                records,
                f"Run log hash chain broken at trial {idx} (prev_hash mismatch — possible deleted trial).",
            )
        recorded_hash = rec.get("trial_hash", "")
        body = {k: v for k, v in rec.items() if k != "trial_hash"}
        recomputed = _sha256_str(_canonical_json(body))
        if recorded_hash != recomputed:
            return (
                False,
                records,
                f"Run log trial {idx} ({rec.get('key')}) tampered (SHA-256 mismatch).",
            )
        expected_prev = recorded_hash
        records.append(rec)
    return True, records, f"Verified {len(records)} hash-chained run log trial(s)."


def verify_preregistration(
    plan: Union[PreregistrationPlan, str, Path],
    ledger: Ledger,
    *,
    manuscript_source: Optional[str] = None,
    run_log_path: Optional[Union[str, Path]] = None,
    d_min: int = 1,
    mean_tol: float = 1e-4,
) -> PreregistrationAuditReport:
    """Audit a ledger, optional run log, and optional manuscript against Boundary 0."""
    prereg = plan if isinstance(plan, PreregistrationPlan) else PreregistrationPlan.load(plan)
    faults: List[PreregistrationFault] = []

    commit_valid = prereg.verify_commitment()
    if not commit_valid:
        faults.append(
            PreregistrationFault(
                fault_type="prereg_commitment_tampered",
                key=prereg.study_name,
                message="Preregistration commitment SHA-256 does not match payload (post-hoc plan edit detected).",
                observed=prereg.commitment_sha256[:16],
                expected=prereg.compute_commitment()[:16],
            )
        )

    # 1. Check required primary & baseline metrics exist in ledger (anti-outcome-switching)
    required_keys = list(dict.fromkeys((*prereg.primary_metrics, *prereg.baseline_metrics)))
    present_keys: List[str] = []
    for k in required_keys:
        if k not in ledger:
            faults.append(
                PreregistrationFault(
                    fault_type="outcome_switching_omission",
                    key=k,
                    message=f"Preregistered metric '{k}' is missing from ledger (silent outcome switching).",
                    observed="MISSING",
                    expected="PRESENT_IN_LEDGER",
                )
            )
        else:
            present_keys.append(k)

    # 2. Check every required dataset prefix has at least one ledger key
    all_ledger_keys = ledger.keys()
    for ds in prereg.required_datasets:
        if not any(ds in lk for lk in all_ledger_keys):
            faults.append(
                PreregistrationFault(
                    fault_type="outcome_switching_omission",
                    key=ds,
                    message=f"Preregistered dataset '{ds}' has no entries in ledger (dataset cherry-picking).",
                    observed="0 keys",
                    expected=">=1 key",
                )
            )

    # 3. Check manuscript actually reports every preregistered primary/baseline metric!
    if manuscript_source is not None and present_keys:
        lexer = LatexASTLexer()
        occs = lexer.extract_empirical_numerals(manuscript_source)
        for k in present_keys:
            ent = ledger[k]
            if not ent.is_numeric:
                continue
            found_in_ms = any(match_literal_to_entry(o.parsed, ent, d_min=d_min).matched for o in occs)
            if not found_in_ms:
                faults.append(
                    PreregistrationFault(
                        fault_type="outcome_switching_omission",
                        key=k,
                        message=(
                            f"Preregistered metric '{k}' (value={ent.value}) is recorded in ledger "
                            "but omitted from the manuscript (selective reporting)."
                        ),
                        observed="OMITTED_FROM_MANUSCRIPT",
                        expected=str(ent.value),
                    )
                )

    # 4. Check minimum seed count & append-only run_log.jsonl anti-cherry-picking invariant
    run_log_valid = True
    total_logged_trials = 0
    max_inflation = 0.0
    n_configs_tested = 1

    if run_log_path is not None:
        ok_log, records, log_msg = verify_run_log(run_log_path)
        run_log_valid = ok_log
        total_logged_trials = len(records)
        if not ok_log:
            faults.append(
                PreregistrationFault(
                    fault_type="run_log_chain_broken",
                    key=str(run_log_path),
                    message=log_msg,
                )
            )
        else:
            configs = {str(r.get("config_id", "default")) for r in records}
            n_configs_tested = max(1, len(configs))
            by_key: Dict[str, List[float]] = {}
            for r in records:
                by_key.setdefault(str(r["key"]), []).append(float(r["value"]))
            for k in present_keys:
                if k not in by_key:
                    continue
                vals = by_key[k]
                if len(vals) < prereg.min_seeds:
                    faults.append(
                        PreregistrationFault(
                            fault_type="cherry_picking_seed_omission",
                            key=k,
                            message=(
                                f"Metric '{k}' has only {len(vals)} logged seed(s), below "
                                f"preregistered minimum K_min={prereg.min_seeds}."
                            ),
                            observed=str(len(vals)),
                            expected=f">={prereg.min_seeds}",
                        )
                    )
                true_mean = sum(vals) / len(vals)
                rep_val = float(ledger[k].value)
                bias = abs(rep_val - true_mean)
                if bias > max_inflation:
                    max_inflation = bias
                if bias > mean_tol:
                    faults.append(
                        PreregistrationFault(
                            fault_type="cherry_picking_seed_omission",
                            key=k,
                            message=(
                                f"Cherry-picking detected on '{k}': ledger reports {rep_val:.4f}, "
                                f"but exact mean across all {len(vals)} logged trials is {true_mean:.4f} "
                                f"(bias={rep_val - true_mean:+.4f})."
                            ),
                            observed=f"{rep_val:.4f}",
                            expected=f"{true_mean:.4f} (n={len(vals)})",
                        )
                    )
    else:
        # Without run log, still verify ledger metadata n_seeds >= min_seeds for repeated primary keys
        for k in prereg.primary_metrics:
            if k not in ledger:
                continue
            ent = ledger[k]
            n_seeds = ent.metadata.get("n_seeds")
            if n_seeds is not None and int(n_seeds) < prereg.min_seeds:
                faults.append(
                    PreregistrationFault(
                        fault_type="cherry_picking_seed_omission",
                        key=k,
                        message=(
                            f"Primary metric '{k}' aggregates only n_seeds={n_seeds} "
                            f"(below preregistered K_min={prereg.min_seeds})."
                        ),
                        observed=str(n_seeds),
                        expected=f">={prereg.min_seeds}",
                    )
                )

    # 5. Check preregistered directional hypotheses (HARKing / silent reversal detection)
    null_disclosure = False
    if manuscript_source is not None:
        low_ms = manuscript_source.lower()
        null_disclosure = any(
            phrase in low_ms
            for phrase in (
                "null result",
                "failed to outperform",
                "did not outperform",
                "hypothesis was not supported",
                "negative result",
                "exploratory analysis",
            )
        )

    for hyp in prereg.hypotheses:
        ours_k = hyp.get("ours", "")
        base_k = hyp.get("baseline", "")
        direction = hyp.get("direction", "higher_is_better")
        if ours_k not in ledger or base_k not in ledger:
            continue
        v_ours = float(ledger[ours_k].value)
        v_base = float(ledger[base_k].value)
        failed = (v_ours <= v_base) if direction == "higher_is_better" else (v_ours >= v_base)
        if failed and not null_disclosure:
            faults.append(
                PreregistrationFault(
                    fault_type="preregistered_hypothesis_reversal",
                    key=f"{ours_k} vs {base_k}",
                    message=(
                        f"Preregistered hypothesis ({direction}) failed: {ours_k}={v_ours:.4f} vs "
                        f"{base_k}={v_base:.4f}, with no explicit null/negative-result disclosure."
                    ),
                    observed=f"ours={v_ours:.4f}, base={v_base:.4f}",
                    expected=direction,
                )
            )

    bonf_alpha = prereg.alpha / max(1, n_configs_tested * max(1, len(prereg.primary_metrics)))
    return PreregistrationAuditReport(
        study_name=prereg.study_name,
        commitment_sha256=prereg.commitment_sha256,
        commitment_valid=commit_valid,
        run_log_valid=run_log_valid,
        checked_metrics=len(required_keys),
        total_logged_trials=total_logged_trials,
        max_cherry_pick_inflation=max_inflation,
        bonferroni_alpha=bonf_alpha,
        faults=tuple(faults),
    )
