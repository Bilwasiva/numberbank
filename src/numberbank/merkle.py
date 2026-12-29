"""Cryptographic Merkle Tree Provenance & Selective-Disclosure Audit Receipts (Boundary I).

Implements an RFC-6962 domain-separated binary SHA-256 Merkle Tree over a
NumberBank `Ledger`, enabling *selective-disclosure proof-carrying audit receipts*:
  - Authors commit a single 64-hex `merkle_root` publicly at experiment completion
    (e.g., in an arXiv footnote, OpenReview metadata, or GitHub Release).
  - For any subset of published keys S <= L_D (e.g., Table 1 metrics), NumberBank
    emits a compact `MerkleProofBundle` containing ONLY the disclosed entries and
    O(log_2 |L_D|) sibling hashes — keeping unpublished or proprietary ablations private.
  - Reviewers verify every disclosed number offline in < 1 ms against `merkle_root`,
    and can even gate a manuscript directly against a verified receipt!

Security: Uses explicit domain separation (`0x00` for leaves, `0x01` for internal
nodes) to prevent second-preimage / leaf-internal-node confusion attacks.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union

from numberbank.ledger import Ledger, LedgerEntry

_LEAF_PREFIX = b"\x00"
_NODE_PREFIX = b"\x01"


def hash_merkle_leaf(key: str, entry_hash: str) -> str:
    """Compute domain-separated SHA-256 leaf digest H(0x00 || key || ':' || entry_hash)."""
    payload = _LEAF_PREFIX + f"{key}:{entry_hash}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def hash_merkle_node(left_hex: str, right_hex: str) -> str:
    """Compute domain-separated SHA-256 internal node digest H(0x01 || left || right)."""
    payload = _NODE_PREFIX + bytes.fromhex(left_hex) + bytes.fromhex(right_hex)
    return hashlib.sha256(payload).hexdigest()


@dataclass(frozen=True)
class MerkleProofStep:
    """One sibling hash step along an O(log N) Merkle inclusion path."""

    sibling_hash: str
    position: str  # "left" | "right" (side of the sibling relative to current node)

    def to_dict(self) -> Dict[str, str]:
        return {"sibling_hash": self.sibling_hash, "position": self.position}

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "MerkleProofStep":
        pos = str(data["position"])
        if pos not in ("left", "right"):
            raise ValueError(f"Invalid Merkle proof sibling position: {pos!r}")
        return cls(sibling_hash=str(data["sibling_hash"]), position=pos)


@dataclass(frozen=True)
class DisclosedKeyProof:
    """Cryptographic inclusion proof for a single disclosed ledger entry."""

    entry: LedgerEntry
    leaf_index: int
    leaf_hash: str
    path: Tuple[MerkleProofStep, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "entry": self.entry.to_dict(),
            "leaf_index": self.leaf_index,
            "leaf_hash": self.leaf_hash,
            "path": [s.to_dict() for s in self.path],
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "DisclosedKeyProof":
        return cls(
            entry=LedgerEntry.from_dict(data["entry"]),
            leaf_index=int(data["leaf_index"]),
            leaf_hash=str(data["leaf_hash"]),
            path=tuple(MerkleProofStep.from_dict(s) for s in data.get("path", [])),
        )


@dataclass(frozen=True)
class MerkleProofBundle:
    """Selective-disclosure proof-carrying audit receipt for a subset of ledger keys."""

    ledger_name: str
    merkle_root: str
    total_leaf_count: int
    disclosed_count: int
    created_at_utc: str
    proofs: Tuple[DisclosedKeyProof, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": "3.0",
            "protocol": "numberbank-merkle-rfc6962-sha256",
            "ledger_name": self.ledger_name,
            "merkle_root": self.merkle_root,
            "total_leaf_count": self.total_leaf_count,
            "disclosed_count": self.disclosed_count,
            "hidden_leaf_count": max(0, self.total_leaf_count - self.disclosed_count),
            "created_at_utc": self.created_at_utc,
            "proofs": [p.to_dict() for p in self.proofs],
        }

    def save(self, path: Union[str, Path]) -> Path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(self.to_dict(), indent=2) + "\n", encoding="utf-8")
        return target

    @classmethod
    def load(cls, path: Union[str, Path]) -> "MerkleProofBundle":
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls.from_dict(raw)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "MerkleProofBundle":
        proofs = tuple(DisclosedKeyProof.from_dict(p) for p in data.get("proofs", []))
        return cls(
            ledger_name=str(data.get("ledger_name", "experiment_ledger")),
            merkle_root=str(data["merkle_root"]),
            total_leaf_count=int(data["total_leaf_count"]),
            disclosed_count=len(proofs),
            created_at_utc=str(data.get("created_at_utc", "")),
            proofs=proofs,
        )


@dataclass(frozen=True)
class MerkleVerificationResult:
    """Result of verifying a selective-disclosure Merkle audit receipt."""

    valid: bool
    merkle_root: str
    verified_keys: Tuple[str, ...]
    failed_keys: Tuple[str, ...]
    total_leaf_count: int
    hidden_leaf_count: int
    message: str


class LedgerMerkleTree:
    """Canonical binary SHA-256 Merkle Tree built over a NumberBank `Ledger`."""

    def __init__(self, entries: Sequence[LedgerEntry], *, ledger_name: str = "experiment_ledger") -> None:
        self.ledger_name = ledger_name
        self._entries: Tuple[LedgerEntry, ...] = tuple(sorted(entries, key=lambda e: e.key))
        self._key_to_idx: Dict[str, int] = {e.key: i for i, e in enumerate(self._entries)}
        self._levels: List[List[str]] = self._build_levels()

    @classmethod
    def from_ledger(cls, ledger: Ledger) -> "LedgerMerkleTree":
        return cls(ledger.entries(), ledger_name=ledger.name)

    def _build_levels(self) -> List[List[str]]:
        if not self._entries:
            empty_root = hashlib.sha256(b"numberbank:empty_merkle_tree").hexdigest()
            return [[empty_root]]
        leaves = [hash_merkle_leaf(e.key, e.entry_hash) for e in self._entries]
        levels: List[List[str]] = [leaves]
        current = leaves
        while len(current) > 1:
            nxt: List[str] = []
            i = 0
            while i < len(current):
                left = current[i]
                if i + 1 < len(current):
                    right = current[i + 1]
                    nxt.append(hash_merkle_node(left, right))
                else:
                    # Odd trailing node promoted cleanly to next level
                    nxt.append(left)
                i += 2
            levels.append(nxt)
            current = nxt
        return levels

    @property
    def root(self) -> str:
        return self._levels[-1][0]

    @property
    def leaf_count(self) -> int:
        return len(self._entries)

    def prove_key(self, key: str) -> DisclosedKeyProof:
        """Build an O(log_2 N) inclusion proof for a single key in this tree."""
        if key not in self._key_to_idx:
            raise KeyError(f"Key {key!r} does not exist in Merkle tree.")
        idx = self._key_to_idx[key]
        entry = self._entries[idx]
        leaf_hash = self._levels[0][idx]
        steps: List[MerkleProofStep] = []
        cur_idx = idx
        for level in self._levels[:-1]:
            if cur_idx % 2 == 0:
                sib_idx = cur_idx + 1
                if sib_idx < len(level):
                    steps.append(MerkleProofStep(sibling_hash=level[sib_idx], position="right"))
            else:
                sib_idx = cur_idx - 1
                steps.append(MerkleProofStep(sibling_hash=level[sib_idx], position="left"))
            cur_idx //= 2
        return DisclosedKeyProof(
            entry=entry,
            leaf_index=idx,
            leaf_hash=leaf_hash,
            path=tuple(steps),
        )

    def create_receipt(
        self,
        keys: Optional[Iterable[str]] = None,
        *,
        output_path: Optional[Union[str, Path]] = None,
    ) -> MerkleProofBundle:
        """Create a selective-disclosure audit receipt proving only `keys` (or all keys if None)."""
        selected = sorted(set(keys)) if keys is not None else [e.key for e in self._entries]
        proofs = tuple(self.prove_key(k) for k in selected)
        bundle = MerkleProofBundle(
            ledger_name=self.ledger_name,
            merkle_root=self.root,
            total_leaf_count=len(self._entries),
            disclosed_count=len(proofs),
            created_at_utc=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            proofs=proofs,
        )
        if output_path is not None:
            bundle.save(output_path)
        return bundle


def verify_single_proof(proof: DisclosedKeyProof, expected_root: str) -> bool:
    """Verify entry SHA-256, leaf hash, and Merkle inclusion path against `expected_root`."""
    if not proof.entry.is_hash_valid():
        return False
    expected_leaf = hash_merkle_leaf(proof.entry.key, proof.entry.entry_hash)
    if proof.leaf_hash != expected_leaf:
        return False
    current = expected_leaf
    try:
        for step in proof.path:
            if step.position == "right":
                current = hash_merkle_node(current, step.sibling_hash)
            elif step.position == "left":
                current = hash_merkle_node(step.sibling_hash, current)
            else:
                return False
    except ValueError:
        return False
    return current == expected_root


def verify_merkle_receipt(
    receipt: Union[MerkleProofBundle, str, Path],
    *,
    expected_root: Optional[str] = None,
) -> MerkleVerificationResult:
    """Verify every disclosed entry in a selective-disclosure Merkle audit receipt."""
    bundle = receipt if isinstance(receipt, MerkleProofBundle) else MerkleProofBundle.load(receipt)
    target_root = expected_root or bundle.merkle_root

    if expected_root is not None and bundle.merkle_root != expected_root:
        return MerkleVerificationResult(
            valid=False,
            merkle_root=bundle.merkle_root,
            verified_keys=(),
            failed_keys=tuple(p.entry.key for p in bundle.proofs),
            total_leaf_count=bundle.total_leaf_count,
            hidden_leaf_count=max(0, bundle.total_leaf_count - bundle.disclosed_count),
            message=(
                f"Merkle root mismatch: receipt claims {bundle.merkle_root[:16]}..., "
                f"expected committed root {expected_root[:16]}..."
            ),
        )

    verified: List[str] = []
    failed: List[str] = []
    for proof in bundle.proofs:
        if verify_single_proof(proof, target_root):
            verified.append(proof.entry.key)
        else:
            failed.append(proof.entry.key)

    valid = len(failed) == 0 and len(verified) == len(bundle.proofs)
    hidden = max(0, bundle.total_leaf_count - bundle.disclosed_count)
    if valid:
        msg = (
            f"Merkle receipt VERIFIED ({len(verified)}/{bundle.total_leaf_count} keys disclosed, "
            f"{hidden} hidden, root={target_root[:16]}...)."
        )
    else:
        msg = (
            f"Merkle receipt FORGERY/TAMPER DETECTED: {len(failed)} key(s) failed inclusion proof "
            f"({', '.join(failed[:5])})."
        )
    return MerkleVerificationResult(
        valid=valid,
        merkle_root=bundle.merkle_root,
        verified_keys=tuple(verified),
        failed_keys=tuple(failed),
        total_leaf_count=bundle.total_leaf_count,
        hidden_leaf_count=hidden,
        message=msg,
    )


def ledger_from_verified_receipt(
    receipt: Union[MerkleProofBundle, str, Path],
    *,
    expected_root: Optional[str] = None,
) -> Ledger:
    """Reconstruct a verified partial `Ledger` solely from a selective-disclosure Merkle receipt."""
    bundle = receipt if isinstance(receipt, MerkleProofBundle) else MerkleProofBundle.load(receipt)
    res = verify_merkle_receipt(bundle, expected_root=expected_root)
    if not res.valid:
        raise ValueError(res.message)
    partial = Ledger(name=f"{bundle.ledger_name}_disclosed", strict_write_once=False)
    for proof in bundle.proofs:
        partial._entries[proof.entry.key] = proof.entry
    partial._recorded_digest = partial.digest()
    return partial
