"""Unit tests for Definition 1: Cryptographic Measurement Ledger."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from numberbank.ledger import (
    DType,
    DuplicateKeyError,
    EnvironmentIsolationError,
    Ledger,
    LedgerIntegrityError,
    Provenance,
    ProvenanceViolationError,
)


class TestLedger(unittest.TestCase):
    def test_valid_provenance_classes_and_types(self) -> None:
        ledger = Ledger(name="test_ledger")
        e_int = ledger.record("corpus/n_papers", 5, Provenance.REAL_DATA, dtype=DType.INT)
        e_flt = ledger.record("metrics/acc", 0.8084, "REAL_DATA", dtype="float", ci_half_width=0.004)
        e_pct = ledger.record("metrics/f1", 0.8421, Provenance.SYNTH_GT, dtype=DType.PCT)
        e_bool = ledger.record_predicate("headline/gate_is_useful", True, Provenance.REAL_DATA)
        e_str = ledger.record("budget/mode", "reduced", Provenance.SIMULATED, dtype=DType.STR)

        self.assertEqual(e_int.dtype, DType.INT)
        self.assertEqual(e_flt.ci_half_width, 0.004)
        self.assertEqual(e_pct.provenance, Provenance.SYNTH_GT)
        self.assertIs(e_bool.value, True)
        self.assertEqual(e_str.value, "reduced")
        self.assertEqual(len(ledger), 5)
        self.assertTrue(ledger.verify_integrity().valid)

    def test_invalid_provenance_raises_immediately(self) -> None:
        ledger = Ledger()
        for bad in ("LLM_GENERATED", "MANUAL", "ESTIMATED", "", None):
            with self.assertRaises(ProvenanceViolationError):
                ledger.record("bad/key", 0.99, bad)  # type: ignore[arg-type]

    def test_bool_not_accepted_as_int(self) -> None:
        ledger = Ledger()
        with self.assertRaises(TypeError):
            ledger.record("bad/bool_as_int", True, Provenance.REAL_DATA, dtype=DType.INT)

    def test_write_once_prevents_silent_overwrite(self) -> None:
        ledger = Ledger(strict_write_once=True)
        ledger.record("k", 1.0, Provenance.REAL_DATA)
        with self.assertRaises(DuplicateKeyError):
            ledger.record("k", 2.0, Provenance.REAL_DATA)
        ledger.record("k", 2.0, Provenance.REAL_DATA, allow_overwrite=True)
        self.assertEqual(ledger["k"].value, 2.0)

    def test_json_and_sqlite_roundtrip_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "ledger.json"
            db_path = Path(tmp) / "ledger.db"

            ledger = Ledger(name="roundtrip")
            ledger.record("metrics/acc", 0.8084, Provenance.REAL_DATA, dtype=DType.FLOAT)
            ledger.record("corpus/count", 404, Provenance.REAL_DATA, dtype=DType.INT)
            ledger.save(json_path, sqlite_path=db_path)

            loaded_json = Ledger.load(json_path, verify=True)
            loaded_db = Ledger.load(db_path, verify=True)
            self.assertEqual(loaded_json.digest(), ledger.digest())
            self.assertEqual(loaded_db.digest(), ledger.digest())

            # Tamper with value in JSON without updating SHA-256 -> MUST FAIL
            raw = json.loads(json_path.read_text(encoding="utf-8"))
            raw["entries"]["metrics/acc"]["value"] = 0.9500
            json_path.write_text(json.dumps(raw), encoding="utf-8")
            with self.assertRaises(LedgerIntegrityError):
                Ledger.load(json_path, verify=True)

    def test_llm_environment_isolation_guard(self) -> None:
        with mock.patch.dict(os.environ, {"OPENAI_API_KEY": "sk-test-dummy"}, clear=False):
            with self.assertRaises(EnvironmentIsolationError):
                Ledger(forbid_llm_env=True)

    def test_record_repeated_computes_mean_and_ci(self) -> None:
        ledger = Ledger()
        e_det = ledger.record_repeated("det/rate", [1.0, 1.0, 1.0], Provenance.REAL_DATA)
        self.assertEqual(e_det.value, 1.0)
        self.assertEqual(e_det.ci_half_width, 0.0)
        e_var = ledger.record_repeated("noisy/acc", [0.80, 0.82, 0.84], Provenance.REAL_DATA)
        self.assertAlmostEqual(float(e_var.value), 0.82, places=6)
        assert e_var.ci_half_width is not None and e_var.ci_half_width > 0.0


if __name__ == "__main__":
    unittest.main()
