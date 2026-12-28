"""Unit tests for Definition 3: IEEE-754 Canonical Matching & Drift Diagnostics."""

import unittest
from decimal import Decimal

from numberbank.ledger import DType, Ledger, Provenance
from numberbank.matcher import (
    diagnose_untraced_token,
    match_literal_to_entry,
    parse_numeric_token,
    round_half_to_even,
)


class TestMatcher(unittest.TestCase):
    def setUp(self) -> None:
        self.ledger = Ledger()
        self.e_acc = self.ledger.record("metrics/acc", 0.8084, Provenance.REAL_DATA, dtype=DType.FLOAT)
        self.e_tie_even = self.ledger.record("metrics/tie_even", 0.125, Provenance.SYNTH_GT, dtype=DType.FLOAT)
        self.e_tie_odd = self.ledger.record("metrics/tie_odd", 0.135, Provenance.SYNTH_GT, dtype=DType.FLOAT)
        self.e_pct = self.ledger.record("metrics/f1", 0.8421, Provenance.REAL_DATA, dtype=DType.PCT)
        self.e_int = self.ledger.record("corpus/n", 404, Provenance.REAL_DATA, dtype=DType.INT)
        self.e_sci = self.ledger.record("stats/p", 1.0913e-18, Provenance.REAL_DATA, dtype=DType.FLOAT)
        self.e_signed = self.ledger.record("metrics/delta", 0.0642, Provenance.REAL_DATA, dtype=DType.FLOAT)

    def test_exact_ieee754_bankers_rounding(self) -> None:
        # Round-half-to-even: 0.125 -> 0.12 (even), 0.135 -> 0.14 (even)
        self.assertEqual(round_half_to_even(Decimal("0.125"), 2), Decimal("0.12"))
        self.assertEqual(round_half_to_even(Decimal("0.135"), 2), Decimal("0.14"))
        self.assertTrue(match_literal_to_entry(parse_numeric_token("0.12"), self.e_tie_even).matched)
        self.assertFalse(match_literal_to_entry(parse_numeric_token("0.13"), self.e_tie_even).matched)
        self.assertTrue(match_literal_to_entry(parse_numeric_token("0.14"), self.e_tie_odd).matched)
        self.assertFalse(match_literal_to_entry(parse_numeric_token("0.13"), self.e_tie_odd).matched)

    def test_1ulp_rounding_drift_blocked(self) -> None:
        # Paper example Section 1.1: 0.8084 -> 0.81 passes, truncated 0.80 FAILS!
        self.assertTrue(match_literal_to_entry(parse_numeric_token("0.81"), self.e_acc).matched)
        self.assertFalse(match_literal_to_entry(parse_numeric_token("0.80"), self.e_acc).matched)
        diag = diagnose_untraced_token(parse_numeric_token("0.80"), self.ledger.numeric_entries())
        self.assertEqual(diag.category, "rounding_drift_1ulp")
        self.assertEqual(diag.nearest_key, "metrics/acc")
        self.assertEqual(diag.expected_value, "0.81")

    def test_d_min_prevents_float_truncation_to_integer(self) -> None:
        self.assertFalse(match_literal_to_entry(parse_numeric_token("1"), self.e_acc, d_min=1).matched)
        self.assertFalse(match_literal_to_entry(parse_numeric_token("0"), self.e_acc, d_min=1).matched)

    def test_percentage_scaling_and_transposition_diagnosis(self) -> None:
        self.assertTrue(match_literal_to_entry(parse_numeric_token(r"84.21\%"), self.e_pct).matched)
        self.assertTrue(match_literal_to_entry(parse_numeric_token("84.2%"), self.e_pct).matched)
        self.assertFalse(match_literal_to_entry(parse_numeric_token(r"82.41\%"), self.e_pct).matched)
        diag = diagnose_untraced_token(parse_numeric_token(r"82.41\%"), self.ledger.numeric_entries())
        self.assertEqual(diag.category, "digit_transposition")
        self.assertEqual(diag.nearest_key, "metrics/f1")

    def test_sign_flip_diagnosis(self) -> None:
        tok = parse_numeric_token("-0.0642")
        self.assertFalse(match_literal_to_entry(tok, self.e_signed).matched)
        diag = diagnose_untraced_token(tok, self.ledger.numeric_entries())
        self.assertEqual(diag.category, "sign_flip")
        self.assertEqual(diag.nearest_key, "metrics/delta")

    def test_int_exact_matching_and_scientific_notation(self) -> None:
        self.assertTrue(match_literal_to_entry(parse_numeric_token("404"), self.e_int).matched)
        self.assertFalse(match_literal_to_entry(parse_numeric_token("404.0"), self.e_int).matched)
        self.assertFalse(match_literal_to_entry(parse_numeric_token("404%"), self.e_int).matched)
        self.assertTrue(match_literal_to_entry(parse_numeric_token("1.09e-18"), self.e_sci).matched)
        self.assertFalse(match_literal_to_entry(parse_numeric_token("1.10e-18"), self.e_sci).matched)


if __name__ == "__main__":
    unittest.main()
