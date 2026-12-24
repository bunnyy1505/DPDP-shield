"""Unit tests for Indian PII structural and checksum validators."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from dpdp_shield.validators import (
    compute_luhn_check_digit,
    compute_verhoeff_check_digit,
    is_plausible_bank_account,
    is_valid_aadhaar_digits,
    is_valid_ifsc,
    is_valid_indian_phone,
    is_valid_pan,
    is_valid_upi,
    luhn_check,
    verhoeff_check,
)


class TestValidators(unittest.TestCase):
    def test_verhoeff_aadhaar(self) -> None:
        base = "23456789012"
        valid = base + compute_verhoeff_check_digit(base)
        self.assertTrue(verhoeff_check(valid))
        fmt_ok, chk_ok = is_valid_aadhaar_digits(valid)
        self.assertTrue(fmt_ok)
        self.assertTrue(chk_ok)

        # Flip last digit -> invalid checksum.
        bad = base + str((int(valid[-1]) + 1) % 10)
        fmt_ok, chk_ok = is_valid_aadhaar_digits(bad)
        self.assertTrue(fmt_ok)
        self.assertFalse(chk_ok)

        # Cannot start with 0 or 1 or repeat single digit.
        self.assertEqual(is_valid_aadhaar_digits("123456789012"), (False, False))
        self.assertEqual(is_valid_aadhaar_digits("023456789012"), (False, False))
        self.assertEqual(is_valid_aadhaar_digits("222222222222"), (False, False))

    def test_luhn_card(self) -> None:
        base = "453914880343646"
        card = base + compute_luhn_check_digit(base)
        self.assertTrue(luhn_check(card))
        bad = base + str((int(card[-1]) + 3) % 10)
        self.assertFalse(luhn_check(bad))
        self.assertFalse(luhn_check("4444444444444444"))

    def test_pan(self) -> None:
        self.assertEqual(is_valid_pan("ABCPE1234F"), (True, True))
        self.assertEqual(is_valid_pan("abcce9999z"), (True, True))
        # Non-standard 4th character still matches format but not strict entity code.
        self.assertEqual(is_valid_pan("ABZDE1234F"), (True, False))
        self.assertEqual(is_valid_pan("12345ABCDE"), (False, False))

    def test_indian_phone(self) -> None:
        self.assertTrue(is_valid_indian_phone("9876543210"))
        self.assertTrue(is_valid_indian_phone("919876543210"))
        self.assertTrue(is_valid_indian_phone("09876543210"))
        self.assertTrue(is_valid_indian_phone("00919876543210"))
        self.assertFalse(is_valid_indian_phone("5876543210"))
        self.assertFalse(is_valid_indian_phone("9999999999"))
        self.assertFalse(is_valid_indian_phone("12345"))

    def test_ifsc(self) -> None:
        self.assertEqual(is_valid_ifsc("SBIN0001234"), (True, True))
        self.assertEqual(is_valid_ifsc("ZZZZ0123456"), (True, False))
        self.assertEqual(is_valid_ifsc("SBIN1001234"), (False, False))

    def test_upi_vs_email(self) -> None:
        self.assertEqual(is_valid_upi("rahul@ybl"), (True, True))
        self.assertEqual(is_valid_upi("9876543210@okhdfcbank"), (True, True))
        self.assertEqual(is_valid_upi("user@mybank", has_upi_context=True), (True, False))
        self.assertEqual(is_valid_upi("user@mybank", has_upi_context=False), (False, False))
        self.assertEqual(is_valid_upi("support@gmail.com"), (False, False))
        self.assertEqual(is_valid_upi("hr@company.co.in", has_upi_context=True), (False, False))
        self.assertEqual(is_valid_upi("test@gmail", has_upi_context=True), (False, False))

    def test_bank_account(self) -> None:
        self.assertTrue(is_plausible_bank_account("30987654321"))
        self.assertTrue(is_plausible_bank_account("50100123456789"))
        self.assertFalse(is_plausible_bank_account("00000000001"))
        self.assertFalse(is_plausible_bank_account("11111111111"))
        self.assertFalse(is_plausible_bank_account("12345"))


if __name__ == "__main__":
    unittest.main()
