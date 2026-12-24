"""Unit tests for the Hinglish-aware Indian PII detector."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from dpdp_shield.detector import (
    AADHAAR,
    BANK_ACCOUNT,
    CARD,
    IFSC,
    PAN,
    PHONE,
    UPI_ID,
    PIIDetector,
    mask_text,
)
from dpdp_shield.validators import compute_luhn_check_digit, compute_verhoeff_check_digit


class TestDetector(unittest.TestCase):
    def setUp(self) -> None:
        self.det = PIIDetector()

    def test_devanagari_and_zero_width_offsets(self) -> None:
        base = "34567890123"
        aadh = base + compute_verhoeff_check_digit(base)
        dev = f"{aadh[:4]} {aadh[4:8]} {aadh[8:]}".translate(
            str.maketrans("0123456789", "०१२३४५६७८९")
        )
        msg = f"mera आधार {dev} hai bhai"
        matches = self.det.detect(msg)
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].entity_type, AADHAAR)
        self.assertEqual(matches[0].value, dev)
        self.assertEqual(mask_text(msg, matches), "mera आधार [AADHAAR] hai bhai")

        zw = f"{aadh[:4]}\u200b {aadh[4:8]}\u200c {aadh[8:]}"
        msg_zw = f"aadhar: {zw}!"
        m_zw = self.det.detect(msg_zw)
        self.assertEqual(len(m_zw), 1)
        self.assertEqual(m_zw[0].value, zw)
        self.assertEqual(mask_text(msg_zw, m_zw), "aadhar: [AADHAAR]!")

    def test_phone_upi_overlap_prefers_upi(self) -> None:
        msg = "bhai refund 9876543210@paytm pe bhej do"
        matches = self.det.detect(msg)
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].entity_type, UPI_ID)
        self.assertEqual(matches[0].value, "9876543210@paytm")

    def test_pan_spaced_and_lowercase(self) -> None:
        msg = "sir pan card abcpe 1234 f verify krna"
        matches = self.det.detect(msg)
        self.assertEqual([(m.entity_type, m.value) for m in matches], [(PAN, "abcpe 1234 f")])

    def test_bank_ifsc_and_card_disambiguation(self) -> None:
        card_base = "453914880343646"
        card = card_base + compute_luhn_check_digit(card_base)
        msg = f"acc no 50100123456789 ifsc HDFC 0001234 aur card {card}"
        matches = self.det.detect(msg)
        types = [m.entity_type for m in matches]
        self.assertIn(BANK_ACCOUNT, types)
        self.assertIn(IFSC, types)
        self.assertIn(CARD, types)

    def test_hard_negatives_stay_clean(self) -> None:
        traps = [
            "bhai order id 9876543210 ship nahi hua",
            "UTR 412345678901 verify kr lo",
            "email support@gmail.com pe bhej diya",
            "DPDP Act deadline 13 May 2027 hai",
            "OTP 482910 mat share karna",
            "hello sir kaise ho?",
        ]
        for t in traps:
            with self.subTest(text=t):
                self.assertEqual(self.det.detect(t), [])

    def test_entity_filter(self) -> None:
        det_pan_only = PIIDetector(enabled_types=[PAN])
        msg = "pan ABCPE1234F phone +91 98765 43210 upi amit@ybl"
        matches = det_pan_only.detect(msg)
        self.assertEqual([m.entity_type for m in matches], [PAN])


if __name__ == "__main__":
    unittest.main()
