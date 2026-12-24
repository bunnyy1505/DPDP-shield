"""High-speed Indian PII detector tailored for noisy Hinglish & English text.

Design goals:
- Pure Python 3.12 stdlib, zero external runtime dependencies.
- Fast paths for pure-ASCII text and messages without `@` or digits.
- Checksum-verified detection (Verhoeff for Aadhaar, Luhn for payment cards).
- Offset-preserving normalization for Devanagari digits, full-width digits,
  zero-width joiners/spaces, and Unicode dashes/spaces.
- Context-aware disambiguation for ambiguous digit spans (phone vs Aadhaar vs
  bank account vs order/invoice/OTP/tracking IDs).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable

from .validators import (
    is_plausible_bank_account,
    is_valid_aadhaar_digits,
    is_valid_ifsc,
    is_valid_indian_phone,
    is_valid_pan,
    is_valid_upi,
    luhn_check,
    strip_to_digits,
)

# Canonical entity type names.
AADHAAR = "AADHAAR"
PAN = "PAN"
PHONE = "PHONE"
UPI_ID = "UPI_ID"
BANK_ACCOUNT = "BANK_ACCOUNT"
IFSC = "IFSC"
CARD = "CARD"

ALL_ENTITY_TYPES: frozenset[str] = frozenset(
    {AADHAAR, PAN, PHONE, UPI_ID, BANK_ACCOUNT, IFSC, CARD}
)

# Fast translation table to strip separators without regex overhead.
_STRIP_SEP_TABLE = str.maketrans("", "", " \t\r\n-./()")

# Standard payment card IIN prefixes (Visa, Mastercard, Amex, RuPay, Maestro, Discover).
_CARD_IIN_RE = re.compile(
    r"^(?:"
    r"4\d{12}(?:\d{3})?"
    r"|5[1-5]\d{14}"
    r"|2(?:2[2-9]|[3-6]\d|7[01])\d{12}"
    r"|3[47]\d{13}"
    r"|(?:60|65|64[4-9]|81|82|508|353|356)\d{14}"
    r"|652[12]\d{12}"
    r"|(?:5018|5020|5038|5893|6304|6759|676[1-3])\d{8,15}"
    r")$"
)

# Precompiled fast guards.
_HAS_DIGIT_RE = re.compile(r"\d")
_HAS_ALPHA_RE = re.compile(r"[A-Za-z]")

# Zero-width & invisible characters commonly injected by chat apps or obfuscation.
_INVISIBLE_CHARS: frozenset[int] = frozenset(
    {0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x2060, 0xFEFF, 0x00AD}
)

# Unicode digit blocks mapped to ASCII '0'-'9'.
_DIGIT_TRANSLATION: dict[int, str] = {}
for _base in (0x0966, 0xFF10, 0x0660, 0x06F0):  # Devanagari, Full-width, Arabic-Indic, Ext Arabic
    for _offset in range(10):
        _DIGIT_TRANSLATION[_base + _offset] = chr(48 + _offset)
# Common Unicode dashes and spaces.
for _dash in (0x2010, 0x2011, 0x2012, 0x2013, 0x2014, 0x2015, 0x2212):
    _DIGIT_TRANSLATION[_dash] = "-"
for _sp in (0x00A0, 0x2002, 0x2003, 0x2009, 0x202F, 0x205F, 0x3000):
    _DIGIT_TRANSLATION[_sp] = " "

# Entity regexes (applied to normalized text).
# Note: digit candidates allow spaces/hyphens/dots between groups.
_UPI_RE = re.compile(
    r"(?<![A-Za-z0-9._%+\-])"
    r"([A-Za-z0-9][A-Za-z0-9._\-]{1,63}@[A-Za-z][A-Za-z0-9]{1,31})"
    r"(?![A-Za-z0-9.\-])"
)

_PAN_TIGHT_RE = re.compile(
    r"(?<![A-Za-z0-9])([A-Za-z]{5}[0-9]{4}[A-Za-z])(?![A-Za-z0-9])"
)
_PAN_LOOSE_RE = re.compile(
    r"(?<![A-Za-z0-9])([A-Za-z]{5}[\s\-]{1,2}[0-9]{4}[\s\-]{1,2}[A-Za-z])(?![A-Za-z0-9])"
)

_IFSC_TIGHT_RE = re.compile(
    r"(?<![A-Za-z0-9])([A-Za-z]{4}0[A-Za-z0-9]{6})(?![A-Za-z0-9])"
)
_IFSC_LOOSE_RE = re.compile(
    r"(?<![A-Za-z0-9])([A-Za-z]{4}[\s\-]0[A-Za-z0-9]{6})(?![A-Za-z0-9])"
)

# Indian phone numbers with optional country/trunk prefix and messy separators.
_PHONE_RE = re.compile(
    r"(?<![A-Za-z0-9])"
    r"("
    r"(?:(?:\(\s*\+?91\s*\)|(?:\+|00)?91)[\s\-./]*)?"
    r"(?:0[\s\-./]*)?"
    r"(?:"
    r"[6-9]\d{4}[\s\-./]?\d{5}"
    r"|[6-9]\d{3}[\s\-./]\d{3}[\s\-./]\d{3}"
    r"|[6-9]\d{2}[\s\-./]\d{3}[\s\-./]\d{4}"
    r"|[6-9]\d{2}[\s\-./]\d{4}[\s\-./]\d{3}"
    r"|[6-9]\d{1}[\s\-./]\d{4}[\s\-./]\d{4}"
    r"|[6-9]\d[\s\-./]\d{2}[\s\-./]\d{2}[\s\-./]\d{2}[\s\-./]\d{2}"
    r")"
    r")"
    r"(?![0-9@A-Za-z])"
)

# Aadhaar 12-digit grouped/ungrouped (must start with 2-9).
_AADHAAR_RE = re.compile(
    r"(?<![A-Za-z0-9])"
    r"([2-9]\d{3}(?:\s*[-.]\s*|\s{0,2})\d{4}(?:\s*[-.]\s*|\s{0,2})\d{4})"
    r"(?![0-9@])"
)

# Generic long numeric sequences (9-20 digits with optional separators) for cards & bank accounts.
_LONG_DIGITS_RE = re.compile(
    r"(?<![A-Za-z0-9])"
    r"(\d(?:[\s\-]?\d){8,19})"
    r"(?![0-9@])"
)

# Contextual Hinglish/English cue patterns (compiled once).
_AADHAAR_CUE_RE = re.compile(
    r"(?:aad+h+a+r|ad+h+a+r|uidai|\buid\b|aadh\b|adhr\b|ekyc|e-kyc|आधार)",
    re.IGNORECASE,
)
_PAN_CUE_RE = re.compile(
    r"(?:\bp\.?a\.?n\.?(?:\s*(?:card|no\.?|num(?:ber)?|id|details?))?\b|pancard|income\s*tax|पैन)",
    re.IGNORECASE,
)
_PHONE_CUE_RE = re.compile(
    r"(?:phone|phn|ph\.?|mob(?:ile)?|mbl|cell|contact|call|whatsapp|\bwa\b|dial|"
    r"ring|number|nmbr|nmb|num\b|tel\b|no\.?\s*[:\-]?\s*$|reach\s+me|ping\s+me|"
    r"text\s+me|msg\s+me|otp|फ़ोन|मोबाइल|नंबर)",
    re.IGNORECASE,
)
_UPI_CUE_RE = re.compile(
    r"(?:\bupi\b|\bvpa\b|g[\s\-]?pay|google\s*pay|phone\s*pe|paytm|bhim|bharat\s*pe|"
    r"pay\s+(?:kar|kro|karo|to|on)|bhej\w*|refund|transfer|send\s+(?:rs|inr|money|paise|₹)|"
    r"यूपीआई)",
    re.IGNORECASE,
)
_BANK_CUE_RE = re.compile(
    r"(?:\ba/?c\b|\bacc(?:t|ount)?\b|bank|khata|khate|savings?|current\s+acc|"
    r"neft|rtgs|imps|beneficiary|passbook|cheque|salary\s+acc|account\s*(?:no|num|number)|"
    r"acc\s*(?:no|num|number)|ac\s*(?:no|num|number)|खाता)",
    re.IGNORECASE,
)
_IFSC_CUE_RE = re.compile(r"(?:\bifsc\b|\bifs\b|branch\s*code|bank\s*code)", re.IGNORECASE)
_CARD_CUE_RE = re.compile(
    r"(?:\bcard\b|debit|credit|visa|master\s*card|rupay|amex|\batm\b|\bcvv\b)",
    re.IGNORECASE,
)

# Immediate-prefix negative cues (only last ~24 chars before candidate) to cut false positives
# on order IDs, invoices, tracking IDs, UTRs, timestamps, etc.
_NEGATIVE_PREFIX_RE = re.compile(
    r"(?:\border(?:\s*(?:id|no\.?|num(?:ber)?))?|\bord\b|\binv(?:oice)?(?:\s*(?:no\.?|id))?|"
    r"\bticket(?:\s*(?:id|no\.?))?|\btkt\b|\btxn(?:\s*id)?|\btransaction(?:\s*id)?|"
    r"\butr(?:\s*(?:no\.?|id))?|\bpnr\b|\bawb\b|\btracking(?:\s*(?:id|no\.?))?|"
    r"\bbooking(?:\s*(?:id|ref|no\.?))?|\breceipt(?:\s*no\.?)?|\bsku\b|\bcase(?:\s*(?:id|no\.?))?|"
    r"\bcomplaint(?:\s*(?:id|no\.?))?|\bemp(?:loyee)?\s*id|\bgst(?:in)?\b|\bref(?:erence)?\s*(?:id|no\.?)?)"
    r"[\s:#\-=>]*$",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class PIIMatch:
    """A single detected PII span mapped to the original input text."""

    entity_type: str
    value: str
    start: int
    end: int
    confidence: float
    validator: str


def _normalize_with_map(text: str) -> tuple[str, list[int] | None]:
    """Normalize invisible chars, Unicode digits/dashes/spaces while tracking offsets.

    Returns `(normalized, index_map)` where `index_map` is `None` when text is
    pure ASCII (zero-allocation fast path).
    """
    if text.isascii():
        return text, None

    out: list[str] = []
    idx_map: list[int] = []
    for i, ch in enumerate(text):
        cp = ord(ch)
        if cp in _INVISIBLE_CHARS:
            continue
        mapped = _DIGIT_TRANSLATION.get(cp)
        if mapped is not None:
            out.append(mapped)
        else:
            out.append(ch)
        idx_map.append(i)
    return "".join(out), idx_map


def _map_span(start: int, end: int, idx_map: list[int] | None, orig_len: int) -> tuple[int, int]:
    """Map normalized `[start, end)` indices back to the original string."""
    if idx_map is None:
        return start, end
    if start >= len(idx_map):
        return orig_len, orig_len
    orig_start = idx_map[start]
    # End is exclusive: include trailing original char of last matched normalized char.
    last_idx = max(start, min(end - 1, len(idx_map) - 1))
    orig_end = idx_map[last_idx] + 1
    return orig_start, orig_end


def _window(text: str, start: int, end: int, radius: int = 44) -> str:
    return text[max(0, start - radius) : min(len(text), end + radius)]


def _prefix(text: str, start: int, width: int = 28) -> str:
    return text[max(0, start - width) : start]


class PIIDetector:
    """Thread-safe, stateless, high-speed Indian PII detector."""

    __slots__ = ("min_confidence", "enabled_types")

    def __init__(
        self,
        min_confidence: float = 0.55,
        enabled_types: Iterable[str] | None = None,
    ) -> None:
        self.min_confidence = min_confidence
        self.enabled_types = (
            frozenset(enabled_types) if enabled_types is not None else ALL_ENTITY_TYPES
        )

    def detect(self, text: str) -> list[PIIMatch]:
        """Return non-overlapping PII matches sorted by original start offset."""
        if not text:
            return []

        norm, idx_map = _normalize_with_map(text)
        orig_len = len(text)
        has_digits = _HAS_DIGIT_RE.search(norm) is not None
        has_alpha = _HAS_ALPHA_RE.search(norm) is not None
        has_at = "@" in norm

        if not has_digits and not has_at:
            return []

        candidates: list[PIIMatch] = []
        enabled = self.enabled_types
        min_conf = self.min_confidence

        # Precompute message-level IFSC / Bank cues (cheap single scan only if digits exist).
        has_ifsc_in_msg = False

        # 1. UPI IDs (fast-guarded by `@` in text).
        if has_at and UPI_ID in enabled:
            for m in _UPI_RE.finditer(norm):
                raw = m.group(1)
                # Trim trailing punctuation that shouldn't stay in span.
                s, e = m.start(1), m.end(1)
                ctx = _window(norm, s, e, 40)
                has_upi_ctx = _UPI_CUE_RE.search(ctx) is not None
                ok, known_handle = is_valid_upi(raw, has_upi_context=has_upi_ctx)
                if not ok:
                    continue
                conf = 0.96 if known_handle else 0.78
                if known_handle and has_upi_ctx:
                    conf = 0.99
                if conf >= min_conf:
                    os_, oe_ = _map_span(s, e, idx_map, orig_len)
                    candidates.append(
                        PIIMatch(UPI_ID, text[os_:oe_], os_, oe_, conf, "upi_handle" if known_handle else "upi_context")
                    )

        # 2. PAN numbers.
        if has_alpha and has_digits and PAN in enabled:
            seen_pan: set[tuple[int, int]] = set()
            for m in _PAN_TIGHT_RE.finditer(norm):
                raw = m.group(1)
                s, e = m.start(1), m.end(1)
                fmt_ok, strict_ok = is_valid_pan(raw)
                if not fmt_ok:
                    continue
                has_pan_ctx = _PAN_CUE_RE.search(_window(norm, s, e, 44)) is not None
                if strict_ok:
                    conf = 0.98 if has_pan_ctx else 0.91
                    validator = "pan_strict"
                elif has_pan_ctx:
                    conf = 0.74
                    validator = "pan_context"
                else:
                    continue
                if conf >= min_conf:
                    os_, oe_ = _map_span(s, e, idx_map, orig_len)
                    seen_pan.add((s, e))
                    candidates.append(PIIMatch(PAN, text[os_:oe_], os_, oe_, conf, validator))

            # Loose spaced/dashed PAN only when PAN context cue is nearby.
            if _PAN_CUE_RE.search(norm):
                for m in _PAN_LOOSE_RE.finditer(norm):
                    s, e = m.start(1), m.end(1)
                    if any(not (e <= ps or s >= pe) for ps, pe in seen_pan):
                        continue
                    compact = m.group(1).translate(_STRIP_SEP_TABLE)
                    fmt_ok, strict_ok = is_valid_pan(compact)
                    if not fmt_ok:
                        continue
                    has_pan_ctx = _PAN_CUE_RE.search(_window(norm, s, e, 48)) is not None
                    if not has_pan_ctx:
                        continue
                    conf = 0.92 if strict_ok else 0.70
                    if conf >= min_conf:
                        os_, oe_ = _map_span(s, e, idx_map, orig_len)
                        candidates.append(PIIMatch(PAN, text[os_:oe_], os_, oe_, conf, "pan_loose"))

        # Precompute bank cue presence once (reused for loose IFSC + bank accounts).
        msg_has_bank_word = (_BANK_CUE_RE.search(norm) is not None) if has_digits else False

        # 3. IFSC codes.
        if has_alpha and has_digits and IFSC in enabled:
            has_ifsc_cue_msg = _IFSC_CUE_RE.search(norm) is not None
            for m in _IFSC_TIGHT_RE.finditer(norm):
                raw = m.group(1)
                s, e = m.start(1), m.end(1)
                fmt_ok, known_bank = is_valid_ifsc(raw)
                if not fmt_ok:
                    continue
                has_ifsc_ctx = has_ifsc_cue_msg and (_IFSC_CUE_RE.search(_window(norm, s, e, 44)) is not None)
                if known_bank:
                    conf = 0.99 if has_ifsc_ctx else 0.94
                    validator = "ifsc_known_bank"
                elif has_ifsc_ctx:
                    conf = 0.85
                    validator = "ifsc_context"
                else:
                    continue
                has_ifsc_in_msg = True
                if conf >= min_conf:
                    os_, oe_ = _map_span(s, e, idx_map, orig_len)
                    candidates.append(PIIMatch(IFSC, text[os_:oe_], os_, oe_, conf, validator))

            if has_ifsc_cue_msg or msg_has_bank_word:
                for m in _IFSC_LOOSE_RE.finditer(norm):
                    s, e = m.start(1), m.end(1)
                    compact = m.group(1).translate(_STRIP_SEP_TABLE)
                    fmt_ok, known_bank = is_valid_ifsc(compact)
                    if not fmt_ok:
                        continue
                    has_local_ifsc = has_ifsc_cue_msg and (_IFSC_CUE_RE.search(_window(norm, s, e, 44)) is not None)
                    if not has_local_ifsc and not (known_bank and msg_has_bank_word):
                        continue
                    has_ifsc_in_msg = True
                    conf = 0.92 if known_bank else 0.76
                    if conf >= min_conf:
                        os_, oe_ = _map_span(s, e, idx_map, orig_len)
                        candidates.append(PIIMatch(IFSC, text[os_:oe_], os_, oe_, conf, "ifsc_loose"))

        # Track whether message has bank context (speeds up bank account detection).
        msg_has_bank_ctx = has_ifsc_in_msg or msg_has_bank_word

        # 4. Aadhaar numbers (12 digits with Verhoeff checksum / strong Aadhaar cue).
        if has_digits and AADHAAR in enabled:
            for m in _AADHAAR_RE.finditer(norm):
                s, e = m.start(1), m.end(1)
                raw = m.group(1)
                digits = strip_to_digits(raw)
                fmt_ok, verhoeff_ok = is_valid_aadhaar_digits(digits)
                if not fmt_ok:
                    continue
                pref = _prefix(norm, s, 26)
                is_neg = _NEGATIVE_PREFIX_RE.search(pref) is not None
                ctx = _window(norm, s, e, 48)
                has_aadh_ctx = _AADHAAR_CUE_RE.search(ctx) is not None
                has_bank_ctx = _BANK_CUE_RE.search(pref) is not None
                has_phone_prefix = digits.startswith("91") and digits[2] in "6789" and " " not in raw and "-" not in raw

                if verhoeff_ok:
                    if has_bank_ctx and not has_aadh_ctx:
                        continue
                    if is_neg and not has_aadh_ctx:
                        continue
                    if has_phone_prefix and not has_aadh_ctx:
                        continue
                    conf = 0.99 if has_aadh_ctx else 0.89
                    validator = "verhoeff"
                elif has_aadh_ctx and not is_neg:
                    # Handle typos in user-entered Aadhaar when explicitly labeled.
                    conf = 0.78
                    validator = "aadhaar_context"
                else:
                    continue

                if conf >= min_conf:
                    os_, oe_ = _map_span(s, e, idx_map, orig_len)
                    candidates.append(PIIMatch(AADHAAR, text[os_:oe_], os_, oe_, conf, validator))

        # 5. Indian mobile phone numbers.
        if has_digits and PHONE in enabled:
            for m in _PHONE_RE.finditer(norm):
                s, e = m.start(1), m.end(1)
                raw = m.group(1)
                # Ensure not immediately followed by `@` (part of phone-based UPI ID) or
                # preceded/followed by digits separated by `-` indicating longer account number.
                if e < len(norm) and norm[e] == "@":
                    continue
                digits = strip_to_digits(raw)
                if not is_valid_indian_phone(digits):
                    continue
                has_cc = raw.lstrip().startswith(("+91", "(+91", "( +91", "0091")) or (
                    len(digits) == 12 and digits.startswith("91")
                )
                has_trunk = len(digits) == 11 and digits.startswith("0")
                pref = _prefix(norm, s, 26)
                is_neg = _NEGATIVE_PREFIX_RE.search(pref) is not None
                ctx = _window(norm, s, e, 44)
                has_phone_ctx = _PHONE_CUE_RE.search(ctx) is not None
                has_bank_pref = _BANK_CUE_RE.search(pref) is not None
                has_sep = any(ch in raw for ch in (" ", "-", "."))

                if is_neg and not has_cc and not has_phone_ctx:
                    continue
                if has_bank_pref and not has_cc and not has_phone_ctx:
                    continue
                # If a bare 10-digit number is immediately preceded by digits+dash (part of account), skip.
                if s >= 2 and norm[s - 1] in "- " and norm[s - 2].isdigit() and not has_cc:
                    continue

                if has_cc:
                    conf = 0.98 if has_phone_ctx else 0.93
                    validator = "phone_in_cc"
                elif has_phone_ctx:
                    conf = 0.94
                    validator = "phone_context"
                elif has_trunk or has_sep:
                    conf = 0.80
                    validator = "phone_formatted"
                else:
                    # Bare 10-digit Indian mobile starting with 6-9 with no negative prefix.
                    conf = 0.72
                    validator = "phone_bare"

                if conf >= min_conf:
                    os_, oe_ = _map_span(s, e, idx_map, orig_len)
                    candidates.append(PIIMatch(PHONE, text[os_:oe_], os_, oe_, conf, validator))

        # 6. Payment cards (Luhn) & Bank account numbers (context-aware).
        if has_digits and (CARD in enabled or (BANK_ACCOUNT in enabled and msg_has_bank_ctx)):
            for m in _LONG_DIGITS_RE.finditer(norm):
                s, e = m.start(1), m.end(1)
                raw = m.group(1)
                digits = raw if raw.isascii() and raw.isdigit() else strip_to_digits(raw)
                n_dig = len(digits)
                pref = _prefix(norm, s, 30)
                ctx = _window(norm, s, e, 48)
                is_neg = _NEGATIVE_PREFIX_RE.search(pref) is not None
                has_pref_bank = _BANK_CUE_RE.search(pref) is not None

                # Payment card check (13-19 digits + Luhn + IIN or explicit card cue).
                if CARD in enabled and 13 <= n_dig <= 19 and luhn_check(digits):
                    has_pref_card = _CARD_CUE_RE.search(pref) is not None
                    has_card_ctx = has_pref_card or (
                        not has_pref_bank and (_CARD_CUE_RE.search(ctx) is not None)
                    )
                    is_card_iin = _CARD_IIN_RE.match(digits) is not None
                    # Never let a coincidental Luhn pass steal an explicitly labeled bank account.
                    if has_pref_card or (not has_pref_bank and (has_card_ctx or (is_card_iin and not is_neg))):
                        conf = 0.97 if has_card_ctx else 0.88
                        if conf >= min_conf:
                            os_, oe_ = _map_span(s, e, idx_map, orig_len)
                            candidates.append(
                                PIIMatch(CARD, text[os_:oe_], os_, oe_, conf, "luhn")
                            )
                        continue

                # Bank account check (9-18 digits, requires bank/IFSC context).
                if BANK_ACCOUNT in enabled and msg_has_bank_ctx and is_plausible_bank_account(digits):
                    has_local_bank = _BANK_CUE_RE.search(ctx) is not None
                    if is_neg and not has_pref_bank:
                        continue
                    if not has_local_bank and not has_ifsc_in_msg:
                        continue
                    # Don't steal a phone number with +91 prefix or an Aadhaar with Aadhaar cue.
                    if s >= 1 and norm[s - 1] == "+":
                        continue
                    if n_dig == 10 and digits[0] in "6789" and _PHONE_CUE_RE.search(pref) and not has_pref_bank:
                        continue
                    if n_dig == 12 and _AADHAAR_CUE_RE.search(pref) and not has_pref_bank:
                        continue
                    if has_pref_bank:
                        conf = 0.95
                        validator = "bank_prefix_ctx"
                    elif has_local_bank and has_ifsc_in_msg:
                        conf = 0.93
                        validator = "bank_ifsc_ctx"
                    elif has_local_bank and n_dig >= 11:
                        conf = 0.86
                        validator = "bank_local_ctx"
                    elif has_ifsc_in_msg and n_dig >= 11:
                        conf = 0.81
                        validator = "bank_with_ifsc"
                    else:
                        conf = 0.68
                        validator = "bank_short_ctx"
                    if conf >= min_conf:
                        os_, oe_ = _map_span(s, e, idx_map, orig_len)
                        candidates.append(
                            PIIMatch(BANK_ACCOUNT, text[os_:oe_], os_, oe_, conf, validator)
                        )

        return _resolve_overlaps(candidates)


# Entity priority tie-breaker when two candidates have identical confidence and span length.
_PRIORITY: dict[str, int] = {
    UPI_ID: 7,
    IFSC: 6,
    PAN: 6,
    CARD: 5,
    AADHAAR: 4,
    BANK_ACCOUNT: 3,
    PHONE: 2,
}


def _resolve_overlaps(candidates: list[PIIMatch]) -> list[PIIMatch]:
    """Select highest-confidence, widest non-overlapping spans."""
    if len(candidates) <= 1:
        return candidates

    # UPI IDs must always beat a PHONE/BANK_ACCOUNT nested inside `9876543210@paytm`.
    candidates.sort(
        key=lambda c: (
            0 if c.entity_type == UPI_ID else 1,
            -c.confidence,
            -(c.end - c.start),
            -_PRIORITY.get(c.entity_type, 0),
            c.start,
        )
    )
    accepted: list[PIIMatch] = []
    for cand in candidates:
        overlaps = False
        for keep in accepted:
            if not (cand.end <= keep.start or cand.start >= keep.end):
                overlaps = True
                break
        if not overlaps:
            accepted.append(cand)
    accepted.sort(key=lambda c: c.start)
    return accepted


def mask_text(
    text: str,
    matches: list[PIIMatch],
    replacement_fn=None,
) -> str:
    """Replace matched spans in `text` from right to left using `replacement_fn`."""
    if not matches:
        return text
    parts: list[str] = []
    cursor = 0
    for m in matches:
        if m.start < cursor:
            continue
        parts.append(text[cursor : m.start])
        if replacement_fn is None:
            parts.append(f"[{m.entity_type}]")
        else:
            parts.append(replacement_fn(m))
        cursor = m.end
    parts.append(text[cursor:])
    return "".join(parts)
