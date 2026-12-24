"""Fast, pure-stdlib structural and checksum validators for Indian PII."""

from __future__ import annotations

# Verhoeff dihedral group D5 multiplication table (immutable tuple-of-tuples for speed).
_VERHOEFF_D: tuple[tuple[int, ...], ...] = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)

_VERHOEFF_P: tuple[tuple[int, ...], ...] = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)

_VERHOEFF_INV: tuple[int, ...] = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)

# Valid 4th-character holder codes defined by the Income Tax Department of India.
PAN_ENTITY_CODES: frozenset[str] = frozenset("ABCFGHLJPT")

# Common NPCI/PSP/Bank UPI handles (lowercase). NPCI handles contain no dots.
KNOWN_UPI_HANDLES: frozenset[str] = frozenset(
    {
        # PhonePe
        "ybl", "ibl", "axl",
        # Google Pay
        "okaxis", "okhdfcbank", "okicici", "oksbi",
        # Paytm
        "paytm", "ptyes", "ptaxis", "ptsbi", "pthdfc",
        # BHIM & Generic
        "upi", "bhim", "bharatpe", "postbank",
        # Amazon Pay
        "apl", "rapl", "yapl",
        # WhatsApp Pay
        "waicici", "wahdfcbank", "wasbi", "waaxis",
        # Major Banks
        "sbi", "icici", "hdfcbank", "axisbank", "axisb", "kotak", "kmbl", "pnb",
        "barodampay", "bob", "cnrb", "canarabank", "unionbank", "uboi", "indianbank",
        "indus", "federal", "fbl", "idfcbank", "idfcfirst", "yesbank", "yesg", "yescurie",
        "aubank", "rbl", "bandhan", "sib", "kvb", "dbs", "hsbc", "citi", "sc",
        "cub", "tmb", "dlb", "iob", "boi", "idbi", "mahb", "bom", "psb", "uco",
        "kbl", "centralbank", "equitas", "ujjivan", "dcb", "jkb", "karnatakabank",
        "pockets", "imobile", "myicici", "baroda", "csb", "dcbbank", "suryoday",
        "jsb", "tjsb", "apgvb", "payzapp",
        # Fintech / Neo-banks / Wallets
        "cred", "fam", "fampay", "slice", "sliceaxis", "superyes", "naviaxis",
        "jupiteraxis", "fi", "ikwik", "mobikwik", "freecharge", "airtel",
        "mairtel", "jio", "pingpay", "abfspay", "bajaj", "timecosmos", "groww",
        "zerodha", "niyox", "onecard", "tata", "tatadigital", "bpunity", "nsdl",
        "airtelpaymentsbank", "shriram", "kotak811", "okbizaxis", "okbizicici",
        "okbizhdfc", "okbizsbi", "mvhdfcbank", "razorpay", "cashfree", "juspay",
        "phonepe", "gpay", "payu",
    }
)

# Frequently seen Indian bank 4-letter IFSC prefixes.
KNOWN_IFSC_PREFIXES: frozenset[str] = frozenset(
    {
        "SBIN", "HDFC", "ICIC", "UTIB", "KKBK", "PUNB", "BARB", "CNRB", "UBIN",
        "IDIB", "IOBA", "BKID", "CBIN", "MAHB", "UCBA", "PSIB", "IDFB", "YESB",
        "INDB", "FDRL", "RATN", "SIBL", "KVBL", "KARB", "CIUB", "TMBL", "CSBK",
        "DCBL", "DLXB", "DBSS", "SCBL", "HSBC", "CITI", "BDBL", "AUBL", "ESFB",
        "USFB", "UJVN", "AIRP", "IPOS", "PYTM", "JIOP", "NSPB", "IBKL", "JAKA",
        "SURY", "FINO", "CLBL", "NTBL", "TJSB", "SRCX", "NKGS",
    }
)

# Common generic English/domain words that should never match as UPI handles when
# someone writes something ambiguous like `name@localhost` or `foo@office`.
_NON_UPI_HANDLES: frozenset[str] = frozenset(
    {
        "localhost", "example", "test", "domain", "company", "office", "home",
        "gmail", "yahoo", "outlook", "hotmail", "protonmail", "icloud",
    }
)


def strip_to_digits(value: str) -> str:
    """Return only ASCII digits from `value`."""
    return "".join(ch for ch in value if "0" <= ch <= "9")


def verhoeff_check(digits: str) -> bool:
    """Validate a numeric string with the Verhoeff checksum."""
    if not digits or not digits.isascii() or not digits.isdigit():
        return False
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i & 7][ord(ch) - 48]]
    return c == 0


def compute_verhoeff_check_digit(payload: str) -> str:
    """Compute the trailing Verhoeff check digit for `payload` (digits only)."""
    c = 0
    for i, ch in enumerate(reversed(payload)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[(i + 1) & 7][ord(ch) - 48]]
    return str(_VERHOEFF_INV[c])


def luhn_check(digits: str) -> bool:
    """Validate a payment card number with the Luhn algorithm."""
    n = len(digits)
    if n < 13 or n > 19 or not digits.isascii() or not digits.isdigit():
        return False
    if len(set(digits)) == 1:
        return False
    total = 0
    double = False
    for ch in reversed(digits):
        d = ord(ch) - 48
        if double:
            d <<= 1
            if d > 9:
                d -= 9
        total += d
        double = not double
    return (total % 10) == 0


def compute_luhn_check_digit(payload: str) -> str:
    """Compute the trailing Luhn check digit for `payload`."""
    total = 0
    double = True
    for ch in reversed(payload):
        d = ord(ch) - 48
        if double:
            d <<= 1
            if d > 9:
                d -= 9
        total += d
        double = not double
    return str((10 - (total % 10)) % 10)


def is_valid_aadhaar_digits(digits: str) -> tuple[bool, bool]:
    """Return `(format_ok, checksum_ok)` for a candidate Aadhaar number."""
    if len(digits) != 12 or not digits.isascii() or not digits.isdigit():
        return False, False
    if digits[0] in ("0", "1"):
        return False, False
    if len(set(digits)) == 1:
        return False, False
    return True, verhoeff_check(digits)


def is_valid_pan(text: str) -> tuple[bool, bool]:
    """Return `(format_ok, strict_entity_ok)` for a candidate 10-char PAN."""
    clean = text.upper()
    if len(clean) != 10:
        return False, False
    if not (
        clean[:5].isascii()
        and clean[:5].isalpha()
        and clean[5:9].isascii()
        and clean[5:9].isdigit()
        and clean[9].isascii()
        and clean[9].isalpha()
    ):
        return False, False
    return True, clean[3] in PAN_ENTITY_CODES


def is_valid_indian_phone(digits: str) -> bool:
    """Validate an Indian mobile number (10 digits, optional 0 / 91 / 0091 prefix)."""
    if not digits.isascii() or not digits.isdigit():
        return False
    if len(digits) == 12 and digits.startswith("91"):
        local = digits[2:]
    elif len(digits) == 14 and digits.startswith("0091"):
        local = digits[4:]
    elif len(digits) == 11 and digits.startswith("0"):
        local = digits[1:]
    elif len(digits) == 10:
        local = digits
    else:
        return False
    if local[0] not in "6789":
        return False
    if len(set(local)) == 1:
        return False
    return True


def is_valid_ifsc(text: str) -> tuple[bool, bool]:
    """Return `(format_ok, known_bank_ok)` for an Indian IFSC code."""
    clean = text.upper()
    if len(clean) != 11:
        return False, False
    if not (
        clean[:4].isascii()
        and clean[:4].isalpha()
        and clean[4] == "0"
        and clean[5:].isascii()
        and clean[5:].isalnum()
    ):
        return False, False
    return True, clean[:4] in KNOWN_IFSC_PREFIXES


def is_valid_upi(text: str, has_upi_context: bool = False) -> tuple[bool, bool]:
    """Return `(is_upi, is_known_handle)` for a candidate `local@handle` string."""
    if text.count("@") != 1:
        return False, False
    local, handle = text.split("@", 1)
    if not local or not handle:
        return False, False
    # Reject email addresses / domains with dots in handle.
    if "." in handle:
        return False, False
    h_low = handle.lower()
    if h_low in _NON_UPI_HANDLES:
        return False, False
    if len(local) < 2 or len(local) > 256 or len(h_low) < 2 or len(h_low) > 64:
        return False, False
    if h_low in KNOWN_UPI_HANDLES:
        return True, True
    if has_upi_context and h_low.isalnum():
        return True, False
    return False, False


def is_plausible_bank_account(digits: str) -> bool:
    """Validate structural plausibility of an Indian bank account number."""
    n = len(digits)
    if n < 9 or n > 18 or not digits.isascii() or not digits.isdigit():
        return False
    if len(set(digits)) <= 2:
        return False
    # Reject obvious sequential ascending/descending dummies only if very short?
    # Keep real-looking numbers (e.g. 123456789012 is sometimes in test cases, so only block zeros).
    if digits.startswith("00000"):
        return False
    return True
