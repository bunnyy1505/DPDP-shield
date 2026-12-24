"""Reproducible generator for the 300-message messy Hinglish PII evaluation set.

All Aadhaar, PAN, phone, UPI, bank account, IFSC, and card values are 100%
synthetic (random seed fixed for reproducibility). Checksummed Aadhaar/Card
numbers are synthetically constructed so zero real individuals' data is used.
"""

from __future__ import annotations

import json
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from dpdp_shield.validators import compute_luhn_check_digit, compute_verhoeff_check_digit

NAMES = [
    "rahul", "amit", "priya", "neha", "rohit", "vikas", "meera", "suresh",
    "kiran", "deepak", "ankit", "tanya", "pooja", "arjun", "kavita", "ravi",
    "sunita", "manish", "divya", "gaurav", "nisha", "sanjay", "rekha", "tarun",
    "shreya", "varun", "swati", "nitin", "anjali", "kunal", "isha", "vivek",
]
SURNAMES = ["sharma", "verma", "patel", "gupta", "singh", "kumar", "yadav", "joshi", "nair", "reddy", "khan", "desai"]
UPI_HANDLES = [
    "ybl", "ibl", "axl", "okaxis", "okhdfcbank", "okicici", "oksbi", "paytm",
    "ptyes", "ptaxis", "ptsbi", "pthdfc", "upi", "apl", "rapl", "sbi", "icici",
    "hdfcbank", "kotak", "barodampay", "waicici", "cred", "jupiteraxis", "fbl",
    "idfcbank", "yesbank", "airtel", "bhim", "freecharge", "ikwik",
]
BANK_CODES = [
    ("SBIN", 11), ("HDFC", 14), ("ICIC", 12), ("UTIB", 15), ("KKBK", 10),
    ("PUNB", 16), ("BARB", 14), ("CNRB", 13), ("UBIN", 15), ("IDFB", 11),
    ("YESB", 15), ("INDB", 12), ("MAHB", 11), ("BKID", 15),
]
DEVANAGARI_DIGITS = str.maketrans("0123456789", "०१२३४५६७८९")


def make_aadhaar(rng: random.Random) -> str:
    body = str(rng.randint(2, 9)) + "".join(str(rng.randint(0, 9)) for _ in range(10))
    return body + compute_verhoeff_check_digit(body)


def format_aadhaar(d: str, style: int) -> str:
    if style == 0:
        return f"{d[:4]} {d[4:8]} {d[8:]}"
    if style == 1:
        return f"{d[:4]}-{d[4:8]}-{d[8:]}"
    if style == 2:
        return d
    if style == 3:
        return f"{d[:4]}.{d[4:8]}.{d[8:]}"
    if style == 4:
        return f"{d[:4]}  {d[4:8]}-{d[8:]}"
    if style == 5:
        return f"{d[:4]} {d[4:8]} {d[8:]}".translate(DEVANAGARI_DIGITS)
    if style == 6:
        return f"{d[:4]}\u200b {d[4:8]}\u200b {d[8:]}"
    return f"{d[:4]} - {d[4:8]} - {d[8:]}"


def make_pan(rng: random.Random) -> str:
    letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    entity_codes = "PCHFTB"
    p = (
        "".join(rng.choice(letters) for _ in range(3))
        + rng.choice(entity_codes)
        + rng.choice(letters)
        + "".join(str(rng.randint(0, 9)) for _ in range(4))
        + rng.choice(letters)
    )
    return p


def format_pan(pan: str, style: int) -> str:
    if style == 0:
        return pan
    if style == 1:
        return pan.lower()
    if style == 2:
        return pan[:5].lower() + pan[5:9] + pan[9].lower()
    if style == 3:
        return f"{pan[:5]} {pan[5:9]} {pan[9]}"
    return f"{pan[:5]}-{pan[5:9]}-{pan[9]}"


def make_phone(rng: random.Random) -> str:
    return rng.choice("6789") + "".join(str(rng.randint(0, 9)) for _ in range(9))


def format_phone(p: str, style: int) -> str:
    if style == 0:
        return p
    if style == 1:
        return f"+91 {p[:5]} {p[5:]}"
    if style == 2:
        return f"+91-{p}"
    if style == 3:
        return f"0{p}"
    if style == 4:
        return f"91{p}"
    if style == 5:
        return f"{p[:5]}-{p[5:]}"
    if style == 6:
        return f"(+91) {p[:5]} {p[5:]}"
    if style == 7:
        return f"{p[:3]} {p[3:6]} {p[6:]}"
    if style == 8:
        return f"0091 {p[:5]} {p[5:]}"
    if style == 9:
        return f"{p[:5]}.{p[5:]}"
    return f"{p[:4]} {p[4:7]} {p[7:]}"


def make_upi(rng: random.Random) -> str:
    handle = rng.choice(UPI_HANDLES)
    mode = rng.randint(0, 4)
    if mode == 0:
        local = f"{rng.choice(NAMES)}.{rng.choice(SURNAMES)}"
    elif mode == 1:
        local = f"{rng.choice(NAMES)}{rng.randint(1, 999)}"
    elif mode == 2:
        local = make_phone(rng)
    elif mode == 3:
        local = f"{rng.choice(NAMES)}_{rng.choice(SURNAMES)[:4]}"
    else:
        local = f"{rng.choice(NAMES)}-{rng.randint(10, 99)}"
    upi = f"{local}@{handle}"
    return upi.upper() if rng.random() < 0.12 else upi


def make_bank_and_ifsc(rng: random.Random) -> tuple[str, str]:
    prefix, length = rng.choice(BANK_CODES)
    # Ensure first digit not 00000 and plausible diversity.
    acct = str(rng.randint(1, 9)) + "".join(str(rng.randint(0, 9)) for _ in range(length - 1))
    branch = "".join(rng.choice("0123456789") for _ in range(6))
    ifsc = f"{prefix}0{branch}"
    return acct, ifsc


def make_card(rng: random.Random) -> str:
    prefix = rng.choice(["4", "51", "52", "55", "60", "65"])
    body = prefix + "".join(str(rng.randint(0, 9)) for _ in range(15 - len(prefix)))
    return body + compute_luhn_check_digit(body)


def generate(seed: int = 20270513) -> list[dict]:
    rng = random.Random(seed)
    items: list[dict] = []
    idx = 0

    def add(category: str, text: str, entities: list[tuple[str, str]]) -> None:
        nonlocal idx
        idx += 1
        items.append(
            {
                "id": f"h_{idx:03d}",
                "category": category,
                "text": text,
                "entities": [{"entity_type": t, "value": v} for t, v in entities],
            }
        )

    # 1. 60 Aadhaar messages
    aadh_templates = [
        "bhai mera aadhaar number {a} hai kyc ke liye check kr lo",
        "Sir adhar card no: {a}, pls update fast",
        "ye lo mera adhaar - {a}. verify kar do na",
        "Mera UIDAI no {a} link nahi ho raha bank se",
        "aadh: {a}\nplz approve ekyc today",
        "Haanji aadhar {a} bhej diya, mil gaya?",
        "Bro mere papa ka आधार नंबर {a} hai",
        "KYC pending h yaar, aadhaar {a} dala tha par error aa raha",
        "my uid is {a}, kindly check status asap",
        "please link this aadhaar no. {a} with my savings",
        "sirf {a} ye wala hi valid hai bhai",
        "Arre galti se purana adhr {a} dal diya tha!",
    ]
    for i in range(60):
        raw = make_aadhaar(rng)
        style = i % 8
        formatted = format_aadhaar(raw, style)
        tpl = aadh_templates[i % len(aadh_templates)]
        # Make a few typos in the label or lowercase noise.
        txt = tpl.format(a=formatted)
        if i % 9 == 0:
            txt = txt.replace("aadhaar", "aadhar").upper()
        add("aadhaar", txt, [("AADHAAR", formatted)])

    # 2. 50 PAN messages
    pan_templates = [
        "mera pan card number {p} hai",
        "Bhai PAN: {p}, itr file kar do plz",
        "Sir pancard {p} verify nahi ho raha app pe",
        "pan no. {p} dala h lekin name mismatch dikha raha",
        "Yaar mera पैन {p} update krna h kyc mein",
        "income tax ke liye ye lo mera pan {p}",
        "p.a.n card {p} — check if active?",
        "my pan number is {p}, thx!",
        "Bro {p} sahi PAN format hai kya?",
        "PAN details bhej raha hu: {p}, jaldi dekho",
    ]
    for i in range(50):
        raw = make_pan(rng)
        style = i % 5
        formatted = format_pan(raw, style)
        tpl = pan_templates[i % len(pan_templates)]
        txt = tpl.format(p=formatted)
        add("pan", txt, [("PAN", formatted)])

    # 3. 55 Phone messages
    phone_templates = [
        "mera phone number {ph} hai call kr lena",
        "Whatsapp me on {ph} pls bhai",
        "Sir mera mobile no {ph} change kar do",
        "OTP nahi aa raha {ph} pe!!",
        "call kar dena {ph} sham 6 baje ke baad",
        "my contact num: {ph}, thx",
        "yaar naya nmbr {ph} h save kr lo",
        "mera फ़ोन नंबर {ph} register kro",
        "ping me at {ph} when refund starts",
        "delivery wale ko mera no {ph} de dena",
        "Arre {ph} par message karo na, yaha net slow h",
    ]
    for i in range(55):
        raw = make_phone(rng)
        style = i % 11
        formatted = format_phone(raw, style)
        tpl = phone_templates[i % len(phone_templates)]
        txt = tpl.format(ph=formatted)
        add("phone", txt, [("PHONE", formatted)])

    # 4. 55 UPI ID messages
    upi_templates = [
        "bhai refund {u} pe bhej dena",
        "GPay id: {u}, jaldi transfer kro plz",
        "mera upi {u} h bhai, paise receive nahi hue",
        "Pay kar do is VPA par -> {u}",
        "PhonePe se {u} pe 500 bheje the pending h",
        "Paytm upi id {u} check kr lo ek baar",
        "bhej do yaar {u} pe, cash nahi hai mere paas",
        "Sir my UPI handle is ({u}). Kindly process refund.",
        "Yaar यूपीआई आईडी {u} galat dikha rha h!",
        "Send Rs 1200 to {u}, thx bro",
        "is it ok if I pay on {u}?",
    ]
    for i in range(55):
        u = make_upi(rng)
        tpl = upi_templates[i % len(upi_templates)]
        txt = tpl.format(u=u)
        add("upi", txt, [("UPI_ID", u)])

    # 5. 40 Bank details messages (account + IFSC)
    bank_templates = [
        "mera bank account no {acc} aur ifsc {ifsc} hai refund bhej do",
        "NEFT kar do bhai A/C: {acc}, IFSC: {ifsc}",
        "Sir khata number {acc} hai aur branch code {ifsc}",
        "Acc num {acc} | IFSC {ifsc} | savings account",
        "salary account {acc} (ifsc code {ifsc}) update krna h",
        "IMPS details: ac no {acc}, {ifsc} check please",
        "mera खाता {acc} hai bank me, ifsc {ifsc}",
        "Please transfer to bank a/c {acc}, ifsc {ifsc} asap",
    ]
    for i in range(40):
        acc, ifsc = make_bank_and_ifsc(rng)
        # Messy variations: spaced IFSC, lowercase IFSC, grouped account number.
        disp_acc = acc if i % 3 != 0 else f"{acc[:4]} {acc[4:8]} {acc[8:]}"
        disp_ifsc = ifsc
        if i % 5 == 0:
            disp_ifsc = ifsc.lower()
        elif i % 7 == 0:
            disp_ifsc = f"{ifsc[:4]} {ifsc[4:]}"
        if i % 8 == 0:
            # Account-only message (no IFSC).
            txt = f"bhai mera bank account number {disp_acc} hai check kar lo"
            add("bank", txt, [("BANK_ACCOUNT", disp_acc)])
        else:
            tpl = bank_templates[i % len(bank_templates)]
            txt = tpl.format(acc=disp_acc, ifsc=disp_ifsc)
            add("bank", txt, [("BANK_ACCOUNT", disp_acc), ("IFSC", disp_ifsc)])

    # 6. 15 Multi-PII chaotic KYC dumps
    for i in range(15):
        name = rng.choice(NAMES).title()
        aadh = format_aadhaar(make_aadhaar(rng), i % 4)
        pan = format_pan(make_pan(rng), i % 3)
        ph = format_phone(make_phone(rng), i % 6)
        upi = make_upi(rng)
        acc, ifsc = make_bank_and_ifsc(rng)
        if i % 3 == 0:
            card = make_card(rng)
            card_disp = f"{card[:4]} {card[4:8]} {card[8:12]} {card[12:]}"
            txt = (
                f"Hi bhai I am {name}. Full KYC:\n"
                f"Aadhaar: {aadh}\nPAN: {pan}\nMob: {ph}\n"
                f"Card: {card_disp} (debit)\nUPI: {upi}"
            )
            add(
                "multi_pii",
                txt,
                [
                    ("AADHAAR", aadh),
                    ("PAN", pan),
                    ("PHONE", ph),
                    ("CARD", card_disp),
                    ("UPI_ID", upi),
                ],
            )
        else:
            txt = (
                f"Sir mera sab detail le lo — name {name}, aadhar {aadh}, pan {pan}, "
                f"whatsapp {ph}, upi {upi}, bank a/c {acc}, ifsc {ifsc}"
            )
            add(
                "multi_pii",
                txt,
                [
                    ("AADHAAR", aadh),
                    ("PAN", pan),
                    ("PHONE", ph),
                    ("UPI_ID", upi),
                    ("BANK_ACCOUNT", acc),
                    ("IFSC", ifsc),
                ],
            )

    # 7. 25 Hard Negative / Trap messages (ZERO PII!)
    negatives = [
        "bhai mera order id 9876543210 abhi tak dispatch nahi hua",
        "invoice no 123456789012 ka pdf bhej do pls",
        "txn id 876543210987 fail ho gaya refund kab milega",
        "UTR 412345678901 check karo bhai paise kate h",
        "Mera tracking id 9988776655 hai courier ka",
        "Email support@gmail.com pe screenshot bhej diya hai",
        "rahul.verma@yahoo.com par invoice forward kar do",
        "contact hr@company.co.in for onboarding help",
        "mera email amit99@outlook.com hai update kr do",
        "aaj bill amount Rs 45,000 aya hai total",
        "PIN code 560001 me delivery available hai kya?",
        "OTP 482910 expire ho gaya naya bhejo",
        "ticket id 7894561230 pending hai 3 din se",
        "AWB 7123456789 track nahi ho raha site par",
        "booking ref 6543219870 confirm hui kya?",
        "bhai kal sham 5 baje milte hai office mein",
        "yaar app bohot slow chal rha h update kab aayega",
        "complaint no 8123456789 close mat karna pls",
        "receipt no 9123456789012 download nahi ho rahi",
        "DPDP Act ka compliance deadline 13 May 2027 hai!",
        "mere laptop ka serial code AB12345XYZ hai",
        "price INR 12999 hai ya GST extra lagega?",
        "hello sir kaise ho, aaj meeting hai kya?",
        "employee id 2024567890 activate nahi hui",
        "test@protonmail.com aur ops@icloud.com dono ko cc kr dena",
    ]
    for txt in negatives:
        add("hard_negative", txt, [])

    assert len(items) == 300, f"Expected 300 messages, got {len(items)}"
    return items


def main() -> None:
    out_path = Path(__file__).resolve().parent / "hinglish_300.jsonl"
    dataset = generate()
    with out_path.open("w", encoding="utf-8") as f:
        for row in dataset:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
    print(f"Wrote {len(dataset)} messages to {out_path}")


if __name__ == "__main__":
    main()
