"""Checksum-aware validators for Indian identifiers.

Pattern matching alone gives many false positives (any 12-digit number looks
like an Aadhaar number). These validators also check the built-in checksums,
so a hit is much more likely to be a real identifier.
"""
import re

# Verhoeff tables (used by UIDAI for the last digit of an Aadhaar number)
_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6], [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4], [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2], [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]
_INV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]


def verhoeff_valid(num: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(num)):
        c = _D[c][_P[i % 8][int(ch)]]
    return c == 0


def verhoeff_digit(num: str) -> str:
    """Return the check digit to append to `num`."""
    c = 0
    for i, ch in enumerate(reversed(num)):
        c = _D[c][_P[(i + 1) % 8][int(ch)]]
    return str(_INV[c])


AADHAAR_RE = re.compile(r"(?<![\d])([2-9]\d{3})[ -]?(\d{4})[ -]?(\d{4})(?![\d])")
PAN_RE = re.compile(r"(?<![A-Z0-9])([A-Z]{3}[PCHFATBLJG][A-Z]\d{4}[A-Z])(?![A-Z0-9])")
GSTIN_RE = re.compile(r"(?<![A-Z0-9])(\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z])(?![A-Z0-9])")
MOBILE_RE = re.compile(r"(?<![\d+])(?:\+91[ -]?|0)?([6-9]\d{9})(?![\d])")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
UPI_RE = re.compile(r"(?<![\w.])([\w.-]{2,256}@(?:ok)?(?:axl|ybl|ibl|paytm|upi|sbi|icici|hdfcbank|axisbank|apl|okhdfcbank|okaxis|oksbi|okicici))(?![\w])", re.I)

_GST_CHARS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def gstin_valid(g: str) -> bool:
    total = 0
    for i, ch in enumerate(g[:14]):
        v = _GST_CHARS.index(ch) * (2 if i % 2 else 1)
        total += v // 36 + v % 36
    return _GST_CHARS[(36 - total % 36) % 36] == g[14]


def find_aadhaar(text):
    for m in AADHAAR_RE.finditer(text):
        num = "".join(m.groups())
        if verhoeff_valid(num):
            yield m.start(), num


def find_pan(text):
    for m in PAN_RE.finditer(text):
        yield m.start(), m.group(1)


def find_gstin(text):
    for m in GSTIN_RE.finditer(text):
        if gstin_valid(m.group(1)):
            yield m.start(), m.group(1)


def find_mobile(text):
    for m in MOBILE_RE.finditer(text):
        yield m.start(), m.group(1)


def find_email(text):
    for m in EMAIL_RE.finditer(text):
        e = m.group(0)
        if e.split("@")[1].lower() in ("example.com", "example.org", "test.com", "localhost"):
            continue
        yield m.start(), e


def find_upi(text):
    for m in UPI_RE.finditer(text):
        yield m.start(), m.group(1)


VALUE_FINDERS = {
    "aadhaar": find_aadhaar,
    "pan": find_pan,
    "gstin": find_gstin,
    "upi": find_upi,
    "mobile": find_mobile,
    "email": find_email,
}


def mask(kind: str, value: str) -> str:
    """Never print a full identifier in a report."""
    if kind == "aadhaar":
        return "XXXX XXXX " + value[-4:]
    if kind == "email":
        user, _, dom = value.partition("@")
        return user[:1] + "***@" + dom
    if len(value) <= 4:
        return "*" * len(value)
    return value[:2] + "*" * (len(value) - 4) + value[-2:]
