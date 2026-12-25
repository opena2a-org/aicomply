"""Named post-match validators referenced by the pattern pack.

Port of classifier/regex/validators.ts. The pack (``pack/patterns.json``) holds
the regexes as data; checks a regex cannot express portably (checksums, prefix
tables, and the "contains a digit" test that used to be a lookahead) live here
as code, and a pack entry names one by its key. Every runtime implements the
same names with the same semantics; the conformance suite proves it per case.
"""

from __future__ import annotations

import re
from typing import Callable

Validator = Callable[[str], bool]


def luhn_check(digits: str) -> bool:
    """Luhn checksum for card numbers and NPI."""
    cleaned = re.sub(r"[\s-]", "", digits)
    if not re.fullmatch(r"\d+", cleaned, flags=re.ASCII):
        return False

    total = 0
    alternate = False
    for ch in reversed(cleaned):
        n = int(ch)
        if alternate:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        alternate = not alternate
    return total % 10 == 0


_SSN = re.compile(r"([0-9]{3})(-?)([0-9]{2})\2([0-9]{4})", re.ASCII)


def _validate_ssn(match: str) -> bool:
    """SSN area, group and serial rules.

    The groups are joined by ``-``, or by nothing where a label says what they are.
    """
    parts = _SSN.fullmatch(match)
    if parts is None:
        return False
    area, group, serial = parts.group(1), parts.group(3), parts.group(4)
    if area == "000" or area == "666":
        return False
    if int(area) >= 900:
        return False
    if group == "00":
        return False
    if serial == "0000":
        return False
    return True


def _validate_iban(match: str) -> bool:
    cleaned = re.sub(r"\s", "", match).upper()
    if len(cleaned) < 15 or len(cleaned) > 34:
        return False
    rearranged = cleaned[4:] + cleaned[:4]
    numeric = ""
    for ch in rearranged:
        code = ord(ch)
        if 65 <= code <= 90:  # A-Z -> 10..35
            numeric += str(code - 55)
        else:
            numeric += ch
    remainder = 0
    for digit in numeric:
        remainder = (remainder * 10 + int(digit)) % 97
    return remainder == 1


def _validate_pan(match: str) -> bool:
    cleaned = re.sub(r"[\s-]", "", match)
    if len(cleaned) < 13 or len(cleaned) > 19:
        return False
    if not luhn_check(cleaned):
        return False
    first = cleaned[0]
    first_two = cleaned[:2]
    if first == "4":  # Visa
        return True
    if 51 <= int(first_two) <= 55:  # Mastercard
        return True
    if 2221 <= int(cleaned[:4]) <= 2720:  # Mastercard 2-series
        return True
    if first_two == "34" or first_two == "37":  # Amex
        return True
    if cleaned.startswith("6011") or first_two == "65":  # Discover
        return True
    if 644 <= int(cleaned[:3]) <= 649:  # Discover
        return True
    return False


def _validate_npi(match: str) -> bool:
    cleaned = re.sub(r"\s", "", match)
    if not re.fullmatch(r"\d{10}", cleaned, flags=re.ASCII):
        return False
    # NPI Luhn uses prefix 80840 prepended to the 10-digit NPI.
    return luhn_check("80840" + cleaned)


_EMPTY_ASSIGNMENT_TARGET = re.compile(r"[A-Z][A-Z0-9_]*=", re.ASCII)
_PADDED_BASE32 = re.compile(r"[A-Z2-7]+=", re.ASCII)


def _is_padded_base32(value: str) -> bool:
    """True for upper-case base32 text that one ``=`` pads to whole blocks of 8.

    It must hold at least one digit (``2``-``7``). A key name rarely meets all of
    this: most carry an underscore, and one without is seldom of that length with
    a digit in it. Random base32 text of 23 characters or more has a digit more
    than 99% of the time.
    """
    return (
        len(value) % 8 == 0
        and _PADDED_BASE32.fullmatch(value) is not None
        and any("2" <= ch <= "7" for ch in value)
    )


def _not_empty_assignment_target(value: str) -> bool:
    """Reject a captured value that is really the NEXT KEY of an empty assignment.

    ``OPENAI_API_KEY=`` on one line followed by ``ANTHROPIC_API_KEY=`` on the
    next used to report the second key's name as a secret. Keyed on UPPER_SNAKE
    plus a single trailing ``=``: base64 values are mixed-case, so a legitimate
    value ending in one padding character is untouched, and an all-caps hex
    secret (no trailing ``=``) still reports. Base32 is all-caps too, so a value
    ``_is_padded_base32`` accepts is a value, not a key.
    """
    return _EMPTY_ASSIGNMENT_TARGET.fullmatch(value) is None or _is_padded_base32(value)


def _contains_digit(value: str) -> bool:
    """Require at least one ASCII digit (real MRNs are never an English word)."""
    return any("0" <= ch <= "9" for ch in value)


#: Days in each month of a leap year; February of another year has 28.
_DAYS_IN_MONTH = (31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)

_MONTH_NUMBER = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
    "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}  # fmt: skip

#: The first and last four-digit year a date of birth is read with.
_FIRST_BIRTH_YEAR = 1900
_LAST_BIRTH_YEAR = 2099

_YEAR_FIRST_DATE = re.compile(r"([0-9]{4})[-/.]([0-9]{1,2})[-/.]([0-9]{1,2})", re.ASCII)
_EIGHT_DIGIT_DATE = re.compile(r"([0-9]{4})([0-9]{2})([0-9]{2})", re.ASCII)
_YEAR_LAST_DATE = re.compile(r"([0-9]{1,2})[-/.]([0-9]{1,2})[-/.]([0-9]{4}|[0-9]{2})", re.ASCII)
_DAY_MONTH_NAME_DATE = re.compile(
    r"([0-9]{1,2})(?:st|nd|rd|th)?[ \t-]+(?:of[ \t]+)?([a-z]{3})[a-z]*\.?,?[ \t-]+([0-9]{4})",
    re.ASCII | re.IGNORECASE,
)
_MONTH_NAME_DAY_DATE = re.compile(
    r"([a-z]{3})[a-z]*\.?[ \t]+([0-9]{1,2})(?:st|nd|rd|th)?,?[ \t]+([0-9]{4})",
    re.ASCII | re.IGNORECASE,
)


def _is_day_of_month(month: int, day: int, leap: bool) -> bool:
    """True when ``month`` and ``day`` name a day of the calendar; ``leap`` admits 29 February."""
    if month < 1 or month > 12 or day < 1:
        return False
    if month == 2 and not leap:
        return day <= 28
    return day <= _DAYS_IN_MONTH[month - 1]


def _is_calendar_day(year: int, month: int, day: int) -> bool:
    """True for a day of the calendar in a four-digit year from 1900 to 2099."""
    if year < _FIRST_BIRTH_YEAR or year > _LAST_BIRTH_YEAR:
        return False
    leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    return _is_day_of_month(month, day, leap)


def _calendar_date(value: str) -> bool:
    """Validate the date of the date-of-birth pattern: a day the calendar has.

    A four-digit year is from 1900 to 2099, which leaves out the placeholder
    dates a record carries for "unknown" (0001-01-01, 9999-12-31). The range is
    fixed, not read from the clock, so one input gives one result on any day.

    Two numbers before the year are read as month and day or as day and month:
    the date is kept when either reading is a day of the calendar, because the
    text does not say which order its writer used. A two-digit year names no
    century, so it is kept with any value, and 29 February goes with a year
    that divides by 4. A two-digit year is read only in last place.
    """
    m = _YEAR_FIRST_DATE.fullmatch(value) or _EIGHT_DIGIT_DATE.fullmatch(value)
    if m is not None:
        return _is_calendar_day(int(m.group(1)), int(m.group(2)), int(m.group(3)))

    m = _YEAR_LAST_DATE.fullmatch(value)
    if m is not None:
        a, b, year = int(m.group(1)), int(m.group(2)), int(m.group(3))
        if len(m.group(3)) == 4:
            return _is_calendar_day(year, a, b) or _is_calendar_day(year, b, a)
        leap = year % 4 == 0
        return _is_day_of_month(a, b, leap) or _is_day_of_month(b, a, leap)

    m = _DAY_MONTH_NAME_DATE.fullmatch(value)
    if m is not None:
        day, name, year_text = m.group(1), m.group(2), m.group(3)
    else:
        m = _MONTH_NAME_DAY_DATE.fullmatch(value)
        if m is None:
            return False
        name, day, year_text = m.group(1), m.group(2), m.group(3)
    month = _MONTH_NUMBER.get(name.lower())
    if month is None:
        return False
    return _is_calendar_day(int(year_text), month, int(day))


#: The ``validator`` value of a pack entry that runs no post-match check. It is
#: a name rather than null so every entry states its check explicitly.
NO_VALIDATOR = "none"

#: Validator names a pack entry may reference, mapped to their implementation.
#: The names are part of the pack contract: every runtime implements the same
#: set, with the same semantics.
VALIDATORS: dict[str, Validator] = {
    # SSN area, group and serial rules (no 000, 666 or 9xx area, no 00 group, no 0000 serial).
    "ssnArea": _validate_ssn,
    # Card number (PAN): 13-19 digits, Luhn checksum and a known IIN prefix.
    "luhn": _validate_pan,
    # IBAN: length 15-34 and the ISO 13616 mod-97 check.
    "mod97": _validate_iban,
    # NPI: exactly 10 digits, Luhn over the 80840 prefix.
    "npiLuhn": _validate_npi,
    "notEmptyAssignmentTarget": _not_empty_assignment_target,
    "containsDigit": _contains_digit,
    # Date of birth: a day of the calendar, a four-digit year from 1900 to 2099.
    "calendarDate": _calendar_date,
}
