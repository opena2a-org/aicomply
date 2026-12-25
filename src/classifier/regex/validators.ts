/**
 * Named post-match validators referenced by the pattern pack.
 *
 * The pack (`pack/patterns.json`) holds the regexes as data. Checks that a
 * regex cannot express portably (checksums, prefix tables, and the "contains
 * a digit" test that used to be a lookahead) live here as code, and a pack
 * entry names one by its key. Every runtime implements the same names with the
 * same semantics; the conformance suite proves it case by case.
 */

/**
 * Luhn algorithm check for card numbers and NPI.
 * Returns true if the digit sequence passes the Luhn checksum.
 */
export function luhnCheck(digits: string): boolean {
  const cleaned = digits.replace(/[\s-]/g, '');
  if (!/^\d+$/.test(cleaned)) return false;

  let sum = 0;
  let alternate = false;

  for (let i = cleaned.length - 1; i >= 0; i--) {
    let n = parseInt(cleaned[i], 10);
    if (alternate) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alternate = !alternate;
  }

  return sum % 10 === 0;
}

/**
 * Validate SSN: not all zeros in any group, not 000/666/900-999 area. The
 * groups are joined by `-`, or by nothing where a label says what they are.
 */
function validateSsn(match: string): boolean {
  const parts = /^([0-9]{3})(-?)([0-9]{2})\2([0-9]{4})$/.exec(match);
  if (parts === null) return false;

  const [, area, , group, serial] = parts;
  if (area === '000' || area === '666') return false;
  if (parseInt(area, 10) >= 900) return false;
  if (group === '00') return false;
  if (serial === '0000') return false;

  return true;
}

/**
 * Validate IBAN: length and basic mod-97 check (ISO 13616).
 */
function validateIban(match: string): boolean {
  const cleaned = match.replace(/\s/g, '').toUpperCase();
  if (cleaned.length < 15 || cleaned.length > 34) return false;

  // Move first 4 chars to end
  const rearranged = cleaned.slice(4) + cleaned.slice(0, 4);

  // Convert letters to numbers (A=10, B=11, ..., Z=35)
  let numericStr = '';
  for (const ch of rearranged) {
    const code = ch.charCodeAt(0);
    if (code >= 65 && code <= 90) {
      numericStr += (code - 55).toString();
    } else {
      numericStr += ch;
    }
  }

  // Mod 97 using string-based arithmetic to handle large numbers
  let remainder = 0;
  for (const digit of numericStr) {
    remainder = (remainder * 10 + parseInt(digit, 10)) % 97;
  }

  return remainder === 1;
}

/**
 * Validate PAN: 13-19 digits, must pass Luhn check and have a valid IIN prefix.
 */
function validatePan(match: string): boolean {
  const cleaned = match.replace(/[\s-]/g, '');
  if (cleaned.length < 13 || cleaned.length > 19) return false;
  if (!luhnCheck(cleaned)) return false;

  // Check known IIN prefixes
  const first = cleaned[0];
  const firstTwo = cleaned.slice(0, 2);

  // Visa: starts with 4
  if (first === '4') return true;
  // Mastercard: 51-55 or 2221-2720
  if (parseInt(firstTwo, 10) >= 51 && parseInt(firstTwo, 10) <= 55) return true;
  const firstFour = parseInt(cleaned.slice(0, 4), 10);
  if (firstFour >= 2221 && firstFour <= 2720) return true;
  // Amex: 34 or 37
  if (firstTwo === '34' || firstTwo === '37') return true;
  // Discover: 6011, 644-649, 65
  if (cleaned.startsWith('6011') || firstTwo === '65') return true;
  if (parseInt(cleaned.slice(0, 3), 10) >= 644 && parseInt(cleaned.slice(0, 3), 10) <= 649) return true;

  return false;
}

/**
 * Validate NPI: exactly 10 digits, passes Luhn with prefix 80840.
 */
function validateNpi(match: string): boolean {
  const cleaned = match.replace(/\s/g, '');
  if (!/^\d{10}$/.test(cleaned)) return false;

  // NPI Luhn uses prefix 80840 prepended to the 10-digit NPI
  return luhnCheck('80840' + cleaned);
}

/**
 * Reject a captured "value" that is really the NEXT KEY of an empty
 * assignment, e.g. `OPENAI_API_KEY=` on one line followed by
 * `ANTHROPIC_API_KEY=` on the next.
 *
 * Keyed on UPPER_SNAKE plus a single trailing `=`, which is the environment
 * variable naming convention and not a secret shape. Base64 values are
 * mixed-case, so a legitimate value ending in one padding character
 * (`Ab3dEf6hIj9kLm2nOp5qRs8=`) is untouched, and an all-caps hex secret
 * (`DEADBEEFCAFEBABE1234`, no trailing `=`) still reports. Base32 is all-caps
 * too, so a value `isPaddedBase32` accepts is a value, not a key.
 */
function notEmptyAssignmentTarget(value: string): boolean {
  return !/^[A-Z][A-Z0-9_]*=$/.test(value) || isPaddedBase32(value);
}

/**
 * True for upper-case base32 text (`A`-`Z`, `2`-`7`) that one `=` pads to whole
 * blocks of 8, holding at least one digit. A key name rarely meets all three:
 * most carry an underscore, and one without is seldom of that length with a
 * digit in it. Random base32 text of 23 characters or more has a digit more
 * than 99% of the time.
 */
function isPaddedBase32(value: string): boolean {
  return value.length % 8 === 0 && /^[A-Z2-7]+=$/.test(value) && /[2-7]/.test(value);
}

/**
 * Require at least one ASCII digit. Real MRNs are numeric or alphanumeric
 * with a numeric component, never an English word ("MRN system"). This was a
 * lookahead inside the MRN regex; as a validator it is portable to runtimes
 * whose regex engine has no lookaround, with the same matches (the capture is
 * the whole alphanumeric run the lookahead inspected).
 */
function containsDigit(value: string): boolean {
  return /[0-9]/.test(value);
}

/** Days in each month of a leap year; February of another year has 28. */
const DAYS_IN_MONTH = [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];

const MONTH_NUMBER: Readonly<Record<string, number>> = Object.freeze({
  jan: 1, feb: 2, mar: 3, apr: 4, may: 5, jun: 6, jul: 7, aug: 8, sep: 9, oct: 10, nov: 11, dec: 12,
});

/** The first and last four-digit year a date of birth is read with. */
const FIRST_BIRTH_YEAR = 1900;
const LAST_BIRTH_YEAR = 2099;

/** True when `month` and `day` name a day of the calendar; `leap` says whether 29 February is one. */
function isDayOfMonth(month: number, day: number, leap: boolean): boolean {
  if (month < 1 || month > 12 || day < 1) return false;
  if (month === 2 && !leap) return day <= 28;
  return day <= DAYS_IN_MONTH[month - 1];
}

/** True for a day of the calendar in a four-digit year from 1900 to 2099. */
function isCalendarDay(year: number, month: number, day: number): boolean {
  if (year < FIRST_BIRTH_YEAR || year > LAST_BIRTH_YEAR) return false;
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  return isDayOfMonth(month, day, leap);
}

const YEAR_FIRST_DATE = /^([0-9]{4})[-/.]([0-9]{1,2})[-/.]([0-9]{1,2})$/;
const EIGHT_DIGIT_DATE = /^([0-9]{4})([0-9]{2})([0-9]{2})$/;
const YEAR_LAST_DATE = /^([0-9]{1,2})[-/.]([0-9]{1,2})[-/.]([0-9]{4}|[0-9]{2})$/;
const DAY_MONTH_NAME_DATE = /^([0-9]{1,2})(?:st|nd|rd|th)?[ \t-]+(?:of[ \t]+)?([a-z]{3})[a-z]*\.?,?[ \t-]+([0-9]{4})$/i;
const MONTH_NAME_DAY_DATE = /^([a-z]{3})[a-z]*\.?[ \t]+([0-9]{1,2})(?:st|nd|rd|th)?,?[ \t]+([0-9]{4})$/i;

/**
 * Validate the date of the date-of-birth pattern: a day the calendar has.
 *
 * A four-digit year is from 1900 to 2099, which leaves out the placeholder
 * dates a record carries for "unknown" (0001-01-01, 9999-12-31). The range is
 * fixed, not read from the clock, so one input gives one result on any day.
 *
 * Two numbers before the year are read as month and day or as day and month:
 * the date is kept when either reading is a day of the calendar, because the
 * text does not say which order its writer used. A two-digit year names no
 * century, so it is kept with any value, and 29 February goes with a year
 * that divides by 4. A two-digit year is read only in last place.
 */
function calendarDate(value: string): boolean {
  let m = YEAR_FIRST_DATE.exec(value) ?? EIGHT_DIGIT_DATE.exec(value);
  if (m !== null) return isCalendarDay(Number(m[1]), Number(m[2]), Number(m[3]));

  m = YEAR_LAST_DATE.exec(value);
  if (m !== null) {
    const a = Number(m[1]);
    const b = Number(m[2]);
    const year = Number(m[3]);
    if (m[3].length === 4) return isCalendarDay(year, a, b) || isCalendarDay(year, b, a);
    const leap = year % 4 === 0;
    return isDayOfMonth(a, b, leap) || isDayOfMonth(b, a, leap);
  }

  let day: string;
  let name: string;
  let year: string;
  if ((m = DAY_MONTH_NAME_DATE.exec(value)) !== null) [, day, name, year] = m;
  else if ((m = MONTH_NAME_DAY_DATE.exec(value)) !== null) [, name, day, year] = m;
  else return false;
  const key = name.toLowerCase();
  if (!Object.prototype.hasOwnProperty.call(MONTH_NUMBER, key)) return false;
  return isCalendarDay(Number(year), MONTH_NUMBER[key], Number(day));
}

export type Validator = (value: string) => boolean;

/**
 * The `validator` value of a pack entry that runs no post-match check. It is
 * a name rather than null so every entry states its check explicitly.
 */
export const NO_VALIDATOR = 'none';

/**
 * Validator names a pack entry may reference, mapped to their implementation.
 * The names are part of the pack contract: every runtime implements the same
 * set, with the same semantics.
 */
export const VALIDATORS: Readonly<Record<string, Validator>> = Object.freeze({
  /** SSN area, group and serial rules (no 000, 666 or 9xx area, no 00 group, no 0000 serial). */
  ssnArea: validateSsn,
  /** Card number (PAN): 13-19 digits, Luhn checksum and a known IIN prefix. */
  luhn: validatePan,
  /** IBAN: length 15-34 and the ISO 13616 mod-97 check. */
  mod97: validateIban,
  /** NPI: exactly 10 digits, Luhn over the 80840 prefix. */
  npiLuhn: validateNpi,
  notEmptyAssignmentTarget,
  containsDigit,
  /** Date of birth: a day of the calendar, a four-digit year from 1900 to 2099. */
  calendarDate,
});
