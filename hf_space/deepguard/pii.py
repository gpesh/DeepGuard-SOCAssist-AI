"""
DeepGuard - PII redaction for transcripts (runs locally, BEFORE any external API)

Replaces identifiers with typed placeholders, e.g. [EMAIL], [CARD], [NAME].
Only counts per type are returned for logging. Original values are never
logged or returned.

Coverage (regex + checks):
  emails, payment cards (13-19 digits, Luhn-validated), US SSNs, phone numbers,
  dates (numeric and "March 3rd 1985"), spoken digit runs ("four five six
  seven"), remaining long digit runs (account/routing/employee numbers),
  alphanumeric IDs containing 4+ digits, IPv4 addresses, and names introduced
  by cue phrases ("my name is ...", "this is ...", "Mr./Ms./Dr. ...").

KNOWN LIMITATION: names that appear WITHOUT a cue phrase ("tell Sarah in
payroll") are not caught. Production needs an NER model (e.g., a local spaCy
or Presidio pipeline) or a data-processing agreement covering residual names.
"""
from __future__ import annotations

import re
from collections import Counter

_NUMW = r"(?:zero|oh|one|two|three|four|five|six|seven|eight|nine)"
_MONTH = (r"(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|"
          r"aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)")
_CAP = r"[A-Z][a-z'\-]+"

PATTERNS = [
    ("EMAIL", re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")),
    ("CARD", re.compile(r"\b(?:\d[ -]?){12,18}\d\b")),            # Luhn-checked below
    ("SSN", re.compile(r"\b\d{3}[- ]\d{2}[- ]\d{4}\b")),
    ("PHONE", re.compile(r"(?:\+?1[ .-]?)?(?:\(\d{3}\)|\b\d{3})[ .-]?\d{3}[ .-]?\d{4}\b")),
    ("IP", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
    ("DATE", re.compile(rf"\b(?:\d{{1,2}}[/-]\d{{1,2}}[/-]\d{{2,4}}|{_MONTH}\.?\s+\d{{1,2}}"
                        rf"(?:st|nd|rd|th)?,?\s+\d{{4}})\b", re.I)),
    ("NUMBER", re.compile(rf"\b{_NUMW}(?:[\s,-]+{_NUMW}){{3,}}\b", re.I)),   # spoken digits
    ("ID", re.compile(r"\b(?=[A-Za-z0-9-]*\d{4})(?=[A-Za-z0-9-]*[A-Za-z])[A-Za-z0-9-]{5,}\b")),
    ("NUMBER", re.compile(r"\b\d{6,}\b")),
    ("NAME", re.compile(rf"(?:(?<=\bmy name is )|(?<=\bthis is )|(?<=\bi am )|(?<=\bi'm )|"
                        rf"(?<=\bMr\. )|(?<=\bMs\. )|(?<=\bMrs\. )|(?<=\bDr\. )|"
                        rf"(?<=\bMr )|(?<=\bMs )|(?<=\bDr ))(?:{_CAP})(?:\s+{_CAP})?")),
]
# Words that follow "this is"/"I am" but are not names
_NOT_NAMES = {"The", "A", "An", "It", "Urgent", "Very", "Really", "Just", "Not", "So", "Your",
              "My", "Calling", "From", "In", "On", "At", "IT", "Security", "Finance", "Payroll"}


def _luhn_ok(digits: str) -> bool:
    s, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d > 4 else d * 2
        s += d
        alt = not alt
    return s % 10 == 0


def redact(text: str) -> tuple[str, dict]:
    counts: Counter = Counter()
    out = text
    for label, rx in PATTERNS:
        def _sub(m, label=label):
            v = m.group(0)
            if label == "CARD":
                digits = re.sub(r"\D", "", v)
                if not (13 <= len(digits) <= 19 and _luhn_ok(digits)):
                    return v                      # not a card; later rules may still catch it
            if label == "NAME" and v.split()[0] in _NOT_NAMES:
                return v
            counts[label] += 1
            return f"[{label}]"
        out = rx.sub(_sub, out)
    return out, dict(counts)
