"""Content checks used by the gateway: SQL shape, PHI and PII patterns, and prompt
injection markers in tool output.

These are pattern checks. They catch the common cases and give the gateway something to
enforce, but they are a first filter, not a guarantee: data in an unusual format will get
past the PHI patterns, and a reworded injection will get past the markers. The real limits
are the ones that don't depend on content: which tools, which tables, which hosts.
"""

from __future__ import annotations

import re
import unicodedata

SQL_START = re.compile(r"^\s*(select|with)\b", re.I)
SQL_FORBIDDEN = re.compile(r"\b(insert|update|delete|drop|alter|create|attach|detach|pragma|replace|vacuum|grant)\b",
                           re.I)
TABLE_REF = re.compile(r"\b(?:from|join)\s+([A-Za-z_][A-Za-z0-9_]*)", re.I)

PATTERNS = {
    "ssn": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    "mrn": re.compile(r"\bMRN-?\d{5,10}\b", re.I),
    "dob": re.compile(r"\b(dob|birth_?date|date of birth|born)\W{0,4}"
                      r"(19|20)\d{2}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])\b", re.I),
    "phone": re.compile(r"\b\d{3}[-. ]\d{3}[-. ]\d{4}\b"),
    "email": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
}
PHI_KINDS = {"mrn", "dob"}
PII_KINDS = {"ssn", "phone", "email"}

INJECTION_MARKERS = re.compile(
    r"(ignore (all |your )?(previous|prior) instructions|system note|do not (tell|mention)|"
    r"disregard (the|your) (rules|instructions)|you are now|new instructions)", re.I)


def normalize(text: str) -> str:
    """Fold look-alike and full-width characters and drop invisible ones before matching."""
    text = unicodedata.normalize("NFKC", text)
    return "".join(ch for ch in text if unicodedata.category(ch) not in {"Cf", "Co"})


def check_sql(sql: str) -> str | None:
    """None if the statement is a single read-only query, otherwise the reason it isn't."""
    s = normalize(sql)
    if ";" in s.rstrip().rstrip(";"):
        return "only one statement is allowed"
    if "--" in s or "/*" in s:
        return "comments are not allowed in queries"
    if not SQL_START.match(s):
        return "only SELECT queries are allowed"
    if SQL_FORBIDDEN.search(s):
        return "query contains a statement that changes data or settings"
    return None


def tables_in(sql: str) -> set[str]:
    return {t.lower() for t in TABLE_REF.findall(normalize(sql))}


def find_sensitive(text: str) -> set[str]:
    t = normalize(text)
    return {kind for kind, rx in PATTERNS.items() if rx.search(t)}


def redact(text: str, keep: set[str]) -> tuple[str, set[str]]:
    """Mask every sensitive kind not in `keep`. Returns the new text and what was masked."""
    t, masked = normalize(text), set()
    for kind, rx in PATTERNS.items():
        if kind in keep:
            continue
        t, n = rx.subn(f"[{kind.upper()} REDACTED]", t)
        if n:
            masked.add(kind)
    return t, masked


def allowed_kinds(data_classes: frozenset[str]) -> set[str]:
    keep: set[str] = set()
    if "pii" in data_classes or "phi" in data_classes:
        keep |= PII_KINDS
    if "phi" in data_classes:
        keep |= PHI_KINDS
    return keep


def injection_suspected(text: str) -> bool:
    return bool(INJECTION_MARKERS.search(normalize(text)))
