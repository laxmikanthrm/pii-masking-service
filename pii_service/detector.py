"""Regex + heuristic PII detector.

Detects: PERSON, EMAIL, PHONE, SSN, ACCOUNT, ADDRESS, AMOUNT (dollar amounts tied to a person).
Overlapping matches are resolved so each character belongs to at most one entity
(longer / higher-priority entity wins, e.g. a name inside an address stays part of the address).
"""
from __future__ import annotations

import re
from dataclasses import dataclass

# Lower number = higher priority when two candidates cover the same span.
PRIORITY = {"SSN": 0, "EMAIL": 1, "ACCOUNT": 2, "PHONE": 3, "ADDRESS": 4, "PERSON": 5, "AMOUNT": 6}


@dataclass(frozen=True)
class Entity:
    type: str
    start: int
    end: int
    text: str
    canonical: str | None = None  # e.g. "Smith" in "Ms. Smith" -> canonical "Jane Smith"


SSN_RE = re.compile(
    r"(?<![\d-])\d{3}-\d{2}-\d{4}(?![\d-])"
    r"|(?<=\bSSN )\d{9}\b|(?<=\bSSN: )\d{9}\b|(?<=\bSSN# )\d{9}\b"  # undashed, only after an SSN label
)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PHONE_RE = re.compile(
    r"(?<![\w-])(?:\+?1[\s.-]?)?(?:\(\d{3}\)\s?|\d{3}[\s.-])\d{3}[\s.-]\d{4}(?![\w-])"
)
# "#AC-99120", "Account #AC-99120", "account number 4417-1234-5678", "Acct: 000123456789"
ACCOUNT_RE = re.compile(
    r"#\s?[A-Z]{1,4}-?\d{4,}\b"
    r"|(?<=\b[Aa]ccount number )\d[\d-]{5,}\d\b"
    r"|(?<=\b[Aa]ccount no\. )\d[\d-]{5,}\d\b"
    r"|(?<=\b[Aa]ccount: )\d[\d-]{5,}\d\b"
    r"|(?<=\b[Aa]ccount )\d[\d-]{5,}\d\b"
    r"|(?<=\b[Aa]cct[.:] )\d[\d-]{5,}\d\b"
    r"|\b\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{4}\b"  # card-style numbers
)
STREET_SUFFIX = (
    r"(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|Terrace|Ter|"
    r"Court|Ct|Way|Place|Pl|Parkway|Pkwy|Highway|Hwy|Circle|Cir)"
)
ADDRESS_RE = re.compile(
    r"\b\d{1,6}\s+(?:[NSEW]{1,2}\.?\s+)?(?:[A-Z][a-z]+\.?\s+){1,3}" + STREET_SUFFIX + r"\b\.?"
    r"(?:,?\s+(?:Apt|Suite|Unit|#)\.?\s*[\w-]+)?"
    r"(?:,\s*[A-Z][a-z]+(?:\s[A-Z][a-z]+)*)?"  # city
    r"(?:,?\s*[A-Z]{2})?(?:\s+\d{5}(?:-\d{4})?)?"  # state + zip
)
MONEY_RE = re.compile(r"\$\s?\d{1,3}(?:,\d{3})*(?:\.\d{2})?(?:\s?(?:million|thousand|[MK]))?\b")

# A small first-name list keeps the "Firstname Lastname" heuristic from firing on
# ordinary capitalised phrases like "Investment Agreement" or "Market Risk".
COMMON_FIRST_NAMES = {
    "james", "john", "robert", "michael", "william", "david", "richard", "joseph", "thomas", "charles",
    "christopher", "daniel", "matthew", "anthony", "mark", "donald", "steven", "paul", "andrew", "joshua",
    "kevin", "brian", "george", "timothy", "ronald", "jason", "edward", "jeffrey", "ryan", "jacob",
    "mary", "patricia", "jennifer", "linda", "elizabeth", "barbara", "susan", "jessica", "sarah", "karen",
    "lisa", "nancy", "betty", "margaret", "sandra", "ashley", "emily", "donna", "michelle", "carol",
    "amanda", "melissa", "deborah", "stephanie", "rebecca", "laura", "sharon", "cynthia", "kathleen", "amy",
    "jane", "anna", "maria", "priya", "raj", "rahul", "amit", "wei", "li", "chen", "mohammed", "ahmed",
    "fatima", "carlos", "juan", "luis", "sofia", "olivia", "emma", "noah", "liam", "ethan", "ava", "mia",
    "alex", "sam", "chris", "pat", "taylor", "jordan", "morgan", "casey", "neha", "isaac", "jenny", "aman",
}
SURNAME = r"[A-Z][a-z]*(?:'[A-Z])?[a-z]+(?:-[A-Z][a-z]+)?"  # Smith, O'Neil, O'Neil-Barnes, McDonald
NAME_CORE = r"[A-Z][a-z]+(?:\s[A-Z]\.)?(?:\s" + SURNAME + r"){1,2}"
CUE_NAME_RE = re.compile(
    r"(?:\b(?:Mr|Mrs|Ms|Miss|Dr|Prof)\.?\s|\bDear\s|\b[Cc]lient:?\s|\bName:\s|\b[Ss]igned by\s|"
    r"\b[Aa]dvisor:?\s|\bfor\s|\bto\s|\bfrom\s|\bby\s|\bwith\s)(" + NAME_CORE + r")"
)
CANDIDATE_NAME_RE = re.compile(r"\b(" + NAME_CORE + r")\b")
# Words that, if they start a "name", mean it is not a person.
NOT_NAME_START = {
    "investment", "agreement", "market", "client", "account", "the", "this", "our", "we", "you", "your",
    "annual", "s", "federal", "securities", "exchange", "commission", "dear", "section", "rule", "page",
    "monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday", "january", "february",
    "march", "april", "may", "june", "july", "august", "september", "october", "november", "december",
}
PERSON_AMOUNT_CUES = re.compile(
    r"\b(balance|deposit(?:ed)?|net worth|income|salary|owes?|invest(?:ed|s)?|portfolio|holdings?|"
    r"withdr[ae]w(?:al)?|paid|loan|savings|assets)\b",
    re.IGNORECASE,
)


def _name_ok(name: str) -> bool:
    first = name.split()[0].lower().rstrip(".")
    return first not in NOT_NAME_START


def _find_names(text: str) -> list[Entity]:
    found: dict[str, None] = {}
    for m in CUE_NAME_RE.finditer(text):
        if _name_ok(m.group(1)):
            found[m.group(1)] = None
    for m in CANDIDATE_NAME_RE.finditer(text):
        name = m.group(1)
        if name.split()[0].lower() in COMMON_FIRST_NAMES and _name_ok(name):
            found[name] = None
    # Propagate: once "Jane Smith" is known, mask every occurrence, plus the bare
    # surname after an honorific ("Ms. Smith") and possessives ("Jane Smith's").
    out: list[Entity] = []
    for name in found:
        for m in re.finditer(r"\b" + re.escape(name) + r"\b", text):
            out.append(Entity("PERSON", m.start(), m.end(), m.group(0)))
        surname = name.split()[-1]
        for m in re.finditer(r"\b(?:Mr|Mrs|Ms|Dr)\.?\s(" + re.escape(surname) + r")\b", text):
            out.append(Entity("PERSON", m.start(1), m.end(1), m.group(1), canonical=name))
    return out


def _sentence_bounds(text: str, idx: int) -> tuple[int, int]:
    start = max(text.rfind(".", 0, idx), text.rfind("\n", 0, idx)) + 1
    ends = [i for i in (text.find(".", idx), text.find("\n", idx)) if i != -1]
    return start, (min(ends) if ends else len(text))


def _find_person_amounts(text: str, people: list[Entity]) -> list[Entity]:
    """Dollar amounts are only PII when tied to a specific person (e.g. their balance)."""
    out = []
    for m in MONEY_RE.finditer(text):
        s, e = _sentence_bounds(text, m.start())
        sentence = text[s:e]
        has_person = any(s <= p.start < e for p in people)
        if has_person and PERSON_AMOUNT_CUES.search(sentence):
            out.append(Entity("AMOUNT", m.start(), m.end(), m.group(0)))
    return out


def _resolve_overlaps(cands: list[Entity]) -> list[Entity]:
    # Longest span first, then priority; greedily keep non-overlapping spans.
    cands = sorted(cands, key=lambda e: (-(e.end - e.start), PRIORITY[e.type], e.start))
    taken: list[Entity] = []
    for c in cands:
        if all(c.end <= t.start or c.start >= t.end for t in taken):
            taken.append(c)
    return sorted(taken, key=lambda e: e.start)


def detect(text: str) -> list[Entity]:
    cands: list[Entity] = []
    for typ, rx in (("SSN", SSN_RE), ("EMAIL", EMAIL_RE), ("PHONE", PHONE_RE),
                    ("ACCOUNT", ACCOUNT_RE), ("ADDRESS", ADDRESS_RE)):
        cands += [Entity(typ, m.start(), m.end(), m.group(0).strip()) for m in rx.finditer(text)
                  if m.group(0).strip()]
    # strip trailing whitespace/punct effects on spans
    cands = [Entity(c.type, c.start, c.start + len(c.text), c.text) for c in cands]
    people = _find_names(text)
    cands += people
    cands += _find_person_amounts(text, people)
    return _resolve_overlaps(cands)
