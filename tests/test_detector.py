import pytest

from pii_service import detect


def types(text):
    return {(e.type, e.text) for e in detect(text)}


@pytest.mark.parametrize("text,expected", [
    ("SSN: 987-65-4321.", ("SSN", "987-65-4321")),
    ("SSN: 987654321 on file", ("SSN", "987654321")),
    ("Email jane.smith@example.com now", ("EMAIL", "jane.smith@example.com")),
    ("Call (503) 555-0142 today", ("PHONE", "(503) 555-0142")),
    ("Call 503-555-0142 today", ("PHONE", "503-555-0142")),
    ("Account #AC-99120 is open", ("ACCOUNT", "#AC-99120")),
    ("account number 4417-2290-1188.", ("ACCOUNT", "4417-2290-1188")),
    ("Agreement for Jane Smith today", ("PERSON", "Jane Smith")),
    ("Dear Michael O'Neil-Barnes,", ("PERSON", "Michael O'Neil-Barnes")),
    ("Signed by Kwame Mensah on file", ("PERSON", "Kwame Mensah")),
])
def test_positive(text, expected):
    assert expected in types(text)


def test_address_absorbs_inner_name():
    text = "Ship to 12 Robert Chen Way, Portland, OR 97201."
    ents = detect(text)
    assert [e.type for e in ents] == ["ADDRESS"]
    assert ents[0].text.startswith("12 Robert Chen Way")


def test_person_amount_only_when_tied_to_person():
    assert ("AMOUNT", "$250,000") in types("Jane Smith deposited $250,000 into her portfolio.")
    # Market numbers with no person attached are not PII
    assert not any(t == "AMOUNT" for t, _ in types("The fund raised $250,000 last quarter."))


@pytest.mark.parametrize("text", [
    "The S&P 500 rose 2% this quarter.",
    "Investment Agreement and Market Risk Disclosure",
    "Rule 2210 applies to all retail communications.",
    "Returns of 18% are not guaranteed.",
    "The Securities and Exchange Commission requires disclosure.",
    "Call us during business hours Monday to Friday.",
    "Version 1.2.3-4567 released on 2026-12-01.",
    "Order 987654321 shipped.",  # 9 digits with no SSN label is not treated as an SSN
])
def test_negative_non_pii_survives(text):
    assert detect(text) == []


def test_no_overlapping_entities():
    text = "Jane Smith, 1200 Oak Street, Springfield, IL 62701, jane.smith@example.com, 987-65-4321"
    ents = detect(text)
    for a, b in zip(ents, ents[1:]):
        assert a.end <= b.start
