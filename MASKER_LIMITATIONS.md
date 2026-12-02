# Masker limitations

The detector is regex + heuristics (no ML model), so it is fast, dependency-free and predictable,
but it has known gaps. Each gap below was checked by running the detector on the example.
The outbound guard (`MaskedLlmClient._send`) is the second line of defence: if any value the vault
already knows appears in the request bytes, the request is **blocked**, not sent.

| # | Case | Example | Result | Mitigation / next step |
|---|------|---------|--------|------------------------|
| 1 | Lower-case names | `the client jane smith called` | Not detected | Swap name detection for Microsoft Presidio / spaCy NER (recommended in the task) |
| 2 | ALL-CAPS names | `Contact JANE SMITH` | Not detected | Case-fold candidates before the first-name lookup |
| 3 | Uncommon first name with no cue word | `Kwabena Owusu signed it` | Not detected | Detected when a cue is present (`with`, `for`, `Dear`, `Mr.`, `Signed by`…). NER would fix this generally |
| 4 | Non-US phone numbers | `+44 20 7946 0958` | Not detected | Add `phonenumbers` library for international formats |
| 5 | PO boxes and addresses without a street suffix | `PO Box 552, Salem OR` | Not detected | Add PO Box pattern and a US state/ZIP pattern |
| 6 | Undashed SSN with no label | `Order 987654321` | Deliberately **not** masked | Masking every 9-digit number would destroy order IDs, CUSIPs, etc. Labeled ones (`SSN: 987654321`) are masked |
| 7 | Organisation names that look like people | `Grace Hopper Fund` | Not masked (correct) | First-name list + stop words; a firm named after a person mid-sentence could still be masked |
| 8 | Dollar amounts | `$250,000` | Masked **only** in a sentence that names a person **and** uses a money cue (balance, deposited, invested…) | Market figures like `S&P 500 returned $1,200` stay readable for the AI |
| 9 | PII inside PDF headers/footers, images, tables | — | Out of scope here | Text extraction (Data Engineering) must pass every text layer through `mask()` |

## Guarantees that do hold (covered by tests)

- Serialized request bytes to the AI API contain **zero** raw PII values that the vault knows (`tests/test_outbound_integration.py`).
- If masking ever misses a known value, the request is **blocked** with `PiiLeakError` and nothing is sent.
- Log records are scrubbed by `PiiScrubbingFilter` before they are written.
- Non-PII finance terms (`S&P 500`, `Rule 2210`, `Securities and Exchange Commission`) survive masking.
- Tokens are stable per document (`Jane Smith`, `Ms. Smith` → `[CLIENT_1]`) and isolated across documents.
