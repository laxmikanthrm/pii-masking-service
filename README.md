# PII Masking & Security Service (AI-1)

Service 1 of the **AI Compliance Document Review System**, built for the Springer Capital AI / Compliance
Engineering Squad final assessment.

Compliance officers review client contracts and newsletters with the help of external AI models.
This service is the privacy wall in front of those models: it finds client PII, swaps it for stable tokens
(`Jane Smith` → `[CLIENT_1]`), keeps the real values server-side, and puts them back only when the
officer's review panel renders the document. **External AI APIs only ever receive masked text.**

```
Raw document ─► detect PII ─► token vault (SQLite, server-side) ─► MaskedLlmClient ─► AI API
                                         │                              │ blocks request if any raw value
                                         ▼                              ▼ is still in the bytes
                              officer UI rehydrates tokens      answers stay masked at rest
```

## What's built

| Task requirement | Where |
|---|---|
| Central API interceptor: `complete()` and `embed()` both go through masking | `pii_service/client.py` (`MaskedLlmClient`) |
| Regex + heuristic detector: names, emails, phones, addresses, SSNs, account numbers, person-linked dollar amounts | `pii_service/detector.py` |
| Overlap resolution (name inside an address stays part of the address) | `detector._resolve_overlaps` |
| Per-document stable tokens, mapping stored server-side by `document_id` | `pii_service/vault.py` (`TokenVault`) |
| Mappings never in outbound payloads or logs | outbound guard in `client._send` + `logging_filter.py` |
| Frontend rehydration at render time; cached analysis stays masked | `web/index.html`, `server.py` |
| Adversarial tests: positive/negative, `S&P 500` survives, zero raw PII in request bytes | `tests/` (31 tests) |
| Dev-only payload viewer | `GET /dev/payload` (only when `DEV_MODE=1`) and section 4 of the UI |
| Edge cases documented | `MASKER_LIMITATIONS.md` |

## Run it

Needs Python 3.10+ and nothing else (standard library only; `pytest` for tests).

```bash
python -m pii_service.server          # open http://localhost:8000
python -m pytest -q                   # 31 passed
```

The demo uses a built-in mock LLM so it runs without an API key. To use a real OpenAI-compatible API:

```bash
LLM_BASE_URL=https://api.openai.com/v1 LLM_API_KEY=sk-... python -m pii_service.server
```

## Demo (for the video)

1. Click **Load sample agreement**, then **Analyze**.
2. **PII detected:** 5 person mentions, SSN, 2 account numbers, email, phone, address, 1 person-linked amount.
3. **What the AI receives:** only tokens like `[CLIENT_1]`, `[SSN_1]`. `S&P 500` is untouched. The guaranteed-return sentence is flagged.
4. **Officer review panel:** the same document with real names restored in the browser (green), plus the flag `FINRA-2210-PROMISSORY`.
5. **Payload viewer:** the exact JSON bytes sent to the AI API, with a live check showing **0 raw PII values**.
6. Run `python -m pytest -q` to show all tests passing, including the zero-leak integration test.

## Acceptance criteria

- [x] Integration test proves serialized request bytes to AI APIs contain zero raw PII (`test_completion_request_bytes_contain_zero_raw_pii`, `test_embedding_request_bytes_contain_zero_raw_pii`)
- [x] Application logs contain scrubbed/masked text only (`test_logs_contain_masked_text_only`)
- [x] Frontend rehydrates `[CLIENT_1]` → real name at render time (`web/index.html`)
