"""Acceptance criterion: serialized request bytes sent to AI APIs contain zero raw PII.

A real local HTTP server stands in for the AI vendor and records the exact bytes it receives.
"""
import json
import logging
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from pii_service import HttpTransport, MaskedLlmClient, PiiLeakError, TokenVault
from pii_service.logging_filter import PiiScrubbingFilter

FIXTURE = (Path(__file__).parent.parent / "fixtures" / "investment_agreement_jane_smith.txt").read_text()
RAW_PII = ["Jane Smith", "Smith", "987-65-4321", "#AC-99120", "jane.smith@example.com", "(503) 555-0142",
           "1200 Oak Street", "$250,000", "Robert Chen", "4417-2290-1188"]


@pytest.fixture()
def fake_vendor():
    received: list[bytes] = []

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            received.append(body)
            if self.path.endswith("/embeddings"):
                n = len(json.loads(body)["input"])
                out = {"data": [{"embedding": [0.1, 0.2]} for _ in range(n)]}
            else:
                out = {"choices": [{"message": {"content": "[CLIENT_1] is promised a guaranteed return."}}]}
            data = json.dumps(out).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}", received
    srv.shutdown()


def test_completion_request_bytes_contain_zero_raw_pii(fake_vendor):
    url, received = fake_vendor
    client = MaskedLlmClient(TokenVault(), HttpTransport(), base_url=url)
    answer = client.complete("doc-1", FIXTURE, system="Review this for Jane Smith's account.")
    assert received, "vendor received nothing"
    wire = b"".join(received).decode("utf-8")
    for raw in RAW_PII:
        assert raw not in wire, f"raw PII leaked on the wire: {raw!r}"
    assert "[CLIENT_1]" in wire and "[SSN_1]" in wire
    assert "S&P 500" in wire  # non-PII context survives
    assert answer.startswith("[CLIENT_1]")  # answers stay masked at rest


def test_embedding_request_bytes_contain_zero_raw_pii(fake_vendor):
    url, received = fake_vendor
    client = MaskedLlmClient(TokenVault(), HttpTransport(), base_url=url)
    vecs = client.embed("doc-2", ["Jane Smith SSN 987-65-4321", "Robert Chen at (503) 555-0142"])
    assert len(vecs) == 2
    wire = b"".join(received).decode()
    for raw in ["Jane Smith", "987-65-4321", "Robert Chen", "(503) 555-0142"]:
        assert raw not in wire


def test_guard_blocks_request_if_masking_misses_something(fake_vendor):
    url, received = fake_vendor
    vault = TokenVault()
    client = MaskedLlmClient(vault, HttpTransport(), base_url=url)
    vault.mask("doc-3", "Agreement for Jane Smith.")  # vault now knows "Jane Smith"
    # Simulate a detector miss: lowercase name the regex won't catch is still in the vault as a value
    vault._db.execute("INSERT INTO pii_alias VALUES ('doc-3','[CLIENT_1]','jane smith')")
    with pytest.raises(PiiLeakError):
        client.complete("doc-3", "notes: jane smith called")
    assert received == []  # nothing was sent


def test_logs_contain_masked_text_only(caplog):
    vault = TokenVault()
    vault.mask("doc-4", "Agreement for Jane Smith, SSN 987-65-4321.")
    logger = logging.getLogger("test.scrub")
    logger.addFilter(PiiScrubbingFilter(vault))
    with caplog.at_level(logging.INFO, logger="test.scrub"):
        logger.info("Processing Jane Smith with SSN %s", "987-65-4321")
    text = caplog.text
    assert "Jane Smith" not in text and "987-65-4321" not in text
    assert "[REDACTED]" in text
