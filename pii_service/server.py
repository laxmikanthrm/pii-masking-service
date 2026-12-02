"""Demo server (standard library only).

  python -m pii_service.server            -> http://localhost:8000

Endpoints
  POST /api/analyze            {document_id, text} -> masked text + masked AI flags (stored masked at rest)
  GET  /api/rehydrate/<doc_id> token -> raw mapping for the officer's review panel (server-side only data)
  GET  /dev/payload            exact bytes of the last outbound AI request (only when DEV_MODE=1)
  POST /mock-llm/...           stand-in for OpenAI-compatible APIs so the demo runs with no API key

Set LLM_BASE_URL / LLM_API_KEY to point the client at a real OpenAI-compatible API instead.
"""
from __future__ import annotations

import json
import logging
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .client import HttpTransport, MaskedLlmClient
from .logging_filter import install
from .vault import TokenVault

ROOT = Path(__file__).resolve().parent.parent
PORT = int(os.environ.get("PORT", "8000"))
DEV_MODE = os.environ.get("DEV_MODE", "1") == "1"

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("pii_service.server")

VAULT = TokenVault(os.environ.get("VAULT_PATH", ":memory:"))
install(VAULT)
CLIENT = MaskedLlmClient(
    VAULT, HttpTransport(),
    base_url=os.environ.get("LLM_BASE_URL", f"http://127.0.0.1:{PORT}/mock-llm"),
    api_key=os.environ.get("LLM_API_KEY", ""),
)
ANALYSES: dict[str, dict] = {}  # cached results, masked at rest

SYSTEM_PROMPT = (
    "You are a compliance reviewer. Return JSON {\"flags\": [{\"passage\", \"rule_id\", \"reason\", \"severity\"}]} "
    "for statements that promise or guarantee investment returns. Quote passages verbatim."
)


def mock_llm_flags(masked_doc: str) -> dict:
    """Tiny rule-based stand-in for an LLM: flags guaranteed-return promises."""
    flags = []
    for sent in re.split(r"(?<=[.!?])\s+", masked_doc):
        if re.search(r"\bguarantee", sent, re.IGNORECASE):
            flags.append({"passage": sent.strip(), "rule_id": "FINRA-2210-PROMISSORY",
                          "reason": "Promises or guarantees investment returns", "severity": "high"})
    return {"flags": flags}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):  # route access logs through the scrubbing logger
        log.info("%s %s", self.command, self.path)

    def _json(self, code: int, obj) -> None:
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self) -> dict:
        n = int(self.headers.get("Content-Length", "0"))
        return json.loads(self.rfile.read(n) or b"{}")

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            body = (ROOT / "web" / "index.html").read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/rehydrate/"):
            doc = self.path.rsplit("/", 1)[-1]
            self._json(200, VAULT.mapping(doc))
        elif self.path == "/dev/payload":
            if not DEV_MODE:
                return self._json(404, {"error": "dev only"})
            raw = CLIENT.last_outbound.decode() if CLIENT.last_outbound else ""
            self._json(200, {"outbound_request_bytes": raw})
        elif self.path.startswith("/fixtures/"):
            p = ROOT / "fixtures" / Path(self.path).name
            if p.exists():
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.end_headers()
                self.wfile.write(p.read_bytes())
            else:
                self._json(404, {"error": "not found"})
        else:
            self._json(404, {"error": "not found"})

    def do_POST(self):
        if self.path == "/api/analyze":
            req = self._body()
            doc, text = req["document_id"], req["text"]
            masked = VAULT.mask(doc, text)
            answer = CLIENT.complete(doc, text, system=SYSTEM_PROMPT)
            flags = json.loads(answer).get("flags", [])
            result = {"document_id": doc, "masked_text": masked.masked_text,
                      "entity_counts": masked.counts, "flags": flags}
            ANALYSES[doc] = result
            log.info("Analyzed %s: %s", doc, masked.counts)
            self._json(200, result)
        elif self.path == "/mock-llm/chat/completions":
            req = self._body()
            user_msg = req["messages"][-1]["content"]
            content = json.dumps(mock_llm_flags(user_msg))
            self._json(200, {"choices": [{"message": {"role": "assistant", "content": content}}]})
        elif self.path == "/mock-llm/embeddings":
            req = self._body()
            self._json(200, {"data": [{"embedding": [float(len(t) % 7), 0.0, 1.0]} for t in req["input"]]})
        else:
            self._json(404, {"error": "not found"})


def main() -> None:
    srv = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    log.info("PII Masking Service demo on http://localhost:%d (DEV_MODE=%s)", PORT, DEV_MODE)
    srv.serve_forever()


if __name__ == "__main__":
    main()
