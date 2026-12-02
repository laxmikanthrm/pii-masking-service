"""MaskedLlmClient: the single choke point for every outbound AI call.

Every completion and embedding request is masked first, then the serialized request
bytes are checked once more for any raw PII from the vault before they leave the server.
If anything leaks, the request is blocked (PiiLeakError) instead of being sent.
"""
from __future__ import annotations

import json
import logging
import urllib.request
from typing import Protocol

from .vault import TokenVault

log = logging.getLogger("pii_service.client")


class PiiLeakError(RuntimeError):
    """Raised when raw PII is found in an outbound payload. The request is never sent."""


class Transport(Protocol):
    def post(self, url: str, body: bytes, headers: dict[str, str]) -> bytes: ...


class HttpTransport:
    def __init__(self, timeout: float = 30.0):
        self.timeout = timeout

    def post(self, url: str, body: bytes, headers: dict[str, str]) -> bytes:
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return resp.read()


class MaskedLlmClient:
    def __init__(self, vault: TokenVault, transport: Transport, base_url: str,
                 api_key: str = "", model: str = "gpt-4o-mini", embed_model: str = "text-embedding-3-small"):
        self.vault = vault
        self.transport = transport
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.model = model
        self.embed_model = embed_model
        self.last_outbound: bytes | None = None  # read by the dev-only payload viewer

    # -- guard ----------------------------------------------------------
    def _send(self, document_id: str, path: str, payload: dict) -> dict:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        decoded = body.decode("utf-8")
        leaked = [v for v in self.vault.raw_values(document_id) if v and v in decoded]
        if leaked:
            log.error("Blocked outbound request for %s: %d raw PII values found", document_id, len(leaked))
            raise PiiLeakError(f"{len(leaked)} raw PII value(s) found in outbound payload")
        self.last_outbound = body
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        log.info("Outbound %s for %s (%d bytes)", path, document_id, len(body))
        return json.loads(self.transport.post(self.base_url + path, body, headers))

    # -- public API -----------------------------------------------------
    def complete(self, document_id: str, prompt: str, system: str | None = None) -> str:
        """Masks the prompt, calls the LLM, and returns the (still masked) answer.
        Answers stay masked at rest; the UI rehydrates tokens only at render time."""
        masked = self.vault.mask(document_id, prompt).masked_text
        messages = []
        if system:
            messages.append({"role": "system", "content": self.vault.mask(document_id, system).masked_text})
        messages.append({"role": "user", "content": masked})
        data = self._send(document_id, "/chat/completions", {"model": self.model, "messages": messages})
        return data["choices"][0]["message"]["content"]

    def embed(self, document_id: str, texts: list[str]) -> list[list[float]]:
        masked = [self.vault.mask(document_id, t).masked_text for t in texts]
        data = self._send(document_id, "/embeddings", {"model": self.embed_model, "input": masked})
        return [d["embedding"] for d in data["data"]]
