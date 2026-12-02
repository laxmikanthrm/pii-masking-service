"""Per-document token mapper backed by SQLite.

Raw values only ever live here (server side). Tokens are stable within a document:
the same person always becomes [CLIENT_1], so the LLM keeps document context.
"""
from __future__ import annotations

import re
import sqlite3
import threading
from dataclasses import dataclass

from .detector import Entity, detect

TOKEN_PREFIX = {
    "PERSON": "CLIENT", "SSN": "SSN", "EMAIL": "EMAIL", "PHONE": "PHONE",
    "ACCOUNT": "ACCOUNT", "ADDRESS": "ADDRESS", "AMOUNT": "AMOUNT",
}
TOKEN_RE = re.compile(r"\[(?:CLIENT|SSN|EMAIL|PHONE|ACCOUNT|ADDRESS|AMOUNT)_\d+\]")


@dataclass
class MaskResult:
    document_id: str
    masked_text: str
    entities: list[Entity]

    @property
    def counts(self) -> dict[str, int]:
        c: dict[str, int] = {}
        for e in self.entities:
            c[e.type] = c.get(e.type, 0) + 1
        return c


def _norm(value: str) -> str:
    return re.sub(r"\s+", " ", value).strip().lower()


class TokenVault:
    def __init__(self, path: str = ":memory:"):
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._lock = threading.Lock()
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS pii_map (document_id TEXT, token TEXT, entity_type TEXT,"
            " raw_value TEXT, norm_value TEXT, PRIMARY KEY (document_id, token))"
        )
        # Aliases (e.g. bare surname "Smith") reuse the canonical person's token.
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS pii_alias (document_id TEXT, token TEXT, raw_value TEXT,"
            " PRIMARY KEY (document_id, raw_value))"
        )
        self._db.commit()

    # -- internal -------------------------------------------------------
    def _token_for(self, doc: str, ent: Entity) -> str:
        if ent.canonical:
            token = self._token_for(doc, Entity(ent.type, ent.start, ent.end, ent.canonical))
            self._db.execute("INSERT OR IGNORE INTO pii_alias VALUES (?,?,?)", (doc, token, ent.text))
            return token
        norm = _norm(ent.text)
        row = self._db.execute(
            "SELECT token FROM pii_map WHERE document_id=? AND entity_type=? AND norm_value=?",
            (doc, ent.type, norm),
        ).fetchone()
        if row:
            return row[0]
        prefix = TOKEN_PREFIX[ent.type]
        n = self._db.execute(
            "SELECT COUNT(*) FROM pii_map WHERE document_id=? AND entity_type=?", (doc, ent.type)
        ).fetchone()[0] + 1
        token = f"[{prefix}_{n}]"
        self._db.execute(
            "INSERT INTO pii_map VALUES (?,?,?,?,?)", (doc, token, ent.type, ent.text, norm)
        )
        return token

    # -- public API -----------------------------------------------------
    def mask(self, document_id: str, text: str) -> MaskResult:
        ents = detect(text)
        with self._lock:
            pieces, cursor = [], 0
            for e in ents:
                pieces.append(text[cursor:e.start])
                pieces.append(self._token_for(document_id, e))
                cursor = e.end
            pieces.append(text[cursor:])
            self._db.commit()
        return MaskResult(document_id, "".join(pieces), ents)

    def mapping(self, document_id: str) -> dict[str, str]:
        rows = self._db.execute(
            "SELECT token, raw_value FROM pii_map WHERE document_id=?", (document_id,)
        ).fetchall()
        return dict(rows)

    def raw_values(self, document_id: str | None = None) -> list[str]:
        rows = []
        for table in ("pii_map", "pii_alias"):
            if document_id is None:
                rows += self._db.execute(f"SELECT raw_value FROM {table}").fetchall()
            else:
                rows += self._db.execute(
                    f"SELECT raw_value FROM {table} WHERE document_id=?", (document_id,)
                ).fetchall()
        return [r[0] for r in rows]

    def unmask(self, document_id: str, text: str) -> str:
        m = self.mapping(document_id)
        return TOKEN_RE.sub(lambda t: m.get(t.group(0), t.group(0)), text)

    def scrub(self, text: str) -> str:
        """Replace any raw value known to the vault (any document) with a redaction marker.
        Used by the logging filter as a last line of defence."""
        for raw in sorted(set(self.raw_values()), key=len, reverse=True):
            text = text.replace(raw, "[REDACTED]")
        return text
