"""Logging filter that scrubs any raw PII known to the vault from every log record."""
from __future__ import annotations

import logging

from .vault import TokenVault


class PiiScrubbingFilter(logging.Filter):
    def __init__(self, vault: TokenVault):
        super().__init__()
        self.vault = vault

    def filter(self, record: logging.LogRecord) -> bool:
        message = record.getMessage()
        record.msg = self.vault.scrub(message)
        record.args = None
        return True


def install(vault: TokenVault, logger_name: str = "") -> PiiScrubbingFilter:
    """Attach the filter to every handler of the given logger (root by default)."""
    f = PiiScrubbingFilter(vault)
    logger = logging.getLogger(logger_name)
    if not logger.handlers:
        logging.basicConfig(level=logging.INFO)
    for h in logger.handlers:
        h.addFilter(f)
    return f
