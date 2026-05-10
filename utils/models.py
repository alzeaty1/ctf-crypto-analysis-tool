"""Structured result models shared by ciphers, analysis, and CLI output."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


def safe_text(data: bytes, limit: int = 120) -> str:
    """Return a readable preview without throwing on arbitrary bytes."""

    preview = data[:limit].decode("utf-8", errors="replace")
    if len(data) > limit:
        return f"{preview}..."
    return preview


@dataclass
class AnalysisResult:
    """One candidate, finding, or summary produced by the framework."""

    cipher: str
    mode: str
    score: float
    confidence: str
    key: str | None = None
    key_hex: str | None = None
    plaintext_preview: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)
    plaintext: bytes | None = field(default=None, repr=False)

    def to_dict(self, include_plaintext: bool = False) -> dict[str, Any]:
        """Convert the result to JSON-friendly data."""

        payload: dict[str, Any] = {
            "cipher": self.cipher,
            "mode": self.mode,
            "score": round(self.score, 3),
            "confidence": self.confidence,
            "key": self.key,
            "key_hex": self.key_hex,
            "plaintext_preview": self.plaintext_preview,
            "metadata": self.metadata,
        }
        if include_plaintext and self.plaintext is not None:
            payload["plaintext_hex"] = self.plaintext.hex()
            payload["plaintext_text"] = safe_text(self.plaintext, limit=len(self.plaintext))
        return payload
