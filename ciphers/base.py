"""Shared cipher interface used by pluggable cipher modules."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, ClassVar

from utils.models import AnalysisResult


class CipherModule(ABC):
    """Base class every cipher plugin should implement.

    Concrete modules are intentionally small: the CLI handles input/output,
    while cipher classes focus on transforming bytes and returning structured
    results that other frontends can reuse later.
    """

    name: ClassVar[str]
    description: ClassVar[str]

    @abstractmethod
    def encrypt(self, data: bytes, key: bytes, **options: Any) -> bytes:
        """Encrypt bytes with the supplied key."""

    @abstractmethod
    def decrypt(self, data: bytes, key: bytes, **options: Any) -> bytes:
        """Decrypt bytes with the supplied key."""

    @abstractmethod
    def brute_force(self, data: bytes, **options: Any) -> list[AnalysisResult]:
        """Return candidate decryptions ordered from most to least likely."""

    @abstractmethod
    def analyze(self, data: bytes, **options: Any) -> list[AnalysisResult]:
        """Return analysis results for ciphertext of this cipher family."""
