"""Small in-process registry for cipher modules."""

from __future__ import annotations

from ciphers.base import CipherModule

_REGISTRY: dict[str, CipherModule] = {}


def register_cipher(cipher: CipherModule) -> None:
    """Register a cipher module by its lowercase name."""

    _REGISTRY[cipher.name.lower()] = cipher


def get_cipher(name: str) -> CipherModule:
    """Fetch a registered cipher by name."""

    try:
        return _REGISTRY[name.lower()]
    except KeyError as exc:
        available = ", ".join(sorted(_REGISTRY)) or "none"
        raise ValueError(f"Unknown cipher '{name}'. Available ciphers: {available}") from exc


def list_ciphers() -> list[str]:
    """Return registered cipher names."""

    return sorted(_REGISTRY)
