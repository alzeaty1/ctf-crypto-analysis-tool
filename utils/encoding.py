"""Input decoding and light encoding detection."""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass


class EncodingError(ValueError):
    """Raised when user-supplied encoded data cannot be decoded."""


@dataclass(frozen=True)
class DecodedInput:
    """Decoded bytes plus the format chosen by the loader."""

    data: bytes
    encoding: str
    notes: str = ""


def strip_ascii_whitespace(text: str) -> str:
    """Remove whitespace that often appears in copied CTF ciphertexts."""

    return "".join(text.split())


def decode_base64(text: str) -> bytes:
    """Strictly decode Base64 text."""

    compact = strip_ascii_whitespace(text)
    if not compact:
        raise EncodingError("Base64 input is empty")
    try:
        return base64.b64decode(compact, validate=True)
    except binascii.Error as exc:
        raise EncodingError("Invalid Base64 input") from exc


def decode_hex(text: str) -> bytes:
    """Decode hexadecimal text, ignoring whitespace."""

    compact = strip_ascii_whitespace(text)
    if not compact:
        raise EncodingError("Hex input is empty")
    if len(compact) % 2 != 0:
        raise EncodingError("Hex input must contain an even number of digits")
    try:
        return bytes.fromhex(compact)
    except ValueError as exc:
        raise EncodingError("Invalid hex input") from exc


def decode_by_format(raw: bytes, input_format: str) -> DecodedInput:
    """Decode bytes according to an explicit or automatic format."""

    normalized = input_format.lower()
    if normalized == "raw":
        return DecodedInput(raw, "raw")
    if normalized == "text":
        return DecodedInput(raw.decode("utf-8").encode("utf-8"), "text")

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        if normalized == "auto":
            return DecodedInput(raw, "raw", "binary data; using raw bytes")
        raise EncodingError(f"{input_format} input must be UTF-8 text") from exc

    if normalized == "base64":
        return DecodedInput(decode_base64(text), "base64")
    if normalized == "hex":
        return DecodedInput(decode_hex(text), "hex")
    if normalized == "auto":
        return detect_input(text)

    raise EncodingError(f"Unsupported input format '{input_format}'")


def detect_input(text: str) -> DecodedInput:
    """Best-effort decoding for generic analysis.

    Hex is preferred when a string is clearly even-length hex because many hex
    strings are also technically valid Base64. Raw text is the safe fallback.
    """

    compact = strip_ascii_whitespace(text)
    if compact:
        is_even_hex = len(compact) % 2 == 0 and all(char in "0123456789abcdefABCDEF" for char in compact)
        if is_even_hex:
            try:
                return DecodedInput(decode_hex(compact), "hex", "auto-detected hex")
            except EncodingError:
                pass

        looks_base64 = len(compact) % 4 == 0 and all(
            char.isalnum() or char in "+/=" for char in compact
        )
        if looks_base64:
            try:
                decoded = decode_base64(compact)
                if decoded:
                    return DecodedInput(decoded, "base64", "auto-detected Base64")
            except EncodingError:
                pass

    return DecodedInput(text.encode("utf-8"), "text", "using raw text")


def display_key(key: bytes) -> str:
    """Render a key as text when readable, otherwise as hex."""

    if not key:
        return ""
    if all(byte in set(range(32, 127)) for byte in key):
        return key.decode("utf-8", errors="replace")
    return f"hex:{key.hex()}"
