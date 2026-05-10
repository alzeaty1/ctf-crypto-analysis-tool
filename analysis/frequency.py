"""Frequency tables used by simple English-language scoring."""

from __future__ import annotations

# Approximate English letter frequencies. These do not need to be perfect for
# CTF work; they provide a useful signal when ranking many possible plaintexts.
ENGLISH_LETTER_FREQUENCIES: dict[str, float] = {
    "a": 0.0812,
    "b": 0.0149,
    "c": 0.0271,
    "d": 0.0432,
    "e": 0.1202,
    "f": 0.0230,
    "g": 0.0203,
    "h": 0.0592,
    "i": 0.0731,
    "j": 0.0010,
    "k": 0.0069,
    "l": 0.0398,
    "m": 0.0261,
    "n": 0.0695,
    "o": 0.0768,
    "p": 0.0182,
    "q": 0.0011,
    "r": 0.0602,
    "s": 0.0628,
    "t": 0.0910,
    "u": 0.0288,
    "v": 0.0111,
    "w": 0.0209,
    "x": 0.0017,
    "y": 0.0211,
    "z": 0.0007,
}

COMMON_WORDS: tuple[str, ...] = (
    " the ",
    " and ",
    " that ",
    " have ",
    " for ",
    " not ",
    " with ",
    " you ",
    " this ",
    " flag",
    " key",
    " secret",
)


def byte_frequency(data: bytes) -> dict[int, int]:
    """Count byte occurrences in a bytestring."""

    counts: dict[int, int] = {}
    for byte in data:
        counts[byte] = counts.get(byte, 0) + 1
    return counts
