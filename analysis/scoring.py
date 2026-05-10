"""Heuristics for ranking likely plaintext."""

from __future__ import annotations

from analysis.frequency import COMMON_WORDS, ENGLISH_LETTER_FREQUENCIES

PRINTABLE_BYTES = set(range(32, 127)) | {9, 10, 13}
COMMON_PUNCTUATION = set(b".,;:'\"!?()-[]{}_/\\@#$%&*+=<>|`~")


def printable_ratio(data: bytes) -> float:
    """Return the ratio of bytes that are printable ASCII or normal whitespace."""

    if not data:
        return 0.0
    printable = sum(1 for byte in data if byte in PRINTABLE_BYTES)
    return printable / len(data)


def _control_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    controls = sum(1 for byte in data if byte < 32 and byte not in {9, 10, 13})
    return controls / len(data)


def _letter_frequency_score(text: str) -> float:
    letters = [char for char in text.lower() if "a" <= char <= "z"]
    if not letters:
        return 0.0

    total = len(letters)
    observed = {letter: letters.count(letter) / total for letter in ENGLISH_LETTER_FREQUENCIES}
    distance = sum(
        abs(observed[letter] - expected)
        for letter, expected in ENGLISH_LETTER_FREQUENCIES.items()
    )

    # A smaller distance is better. The divisor keeps this component in a
    # friendly 0-1 range for typical short CTF plaintexts.
    return max(0.0, 1.0 - (distance / 1.6))


def english_score(data: bytes) -> float:
    """Score how much data looks like English plaintext on a 0-100 scale."""

    if not data:
        return 0.0

    text = data.decode("utf-8", errors="replace")
    lower_text = f" {text.lower()} "

    printable = printable_ratio(data)
    controls = _control_ratio(data)
    letters_or_space = sum(
        1 for byte in data if byte == 32 or 65 <= byte <= 90 or 97 <= byte <= 122
    ) / len(data)
    digits = sum(1 for byte in data if 48 <= byte <= 57) / len(data)
    punctuation = sum(1 for byte in data if byte in COMMON_PUNCTUATION) / len(data)
    frequency = _letter_frequency_score(text)
    common_word_hits = sum(lower_text.count(word) for word in COMMON_WORDS)
    word_bonus = min(1.0, common_word_hits / 4)

    score = (
        printable * 35
        + letters_or_space * 25
        + frequency * 25
        + word_bonus * 10
        + min(0.08, digits + punctuation) * 62.5
    )
    score -= controls * 60

    # Penalize mojibake-like replacement characters and null bytes.
    score -= text.count("\ufffd") * 1.5
    score -= data.count(0) * 2

    return max(0.0, min(100.0, score))


def confidence_label(score: float) -> str:
    """Convert a numeric score into a compact confidence label."""

    if score >= 80:
        return "high"
    if score >= 60:
        return "medium"
    if score >= 40:
        return "low"
    return "very low"
