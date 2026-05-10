"""Entropy helpers."""

from __future__ import annotations

from math import log2

from analysis.frequency import byte_frequency


def shannon_entropy(data: bytes) -> float:
    """Return Shannon entropy in bits per byte, from 0.0 to 8.0."""

    if not data:
        return 0.0

    total = len(data)
    entropy = 0.0
    for count in byte_frequency(data).values():
        probability = count / total
        entropy -= probability * log2(probability)
    return entropy
