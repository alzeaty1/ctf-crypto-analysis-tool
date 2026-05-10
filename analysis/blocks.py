"""Repeated-block analysis, useful for spotting ECB-like ciphertext."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class RepeatedBlock:
    """A block value that appears more than once."""

    block_hex: str
    count: int
    positions: list[int]


def find_repeated_blocks(data: bytes, block_size: int = 16) -> list[RepeatedBlock]:
    """Find repeated fixed-size blocks in data.

    AES has a 16-byte block size, so that is the default. The helper is generic
    because repeated chunks are useful for other block-based exercises too.
    """

    if block_size <= 0:
        raise ValueError("block_size must be positive")

    seen: dict[bytes, list[int]] = {}
    for index in range(0, len(data) - (len(data) % block_size), block_size):
        block = data[index : index + block_size]
        seen.setdefault(block, []).append(index // block_size)

    repeated: list[RepeatedBlock] = []
    for block, positions in seen.items():
        if len(positions) > 1:
            repeated.append(
                RepeatedBlock(block_hex=block.hex(), count=len(positions), positions=positions)
            )

    return sorted(repeated, key=lambda item: item.count, reverse=True)


def repeated_block_ratio(data: bytes, block_size: int = 16) -> float:
    """Return the fraction of complete blocks that are repeated."""

    complete_blocks = len(data) // block_size
    if complete_blocks == 0:
        return 0.0

    repeats = sum(block.count - 1 for block in find_repeated_blocks(data, block_size))
    return repeats / complete_blocks
