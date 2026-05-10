"""XOR cipher analysis module."""

from __future__ import annotations

from itertools import combinations
from typing import Any, Callable

from analysis.entropy import shannon_entropy
from analysis.scoring import confidence_label, english_score, printable_ratio
from ciphers.base import CipherModule
from utils.encoding import display_key
from utils.models import AnalysisResult, safe_text

ProgressCallback = Callable[[int], None]


def xor_bytes(data: bytes, key: bytes) -> bytes:
    """XOR data with a repeating key."""

    if not key:
        raise ValueError("XOR key cannot be empty")
    return bytes(byte ^ key[index % len(key)] for index, byte in enumerate(data))


def _candidate_result(
    *,
    mode: str,
    key: bytes | None,
    plaintext: bytes,
    score: float,
    metadata: dict[str, Any] | None = None,
) -> AnalysisResult:
    """Create a consistently shaped XOR result."""

    return AnalysisResult(
        cipher="xor",
        mode=mode,
        score=score,
        confidence=confidence_label(score),
        key=display_key(key) if key else None,
        key_hex=key.hex() if key else None,
        plaintext_preview=safe_text(plaintext),
        metadata=metadata or {},
        plaintext=plaintext,
    )


class XorCipher(CipherModule):
    """Analyzer for single-byte and repeating-key XOR."""

    name = "xor"
    description = "Single-byte and repeating-key XOR analysis"

    def encrypt(self, data: bytes, key: bytes, **options: Any) -> bytes:
        """Encrypt bytes with repeating-key XOR."""

        return xor_bytes(data, key)

    def decrypt(self, data: bytes, key: bytes, **options: Any) -> bytes:
        """Decrypt bytes with repeating-key XOR.

        XOR encryption and decryption are the same operation: applying the same
        key twice cancels it out.
        """

        return xor_bytes(data, key)

    def decrypt_result(self, data: bytes, key: bytes) -> AnalysisResult:
        """Decrypt with a known key and return a structured result."""

        plaintext = self.decrypt(data, key)
        score = english_score(plaintext)
        return _candidate_result(
            mode="known-key",
            key=key,
            plaintext=plaintext,
            score=score,
            metadata={
                "key_length": len(key),
                "printable_ratio": round(printable_ratio(plaintext), 4),
                "entropy": round(shannon_entropy(plaintext), 4),
            },
        )

    def brute_force(self, data: bytes, **options: Any) -> list[AnalysisResult]:
        """Recover likely XOR keys and plaintext candidates."""

        if not data:
            raise ValueError("Ciphertext cannot be empty")

        top = int(options.get("top", 5))
        beam_width = int(options.get("beam_width", 8))
        keylen = options.get("keylen")
        min_keylen = int(options.get("min_keylen", 1))
        max_keylen = int(options.get("max_keylen", 4))
        known_plaintext = options.get("known_plaintext")
        known_plaintext_offset = options.get("known_plaintext_offset")
        progress_callback = options.get("progress_callback")

        self._validate_key_length_options(data, min_keylen, max_keylen, keylen, beam_width)
        if top <= 0:
            raise ValueError("--top must be positive")
        if keylen is None:
            max_keylen = min(max_keylen, len(data))

        if known_plaintext is not None:
            results = self._known_plaintext_assist(
                data=data,
                crib=known_plaintext,
                min_keylen=min_keylen,
                max_keylen=max_keylen,
                keylen=keylen,
                offset=known_plaintext_offset,
                top=top,
                beam_width=beam_width,
                progress_callback=progress_callback,
            )
        else:
            results = []
            for length in self._key_lengths(min_keylen, max_keylen, keylen):
                if length == 1:
                    results.extend(self._single_byte_candidates(data, limit=max(top, beam_width)))
                else:
                    results.extend(
                        self._repeating_key_candidates(
                            data,
                            key_length=length,
                            top=top,
                            beam_width=beam_width,
                        )
                    )
                if progress_callback:
                    progress_callback(1)

        return self._dedupe_and_rank(results, top)

    def analyze(self, data: bytes, **options: Any) -> list[AnalysisResult]:
        """Run a quick XOR-oriented analysis."""

        max_keylen = min(int(options.get("max_keylen", 2)), max(1, len(data)))
        top = int(options.get("top", 3))
        return self.brute_force(data, min_keylen=1, max_keylen=max_keylen, top=top)

    def compare_same_key(self, ciphertexts: list[bytes], names: list[str] | None = None) -> list[AnalysisResult]:
        """Compare ciphertexts that may have been encrypted with the same XOR key."""

        if len(ciphertexts) < 2:
            raise ValueError("Same-key comparison requires at least two ciphertexts")

        labels = names or [f"ciphertext {index + 1}" for index in range(len(ciphertexts))]
        results: list[AnalysisResult] = []

        for left_index, right_index in combinations(range(len(ciphertexts)), 2):
            left = ciphertexts[left_index]
            right = ciphertexts[right_index]
            overlap = min(len(left), len(right))
            pair_xor = bytes(left[pos] ^ right[pos] for pos in range(overlap))
            likely_space_positions = [
                pos for pos, byte in enumerate(pair_xor) if _is_ascii_alpha(byte)
            ]
            ratio = len(likely_space_positions) / overlap if overlap else 0.0
            score = min(100.0, ratio * 100)
            preview = "".join(chr(byte) if 32 <= byte <= 126 else "." for byte in pair_xor[:120])
            results.append(
                AnalysisResult(
                    cipher="xor",
                    mode="same-key-pair",
                    score=score,
                    confidence=confidence_label(score),
                    plaintext_preview=preview,
                    metadata={
                        "pair": [labels[left_index], labels[right_index]],
                        "overlap": overlap,
                        "likely_space_positions": likely_space_positions[:40],
                        "hint": "Alphabetic bytes in C1^C2 often suggest a space in one plaintext.",
                    },
                )
            )

        partial_key = self._estimate_many_time_pad_key(ciphertexts)
        if partial_key:
            previews = []
            for label, ciphertext in zip(labels, ciphertexts):
                recovered = bytearray()
                for position, byte in enumerate(ciphertext):
                    key_byte = partial_key.get(position)
                    recovered.append(byte ^ key_byte if key_byte is not None else ord("?"))
                previews.append({"name": label, "preview": safe_text(bytes(recovered))})

            known_positions = sorted(partial_key)
            results.insert(
                0,
                AnalysisResult(
                    cipher="xor",
                    mode="same-key-preview",
                    score=min(100.0, len(known_positions) * 100 / max(len(item) for item in ciphertexts)),
                    confidence="investigate",
                    key="partial",
                    key_hex=_partial_key_hex(partial_key, max(known_positions) + 1),
                    plaintext_preview="; ".join(item["preview"] for item in previews[:2]),
                    metadata={
                        "known_key_positions": known_positions[:80],
                        "previews": previews,
                    },
                ),
            )

        return results

    @staticmethod
    def _validate_key_length_options(
        data: bytes,
        min_keylen: int,
        max_keylen: int,
        keylen: int | None,
        beam_width: int,
    ) -> None:
        if min_keylen <= 0 or max_keylen <= 0:
            raise ValueError("Key lengths must be positive")
        if min_keylen > max_keylen:
            raise ValueError("--min-keylen cannot be greater than --max-keylen")
        if beam_width <= 0:
            raise ValueError("--beam-width must be positive")
        if keylen is not None and keylen <= 0:
            raise ValueError("--keylen must be positive")
        if keylen is not None and keylen > len(data):
            raise ValueError("--keylen cannot be longer than the ciphertext")
        if keylen is None and min_keylen > len(data):
            raise ValueError("--min-keylen cannot be longer than the ciphertext")

    @staticmethod
    def _key_lengths(min_keylen: int, max_keylen: int, keylen: int | None) -> list[int]:
        if keylen is not None:
            return [keylen]
        return list(range(min_keylen, max_keylen + 1))

    def _single_byte_candidates(self, data: bytes, limit: int) -> list[AnalysisResult]:
        candidates: list[AnalysisResult] = []
        for key_byte in range(256):
            key = bytes([key_byte])
            plaintext = self.decrypt(data, key)
            score = english_score(plaintext)
            candidates.append(
                _candidate_result(
                    mode="single-byte-bruteforce",
                    key=key,
                    plaintext=plaintext,
                    score=score,
                    metadata={
                        "key_length": 1,
                        "printable_ratio": round(printable_ratio(plaintext), 4),
                        "entropy": round(shannon_entropy(plaintext), 4),
                    },
                )
            )
        return sorted(candidates, key=lambda item: item.score, reverse=True)[:limit]

    def _best_key_bytes_for_column(self, column: bytes, limit: int) -> list[tuple[int, float]]:
        candidates: list[tuple[int, float]] = []
        for key_byte in range(256):
            plaintext = bytes(byte ^ key_byte for byte in column)
            candidates.append((key_byte, english_score(plaintext)))
        return sorted(candidates, key=lambda item: item[1], reverse=True)[:limit]

    def _repeating_key_candidates(
        self,
        data: bytes,
        *,
        key_length: int,
        top: int,
        beam_width: int,
    ) -> list[AnalysisResult]:
        columns = [data[position::key_length] for position in range(key_length)]
        key_byte_candidates = [
            self._best_key_bytes_for_column(column, limit=max(beam_width, top))
            for column in columns
        ]
        keys = self._combine_key_candidates(key_byte_candidates, beam_width=max(beam_width, top))

        results: list[AnalysisResult] = []
        for key, column_score in keys:
            plaintext = self.decrypt(data, key)
            text_score = english_score(plaintext)
            combined_score = min(100.0, (text_score * 0.85) + (column_score * 0.15))
            results.append(
                _candidate_result(
                    mode="repeating-key-bruteforce",
                    key=key,
                    plaintext=plaintext,
                    score=combined_score,
                    metadata={
                        "key_length": key_length,
                        "column_score": round(column_score, 4),
                        "printable_ratio": round(printable_ratio(plaintext), 4),
                        "entropy": round(shannon_entropy(plaintext), 4),
                        "method": "column scoring with beam search",
                    },
                )
            )

        return sorted(results, key=lambda item: item.score, reverse=True)[:top]

    @staticmethod
    def _combine_key_candidates(
        candidates_by_position: list[list[tuple[int, float]]],
        *,
        beam_width: int,
    ) -> list[tuple[bytes, float]]:
        beams: list[tuple[bytes, float]] = [(b"", 0.0)]
        for candidates in candidates_by_position:
            expanded: list[tuple[bytes, float]] = []
            for prefix, prefix_score in beams:
                for key_byte, score in candidates:
                    expanded.append((prefix + bytes([key_byte]), prefix_score + score))
            expanded.sort(key=lambda item: item[1], reverse=True)
            beams = expanded[:beam_width]

        key_count = max(1, len(candidates_by_position))
        return [(key, score / key_count) for key, score in beams]

    def _known_plaintext_assist(
        self,
        *,
        data: bytes,
        crib: bytes,
        min_keylen: int,
        max_keylen: int,
        keylen: int | None,
        offset: int | None,
        top: int,
        beam_width: int,
        progress_callback: ProgressCallback | None,
    ) -> list[AnalysisResult]:
        if not crib:
            raise ValueError("Known plaintext cannot be empty")
        if len(crib) > len(data):
            raise ValueError("Known plaintext cannot be longer than the ciphertext")
        if offset is not None and (offset < 0 or offset + len(crib) > len(data)):
            raise ValueError("--offset places known plaintext outside the ciphertext")

        results: list[AnalysisResult] = []
        for length in self._key_lengths(min_keylen, max_keylen, keylen):
            offsets = [offset] if offset is not None else range(0, len(data) - len(crib) + 1)
            for crib_offset in offsets:
                assert crib_offset is not None
                partial_key = self._derive_partial_key(data, crib, key_length=length, offset=crib_offset)
                if partial_key is None:
                    continue

                candidates = []
                for position, known_byte in enumerate(partial_key):
                    if known_byte is not None:
                        candidates.append([(known_byte, 100.0)])
                    else:
                        column = data[position::length]
                        candidates.append(
                            self._best_key_bytes_for_column(column, limit=max(beam_width, top))
                        )

                for key, column_score in self._combine_key_candidates(
                    candidates,
                    beam_width=max(beam_width, top),
                ):
                    plaintext = self.decrypt(data, key)
                    score = min(100.0, english_score(plaintext) + 5.0)
                    results.append(
                        _candidate_result(
                            mode="known-plaintext-assist",
                            key=key,
                            plaintext=plaintext,
                            score=score,
                            metadata={
                                "key_length": length,
                                "known_plaintext": safe_text(crib, limit=len(crib)),
                                "known_plaintext_offset": crib_offset,
                                "derived_key_positions": [
                                    index
                                    for index, value in enumerate(partial_key)
                                    if value is not None
                                ],
                                "column_score": round(column_score, 4),
                                "printable_ratio": round(printable_ratio(plaintext), 4),
                            },
                        )
                    )
            if progress_callback:
                progress_callback(1)

        return results

    @staticmethod
    def _derive_partial_key(
        data: bytes,
        crib: bytes,
        *,
        key_length: int,
        offset: int,
    ) -> list[int | None] | None:
        partial: list[int | None] = [None] * key_length
        for index, plain_byte in enumerate(crib):
            key_position = (offset + index) % key_length
            key_byte = data[offset + index] ^ plain_byte
            if partial[key_position] is not None and partial[key_position] != key_byte:
                return None
            partial[key_position] = key_byte
        return partial

    @staticmethod
    def _dedupe_and_rank(results: list[AnalysisResult], top: int) -> list[AnalysisResult]:
        seen: set[tuple[str, str | None]] = set()
        unique: list[AnalysisResult] = []
        for result in sorted(results, key=lambda item: item.score, reverse=True):
            identity = (result.mode, result.key_hex)
            if identity in seen:
                continue
            seen.add(identity)
            unique.append(result)
            if len(unique) >= top:
                break
        return unique

    @staticmethod
    def _estimate_many_time_pad_key(ciphertexts: list[bytes]) -> dict[int, int]:
        """Guess key bytes where many ciphertexts suggest one plaintext has a space."""

        if len(ciphertexts) < 3:
            return {}

        max_len = max(len(item) for item in ciphertexts)
        guessed_key: dict[int, int] = {}
        for position in range(max_len):
            votes: dict[int, int] = {}
            present_indexes = [
                index for index, ciphertext in enumerate(ciphertexts) if position < len(ciphertext)
            ]
            for index in present_indexes:
                space_votes = 0
                for other_index in present_indexes:
                    if index == other_index:
                        continue
                    mixed = ciphertexts[index][position] ^ ciphertexts[other_index][position]
                    if _is_ascii_alpha(mixed):
                        space_votes += 1
                if space_votes >= max(2, len(present_indexes) // 2):
                    key_byte = ciphertexts[index][position] ^ 0x20
                    votes[key_byte] = votes.get(key_byte, 0) + space_votes
            if votes:
                guessed_key[position] = max(votes.items(), key=lambda item: item[1])[0]
        return guessed_key


def _is_ascii_alpha(byte: int) -> bool:
    return 65 <= byte <= 90 or 97 <= byte <= 122


def _partial_key_hex(partial_key: dict[int, int], length: int) -> str:
    parts = []
    for position in range(length):
        byte = partial_key.get(position)
        parts.append("??" if byte is None else f"{byte:02x}")
    return "".join(parts)
