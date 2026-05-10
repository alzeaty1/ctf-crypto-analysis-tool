from analysis.blocks import find_repeated_blocks, repeated_block_ratio
from analysis.entropy import shannon_entropy
from analysis.scoring import english_score, printable_ratio


def test_printable_ratio() -> None:
    assert printable_ratio(b"ABC\n") == 1.0
    assert printable_ratio(b"\x00\x01A") < 0.5


def test_entropy_bounds() -> None:
    assert shannon_entropy(b"") == 0.0
    assert shannon_entropy(b"AAAAAA") == 0.0
    assert 1.0 < shannon_entropy(b"ABCDEF") <= 8.0


def test_repeated_blocks_detect_ecb_style_data() -> None:
    data = b"YELLOW SUBMARINE" * 4
    repeated = find_repeated_blocks(data, block_size=16)
    assert repeated
    assert repeated[0].count == 4
    assert repeated_block_ratio(data, block_size=16) == 0.75


def test_english_score_ranks_plaintext_over_binary_noise() -> None:
    assert english_score(b"this is a normal english sentence") > english_score(b"\x00\xff\x01\x02")
