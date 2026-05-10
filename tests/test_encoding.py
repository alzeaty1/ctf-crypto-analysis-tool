from utils.encoding import decode_base64, decode_hex, detect_input


def test_decode_hex() -> None:
    assert decode_hex("41 42 43") == b"ABC"


def test_decode_base64() -> None:
    assert decode_base64("QUJD") == b"ABC"


def test_detect_input_prefers_hex_for_even_hex_text() -> None:
    decoded = detect_input("414243")
    assert decoded.encoding == "hex"
    assert decoded.data == b"ABC"


def test_detect_input_falls_back_to_text() -> None:
    decoded = detect_input("hello world")
    assert decoded.encoding == "text"
    assert decoded.data == b"hello world"
