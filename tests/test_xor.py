from ciphers.xor import XorCipher


def test_known_key_decrypt_round_trip() -> None:
    cipher = XorCipher()
    plaintext = b"the quick brown fox jumps over the lazy dog"
    key = b"ICE"
    ciphertext = cipher.encrypt(plaintext, key)
    assert cipher.decrypt(ciphertext, key) == plaintext


def test_single_byte_bruteforce_recovers_key() -> None:
    cipher = XorCipher()
    plaintext = b"this is a simple english plaintext for testing"
    ciphertext = cipher.encrypt(plaintext, b"X")
    results = cipher.brute_force(ciphertext, keylen=1, top=3)
    assert results[0].key == "X"
    assert "simple english" in results[0].plaintext_preview


def test_repeating_key_recovery_finds_expected_key() -> None:
    cipher = XorCipher()
    plaintext = (
        b"this repeating key xor sample contains enough normal english text "
        b"for the scoring function to identify the likely key"
    )
    ciphertext = cipher.encrypt(plaintext, b"ICE")
    results = cipher.brute_force(ciphertext, min_keylen=3, max_keylen=3, top=5, beam_width=12)
    assert any(result.key == "ICE" for result in results)


def test_known_plaintext_assistance_recovers_key() -> None:
    cipher = XorCipher()
    plaintext = b"flag{training} this message starts with a known crib"
    ciphertext = cipher.encrypt(plaintext, b"key")
    results = cipher.brute_force(
        ciphertext,
        keylen=3,
        known_plaintext=b"flag{",
        known_plaintext_offset=0,
        top=3,
    )
    assert results[0].key == "key"


def test_same_key_compare_returns_pair_findings() -> None:
    cipher = XorCipher()
    key = b"shared"
    ciphertexts = [
        cipher.encrypt(b"attack at dawn with force", key),
        cipher.encrypt(b"defend at dusk with care", key),
        cipher.encrypt(b"retreat at noon if needed", key),
    ]
    results = cipher.compare_same_key(ciphertexts)
    assert any(result.mode == "same-key-pair" for result in results)
