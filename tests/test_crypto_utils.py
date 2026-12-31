import pytest

from secure_vault.common.crypto_utils import decrypt_payload, encrypt_payload


@pytest.mark.parametrize("mode", ["cbc", "gcm"])
@pytest.mark.parametrize("key_bytes", [16, 32])
@pytest.mark.parametrize("size", [0, 1, 15, 16, 100])
def test_round_trip(mode, key_bytes, size):
    key, plaintext = bytes(range(key_bytes)), b"x" * size
    iv, ciphertext, tag = encrypt_payload(key, plaintext, mode)
    assert decrypt_payload(key, iv, ciphertext, mode, tag) == plaintext


def test_output_sizes_match_spec():
    iv, ciphertext, tag = encrypt_payload(bytes(16), b"x" * 16, "cbc")
    assert (len(iv), len(ciphertext), tag) == (16, 32, None)
    nonce, ciphertext, tag = encrypt_payload(bytes(16), b"x" * 16, "gcm")
    assert (len(nonce), len(ciphertext), len(tag)) == (12, 16, 16)


@pytest.mark.parametrize("mode", ["cbc", "gcm"])
def test_iv_is_fresh_for_every_message(mode):
    assert len({encrypt_payload(bytes(16), b"same", mode)[0] for _ in range(50)}) == 50


def test_known_answers():
    # CBC: NIST SP 800-38A F.2.1, first block (our output adds a padding block).
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    iv = bytes(range(16))
    plaintext = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    ciphertext = enc.update(plaintext + b"\x10" * 16) + enc.finalize()
    assert ciphertext[:16].hex() == "7649abac8119b246cee98e9b12e9197d"
    assert decrypt_payload(key, iv, ciphertext, "cbc") == plaintext

    # GCM: test case 2 of the GCM specification (McGrew & Viega).
    ciphertext = bytes.fromhex("0388dace60b6a392f328c2b971b2fe78")
    tag = bytes.fromhex("ab6e47d42cec13bdf53a67b21257bddf")
    assert decrypt_payload(bytes(16), bytes(12), ciphertext, "gcm", tag) == bytes(16)


def test_gcm_rejects_wrong_key_and_missing_tag():
    nonce, ciphertext, tag = encrypt_payload(bytes(16), b"reading", "gcm")
    with pytest.raises(ValueError):
        decrypt_payload(b"\x01" * 16, nonce, ciphertext, "gcm", tag)
    with pytest.raises(ValueError):
        decrypt_payload(bytes(16), nonce, ciphertext, "gcm", None)


def test_unknown_mode_is_rejected():
    with pytest.raises(ValueError):
        encrypt_payload(bytes(16), b"x", "ecb")
    with pytest.raises(ValueError):
        decrypt_payload(bytes(16), bytes(16), bytes(16), "ecb")
