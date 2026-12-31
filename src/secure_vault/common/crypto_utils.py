"""Shared cryptographic primitives (AES-CBC, AES-GCM, HMAC-SHA256, XOR)."""

import os
from typing import Iterable, Optional, Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

AES_BLOCK_BYTES = 16
GCM_NONCE_BYTES = 12
GCM_TAG_BYTES = 16


def xor_bytes(keys: Iterable[bytes]) -> bytes:
    """Compute bitwise XOR across an iterable of equal-length byte strings."""
    iterator = iter(keys)
    result = bytearray(next(iterator))
    for k in iterator:
        if len(k) != len(result):
            raise ValueError("All keys must have the same byte length.")
        for i, b in enumerate(k):
            result[i] ^= b
    return bytes(result)


def encrypt_payload(
    key: bytes, plaintext: bytes, mode: str = "cbc"
) -> Tuple[bytes, bytes, Optional[bytes]]:
    """Encrypt with a fresh random IV/nonce and return (iv_or_nonce, ciphertext, tag).

    "cbc" is AES-CBC + PKCS7 without a MAC, so tag is None. "gcm" is AES-GCM.
    """
    if mode == "cbc":
        iv = os.urandom(AES_BLOCK_BYTES)
        padder = padding.PKCS7(AES_BLOCK_BYTES * 8).padder()
        padded = padder.update(plaintext) + padder.finalize()
        encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
        return iv, encryptor.update(padded) + encryptor.finalize(), None
    if mode == "gcm":
        nonce = os.urandom(GCM_NONCE_BYTES)
        sealed = AESGCM(key).encrypt(nonce, plaintext, None)
        return nonce, sealed[:-GCM_TAG_BYTES], sealed[-GCM_TAG_BYTES:]
    raise ValueError(f"Unknown cipher mode: {mode!r}")


def decrypt_payload(
    key: bytes,
    iv: bytes,
    ciphertext: bytes,
    mode: str = "cbc",
    tag: Optional[bytes] = None,
) -> bytes:
    """Decrypt a payload; raise ValueError on bad padding (cbc) or a bad tag (gcm).

    CBC gives no integrity: a modified ciphertext can decrypt without any error.
    """
    if mode == "cbc":
        decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        padded = decryptor.update(ciphertext) + decryptor.finalize()
        unpadder = padding.PKCS7(AES_BLOCK_BYTES * 8).unpadder()
        return unpadder.update(padded) + unpadder.finalize()
    if mode == "gcm":
        if tag is None or len(tag) != GCM_TAG_BYTES:
            raise ValueError("AES-GCM requires a 16-byte authentication tag.")
        try:
            return AESGCM(key).decrypt(iv, ciphertext + tag, None)
        except InvalidTag as exc:
            raise ValueError("AES-GCM authentication failed.") from exc
    raise ValueError(f"Unknown cipher mode: {mode!r}")
