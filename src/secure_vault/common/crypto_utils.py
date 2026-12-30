"""Shared cryptographic primitives (AES-CBC, AES-GCM, HMAC-SHA256, XOR)."""

from typing import Iterable, Optional, Tuple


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
    """Return (iv_or_nonce, ciphertext, tag_or_none). To be implemented jointly."""
    raise NotImplementedError("Implement AES-CBC and AES-GCM encryption.")


def decrypt_payload(
    key: bytes,
    iv: bytes,
    ciphertext: bytes,
    mode: str = "cbc",
    tag: Optional[bytes] = None,
) -> bytes:
    """Decrypt payload according to mode. To be implemented jointly."""
    raise NotImplementedError("Implement AES-CBC and AES-GCM decryption.")
