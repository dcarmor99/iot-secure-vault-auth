"""Block A (Daniel): Secure Vault state, key derivation, and HMAC rotation."""

import os
from typing import List, Sequence

from secure_vault.common.crypto_utils import xor_bytes


class SecureVault:
    """Holds n keys of m bits and rotates them via HMAC after each session."""

    def __init__(self, keys: Sequence[bytes]) -> None:
        if not keys:
            raise ValueError("Vault must contain at least one key.")
        self.keys: List[bytes] = list(keys)

    @classmethod
    def generate(cls, n: int, key_bits: int) -> "SecureVault":
        key_bytes = key_bits // 8
        return cls([os.urandom(key_bytes) for _ in range(n)])

    @property
    def n(self) -> int:
        return len(self.keys)

    @property
    def key_bytes(self) -> int:
        return len(self.keys[0])

    def analytical_state_bytes(self) -> int:
        """Exact analytical vault footprint in bytes (n * m / 8)."""
        return self.n * self.key_bytes

    def derive_challenge_key(self, indices: Sequence[int]) -> bytes:
        """Derive k1 = K[c1] XOR ... XOR K[cp]."""
        return xor_bytes(self.keys[idx] for idx in indices)

    def rotate_hmac(self, session_data: bytes) -> None:
        """Rotate all vault keys using HMAC-SHA256 keyed by session_data."""
        raise NotImplementedError("Implement HMAC-based vault rotation per paper Section IV.")
