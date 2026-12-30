"""Shared configuration and experimental parameter defaults."""

from dataclasses import dataclass
from typing import Literal

CipherMode = Literal["cbc", "gcm"]


@dataclass(frozen=True)
class ProtocolConfig:
    vault_size_n: int = 16          # Number of keys in the vault (n)
    key_bits_m: int = 128           # Key length in bits (m in {128, 256})
    challenge_size_p: int = 4       # Distinct key indices per challenge (p < n)
    cipher_mode: CipherMode = "cbc" # "cbc" (unauthenticated) or "gcm" (AEAD patch)
    server_host: str = "127.0.0.1"
    server_port: int = 9000
    proxy_port: int = 9001

    def validate(self) -> None:
        if self.key_bits_m not in (128, 256):
            raise ValueError("key_bits_m must be 128 or 256.")
        if not (1 <= self.challenge_size_p < self.vault_size_n):
            raise ValueError("challenge_size_p must satisfy 1 <= p < n.")
