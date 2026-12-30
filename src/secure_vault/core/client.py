"""Block A (Daniel): IoT device Secure Vault TCP client."""


class SecureVaultClient:
    """Runs M1-M4 mutual authentication, sends sensor data, and rotates vault."""

    def __init__(self, device_id: str, vault, host: str = "127.0.0.1", port: int = 9000, cipher_mode: str = "cbc") -> None:
        self.device_id = device_id
        self.vault = vault
        self.host = host
        self.port = port
        self.cipher_mode = cipher_mode

    def run_session(self, sensor_payload: bytes) -> None:
        raise NotImplementedError("Implement client-side M1-M4 + DATA + CLOSE flow.")
