from secure_vault.common.config import ProtocolConfig
from secure_vault.common.protocol import encode_message


def test_config_validation():
    cfg = ProtocolConfig(vault_size_n=16, key_bits_m=128, challenge_size_p=4)
    cfg.validate()


def test_encode_message_length_prefix():
    frame = encode_message({"type": "M1", "device_id": "dev-01", "session_id": "s-1"})
    length = int.from_bytes(frame[:4], "big")
    assert length == len(frame) - 4
