"""Normal-operation tests for the temporary stand-in peer.

TODO(BLOCK-A): point these at the core/ client and server once they are implemented.
"""

import hashlib
import hmac
import threading

import pytest

from secure_vault.security.reference_peer import (
    AuthenticationError,
    ReferenceClient,
    ReferenceServer,
    ReferenceVault,
)


def make_pair(server, device_id="dev-01", n=16, key_bits=128):
    """Provision a device: client and server get separate copies of the same vault."""
    vault = ReferenceVault.generate(n, key_bits)
    server.devices[device_id] = ReferenceVault(vault.keys)
    return ReferenceClient(device_id, vault, port=server.port, cipher_mode=server.cipher_mode)


@pytest.mark.parametrize("mode", ["cbc", "gcm"])
@pytest.mark.parametrize("n,key_bits", [(16, 128), (16, 256), (64, 128), (256, 256)])
def test_consecutive_sessions_stay_in_sync(mode, n, key_bits):
    with ReferenceServer(port=0, cipher_mode=mode) as server:
        client = make_pair(server, n=n, key_bits=key_bits)
        seen = [list(client.vault.keys)]
        for i in range(3):
            client.run_session(b"temp=%d" % i)
            assert client.vault.keys == server.devices["dev-01"].keys
            assert client.vault.keys not in seen
            seen.append(list(client.vault.keys))
        assert server.received == [("dev-01", b"temp=%d" % i) for i in range(3)]
        assert server.errors == []
        assert server.pending_challenges == {}


def test_concurrent_devices():
    with ReferenceServer(port=0) as server:
        clients = [make_pair(server, f"dev-{i}") for i in range(3)]
        threads = [
            threading.Thread(target=lambda c=c: [c.run_session(b"x") for _ in range(5)])
            for c in clients
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
        assert server.errors == []
        assert len(server.received) == 15
        for c in clients:
            assert c.vault.keys == server.devices[c.device_id].keys


@pytest.mark.parametrize("mode", ["cbc", "gcm"])
def test_wrong_vault_is_rejected_without_rotation(mode):
    with ReferenceServer(port=0, cipher_mode=mode) as server:
        client = make_pair(server)
        client.vault = ReferenceVault.generate(16, 128)
        before = list(client.vault.keys), list(server.devices["dev-01"].keys)
        with pytest.raises((AuthenticationError, OSError)):
            client.run_session(b"x")
        assert (client.vault.keys, server.devices["dev-01"].keys) == before
        assert server.received == []


def test_unknown_device_is_rejected():
    with ReferenceServer(port=0) as server:
        client = ReferenceClient("ghost", ReferenceVault.generate(16, 128), port=server.port)
        with pytest.raises((AuthenticationError, OSError)):
            client.run_session(b"x")
        assert server.received == []


def test_rotation_matches_paper_formula():
    # Three 16-byte keys = 48 bytes, so the second 32-byte block needs zero padding.
    keys = [bytes([i]) * 16 for i in (1, 2, 3)]
    vault = ReferenceVault(keys)
    vault.rotate_hmac(b"session data")

    h = hmac.new(b"session data", b"".join(keys), hashlib.sha256).digest()
    h_xor_1 = h[:-1] + bytes([h[-1] ^ 1])
    block0 = bytes(a ^ b for a, b in zip(keys[0] + keys[1], h))
    block1 = bytes(a ^ b for a, b in zip(keys[2], h_xor_1))
    assert vault.keys == [block0[:16], block0[16:], block1]
