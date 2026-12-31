"""Tests for the attack proxy: passive forwarding plus the replay, bitflip and drop-last modes.

TODO(BLOCK-A): run these against the core/ client and server once they are implemented.
"""

import json
import socket
import threading

import pytest

from secure_vault.common.protocol import encode_message, recv_exact
from secure_vault.security.proxy import AttackProxy
from secure_vault.security.reference_peer import (
    AuthenticationError,
    ReferenceClient,
    ReferenceServer,
    ReferenceVault,
)

SESSION_FLOW = [
    ("client->server", "M1"),
    ("server->client", "M2"),
    ("client->server", "M3"),
    ("server->client", "M4"),
    ("client->server", "DATA"),
    ("client->server", "CLOSE"),
]


def make_client(server, proxy, device_id="dev-01"):
    vault = ReferenceVault.generate(16, 128)
    server.devices[device_id] = ReferenceVault(vault.keys)
    return ReferenceClient(
        device_id, vault, port=proxy.listen_port, cipher_mode=server.cipher_mode
    )


@pytest.mark.parametrize("mode", ["cbc", "gcm"])
def test_sessions_work_through_proxy_and_are_logged(mode):
    with ReferenceServer(port=0, cipher_mode=mode) as server:
        with AttackProxy(listen_port=0, target_port=server.port) as proxy:
            client = make_client(server, proxy)
            for i in range(3):
                client.run_session(b"temp=%d" % i)
                assert client.vault.keys == server.devices["dev-01"].keys

        assert server.received == [("dev-01", b"temp=%d" % i) for i in range(3)]
        assert server.errors == []
        for connection in (1, 2, 3):
            seen = [(r.direction, r.msg_type) for r in proxy.records if r.connection == connection]
            assert seen == SESSION_FLOW
        times = [r.time_s for r in proxy.records]
        assert times == sorted(times)


def test_eavesdropper_sees_identity_but_not_payload():
    secret = b"temperature=21.5"
    with ReferenceServer(port=0) as server:
        with AttackProxy(listen_port=0, target_port=server.port) as proxy:
            make_client(server, proxy).run_session(secret)
    assert proxy.records[0].message["device_id"] == "dev-01"
    assert secret.decode() not in json.dumps([r.message for r in proxy.records])
    assert set(proxy.records[4].message) == {"type", "iv", "ciphertext", "tag"}


def test_concurrent_devices_are_kept_apart():
    with ReferenceServer(port=0) as server:
        with AttackProxy(listen_port=0, target_port=server.port) as proxy:
            clients = [make_client(server, proxy, f"dev-{i}") for i in range(3)]
            threads = [threading.Thread(target=c.run_session, args=(b"x",)) for c in clients]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=30)
        assert server.errors == []
        assert len(server.received) == 3
        for connection in (1, 2, 3):
            seen = [(r.direction, r.msg_type) for r in proxy.records if r.connection == connection]
            assert seen == SESSION_FLOW


def test_frames_are_forwarded_byte_for_byte():
    # Odd spacing, non-JSON and empty bodies would all change if the proxy re-encoded them.
    bodies = [b'{ "type" : "M1" }', b"\xff\x00not json", b"", b"[1, 2]"]
    frames = [len(b).to_bytes(4, "big") + b for b in bodies]
    stream = b"".join(frames)
    with socket.create_server(("127.0.0.1", 0)) as target:
        target.settimeout(5)
        with AttackProxy(listen_port=0, target_port=target.getsockname()[1]) as proxy:
            with socket.create_connection(("127.0.0.1", proxy.listen_port), timeout=5) as client:
                client.sendall(stream)
                upstream, _ = target.accept()
                with upstream:
                    upstream.settimeout(5)
                    assert recv_exact(upstream, len(stream)) == stream
                    reply = encode_message({"type": "M2"})
                    upstream.sendall(reply)
                    assert recv_exact(client, len(reply)) == reply
    assert [r.msg_type for r in proxy.records] == ["M1", None, None, None, "M2"]
    assert [r.wire_bytes for r in proxy.records] == [len(f) for f in frames] + [len(reply)]


def test_log_file_has_one_json_line_per_frame(tmp_path):
    with ReferenceServer(port=0) as server:
        with AttackProxy(listen_port=0, target_port=server.port) as proxy:
            make_client(server, proxy).run_session(b"x")
    path = tmp_path / "logs" / "passive.jsonl"
    proxy.write_log(path)
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    assert [(r["direction"], r["msg_type"]) for r in rows] == SESSION_FLOW
    assert [r["wire_bytes"] for r in rows] == [r.wire_bytes for r in proxy.records]


def test_unreachable_target_hangs_up_on_client():
    with socket.create_server(("127.0.0.1", 0)) as unused:
        dead_port = unused.getsockname()[1]
    with AttackProxy(listen_port=0, target_port=dead_port) as proxy:
        with socket.create_connection(("127.0.0.1", proxy.listen_port), timeout=10) as client:
            assert client.recv(1) == b""


def test_stop_cuts_open_connections():
    with socket.create_server(("127.0.0.1", 0)) as target:
        target.settimeout(5)
        proxy = AttackProxy(listen_port=0, target_port=target.getsockname()[1])
        proxy.start()
        with socket.create_connection(("127.0.0.1", proxy.listen_port), timeout=5) as client:
            upstream, _ = target.accept()
            with upstream:
                # One round trip guarantees the proxy has registered the connection.
                frame = encode_message({"type": "M1"})
                client.sendall(frame)
                upstream.settimeout(5)
                recv_exact(upstream, len(frame))
                proxy.stop()
                assert client.recv(1) == b""
                assert upstream.recv(1) == b""


def test_unknown_mode_is_rejected():
    with pytest.raises(ValueError):
        AttackProxy(listen_port=0, mode="sabotage").start()


# --- Active attack modes ---------------------------------------------------------------


def test_replay_of_a_whole_session_is_rejected():
    # The server issues a fresh challenge each session, so stale M3 must not authenticate.
    with ReferenceServer(port=0, cipher_mode="cbc") as server:
        with AttackProxy(listen_port=0, target_port=server.port, mode="replay") as proxy:
            make_client(server, proxy).run_session(b"temp=1")
            assert len(server.received) == 1

            result = proxy.replay_session(1)
            assert not result.accepted
            assert "M4" not in result.server_message_types
        # The replayed DATA was never delivered, and the stale M3 was logged as an error.
        assert len(server.received) == 1
        assert len(server.errors) >= 1


def test_bitflip_on_data_is_rejected_by_gcm():
    with ReferenceServer(port=0, cipher_mode="gcm") as server:
        with AttackProxy(
            listen_port=0, target_port=server.port, mode="bitflip", bitflip_field="iv"
        ) as proxy:
            make_client(server, proxy).run_session(b"temperature=21.5")
        assert server.received == []                       # tampered payload refused
        assert any("GCM" in e or "auth" in e.lower() for e in server.errors)
        assert sum(r.tampered for r in proxy.records) == 1


def test_bitflip_on_data_is_silently_accepted_by_cbc():
    secret = b"temperature=21.5"                            # exactly one AES block
    with ReferenceServer(port=0, cipher_mode="cbc") as server:
        with AttackProxy(
            listen_port=0, target_port=server.port, mode="bitflip", bitflip_field="iv"
        ) as proxy:
            make_client(server, proxy).run_session(secret)
        # CBC has no integrity check: the server accepts altered data without error.
        assert server.errors == []
        assert len(server.received) == 1
        delivered = server.received[0][1]
        assert delivered != secret
        assert len(delivered) == len(secret)
        assert sum(r.tampered for r in proxy.records) == 1


def test_drop_last_desynchronizes_the_vault():
    with ReferenceServer(port=0, cipher_mode="cbc") as server:
        with AttackProxy(listen_port=0, target_port=server.port, mode="drop-last") as proxy:
            client = make_client(server, proxy)
            client.run_session(b"temp=1")
            # The DATA arrived, but CLOSE was dropped: device rotated, server did not.
            assert server.received == [("dev-01", b"temp=1")]
            assert client.vault.keys != server.devices["dev-01"].keys
            assert any(r.dropped and r.msg_type == "CLOSE" for r in proxy.records)

            # The desync is permanent: the next session can no longer authenticate.
            with pytest.raises((AuthenticationError, OSError)):
                client.run_session(b"temp=2")
        assert server.received == [("dev-01", b"temp=1")]
