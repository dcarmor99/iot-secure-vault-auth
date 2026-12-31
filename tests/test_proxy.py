"""Tests for the passive (forward-and-log) proxy.

TODO(BLOCK-A): run these against the core/ client and server once they are implemented.
"""

import json
import socket
import threading

import pytest

from secure_vault.common.protocol import encode_message, recv_exact
from secure_vault.security.proxy import AttackProxy
from secure_vault.security.reference_peer import ReferenceClient, ReferenceServer, ReferenceVault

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


@pytest.mark.parametrize("mode", ["replay", "bitflip", "drop-last"])
def test_active_modes_are_not_implemented_yet(mode):
    with pytest.raises(NotImplementedError):
        AttackProxy(listen_port=0, mode=mode).start()
