"""Block B (José Ignacio): TEMPORARY stand-in for the Block A client and server.

TODO(BLOCK-A): replace with Daniel's `core/` client, server and vault rotation once
they are implemented, then delete this file. Search for "TODO(BLOCK-A)" to find every
place that depends on it.

It follows docs/protocol_spec.md. Where the spec is silent it follows the paper
(Shah & Venkatesan 2018, Section IV):

* M4 is encrypted under k2 XOR t1, not k2 alone.
* Rotation: h = HMAC(key=data exchanged, message=current vault). The vault is split into
  blocks the size of h (zero-padded), and block i is XORed with (h XOR i).

Neither source defines these, so they are assumptions to AGREE WITH DANIEL:

* "Data exchanged" is every wire frame of the session, M1 through the last DATA, in
  order and including the length prefixes. CLOSE is excluded.
* t1 and t2 are m bits long (so they can be XORed with k2 and used as an AES key);
  r1 and r2 are 16 bytes.
* DATA carries the same iv/ciphertext/tag fields as M3 and M4.
* The device rotates as soon as it has sent CLOSE; the server rotates on receiving it.
"""

import base64
import hashlib
import hmac
import json
import os
import random
import socket
import threading
from typing import Any, Dict, List, Optional, Sequence, Tuple

from secure_vault.common.crypto_utils import decrypt_payload, encrypt_payload, xor_bytes
from secure_vault.common.protocol import encode_message, recv_message
from secure_vault.core.vault import SecureVault

NONCE_BYTES = 16
SOCKET_TIMEOUT_S = 5.0

_rng = random.SystemRandom()


class AuthenticationError(Exception):
    """The peer failed the challenge-response or sent an invalid message."""


class ReferenceVault(SecureVault):
    """SecureVault plus the rotation that core/vault.py does not implement yet."""

    # TODO(BLOCK-A): drop this class once SecureVault.rotate_hmac is implemented.
    def rotate_hmac(self, session_data: bytes) -> None:
        current = b"".join(self.keys)
        h = hmac.new(session_data, current, hashlib.sha256).digest()
        size = len(h)
        padded = current + bytes(-len(current) % size)
        rotated = b"".join(
            xor_bytes([padded[i * size:(i + 1) * size], h, i.to_bytes(size, "big")])
            for i in range(len(padded) // size)
        )
        width = self.key_bytes
        self.keys = [rotated[k * width:(k + 1) * width] for k in range(self.n)]


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text, validate=True)


def _seal(msg_type: str, key: bytes, plaintext: bytes, mode: str) -> Dict[str, Any]:
    iv, ciphertext, tag = encrypt_payload(key, plaintext, mode)
    return {
        "type": msg_type,
        "iv": _b64(iv),
        "ciphertext": _b64(ciphertext),
        "tag": None if tag is None else _b64(tag),
    }


def _open(message: Dict[str, Any], key: bytes, mode: str) -> bytes:
    tag = message["tag"]
    return decrypt_payload(
        key,
        _unb64(message["iv"]),
        _unb64(message["ciphertext"]),
        mode,
        None if tag is None else _unb64(tag),
    )


def _new_challenge(n: int, p: int, avoid: Optional[Sequence[int]] = None) -> List[int]:
    """Pick p distinct indices; the paper requires C2 to differ from C1 as a set."""
    while True:
        indices = _rng.sample(range(n), p)
        if avoid is None or set(indices) != set(avoid):
            return indices


def _check_challenge(indices: Any, n: int) -> List[int]:
    if (
        not isinstance(indices, list)
        or not 1 <= len(indices) < n
        or not all(type(i) is int and 0 <= i < n for i in indices)
        or len(set(indices)) != len(indices)
    ):
        raise AuthenticationError("Invalid challenge indices.")
    return indices


class _Channel:
    """Framed socket that records the session transcript used for vault rotation."""

    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self.transcript = bytearray()

    def send(self, message: Dict[str, Any]) -> None:
        frame = encode_message(message)
        self.sock.sendall(frame)
        self._record(message, frame)

    def recv(self) -> Dict[str, Any]:
        message, _ = recv_message(self.sock)
        if not isinstance(message, dict):
            raise AuthenticationError("Message is not a JSON object.")
        self._record(message, encode_message(message))
        return message

    def expect(self, msg_type: str) -> Dict[str, Any]:
        message = self.recv()
        if message.get("type") != msg_type:
            raise AuthenticationError(f"Expected {msg_type}, got {message.get('type')!r}.")
        return message

    def _record(self, message: Dict[str, Any], frame: bytes) -> None:
        if message.get("type") != "CLOSE":
            self.transcript += frame


# Everything a malformed or tampered message can raise while it is being processed.
_PROTOCOL_ERRORS = (AuthenticationError, ValueError, KeyError, TypeError)


class ReferenceClient:
    """Stand-in IoT device. TODO(BLOCK-A): replace with core.client.SecureVaultClient."""

    def __init__(
        self,
        device_id: str,
        vault: ReferenceVault,
        host: str = "127.0.0.1",
        port: int = 9000,
        cipher_mode: str = "cbc",
        challenge_size_p: int = 4,
    ) -> None:
        self.device_id = device_id
        self.vault = vault
        self.host = host
        self.port = port
        self.cipher_mode = cipher_mode
        self.challenge_size_p = challenge_size_p

    def run_session(self, sensor_payload: bytes) -> None:
        """Run M1-M4, send one DATA message, CLOSE, and rotate the vault.

        Raises AuthenticationError or OSError, leaving the vault unrotated, if the
        session fails before CLOSE is sent.
        """
        address = (self.host, self.port)
        with socket.create_connection(address, timeout=SOCKET_TIMEOUT_S) as sock:
            channel = _Channel(sock)
            session_key = self._authenticate(channel)
            channel.send(_seal("DATA", session_key, sensor_payload, self.cipher_mode))
            channel.send({"type": "CLOSE"})
            self.vault.rotate_hmac(bytes(channel.transcript))
            # The server hangs up once it has handled CLOSE. Waiting for that only
            # avoids a race with the next session; it does not confirm the rotation.
            try:
                sock.recv(1)
            except OSError:
                pass

    def _authenticate(self, channel: _Channel) -> bytes:
        try:
            channel.send(
                {"type": "M1", "device_id": self.device_id, "session_id": os.urandom(8).hex()}
            )
            m2 = channel.expect("M2")
            c1 = _check_challenge(m2["c1"], self.vault.n)
            k1 = self.vault.derive_challenge_key(c1)

            c2 = _new_challenge(self.vault.n, self.challenge_size_p, avoid=c1)
            r2 = os.urandom(NONCE_BYTES)
            t1 = os.urandom(self.vault.key_bytes)
            body = {"r1": m2["r1"], "t1": _b64(t1), "c2": c2, "r2": _b64(r2)}
            channel.send(_seal("M3", k1, json.dumps(body).encode(), self.cipher_mode))

            k2 = self.vault.derive_challenge_key(c2)
            reply = json.loads(_open(channel.expect("M4"), xor_bytes([k2, t1]), self.cipher_mode))
            if not hmac.compare_digest(_unb64(reply["r2"]), r2):
                raise AuthenticationError("Server returned the wrong r2.")
            return xor_bytes([t1, _unb64(reply["t2"])])
        except AuthenticationError:
            raise
        except _PROTOCOL_ERRORS as exc:
            raise AuthenticationError(f"Invalid server message: {exc}") from exc


class ReferenceServer:
    """Stand-in server. TODO(BLOCK-A): replace with core.server.SecureVaultServer."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 9000,
        cipher_mode: str = "cbc",
        challenge_size_p: int = 4,
    ) -> None:
        self.host = host
        self.port = port  # 0 picks a free port; start() stores the real one here
        self.cipher_mode = cipher_mode
        self.challenge_size_p = challenge_size_p
        self.devices: Dict[str, ReferenceVault] = {}
        # (device_id, session_id) -> (c1, r1), held from M2 until M3 or disconnect
        self.pending_challenges: Dict[Tuple[str, str], Tuple[List[int], bytes]] = {}
        self.received: List[Tuple[str, bytes]] = []  # (device_id, decrypted DATA)
        self.errors: List[str] = []                  # one entry per failed session
        self._lock = threading.Lock()
        self._listener: Optional[socket.socket] = None

    def __enter__(self) -> "ReferenceServer":
        self.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.stop()

    def start(self) -> None:
        """Listen in a background thread, with one thread per connection."""
        self._listener = socket.create_server((self.host, self.port))
        self.port = self._listener.getsockname()[1]
        threading.Thread(target=self._accept_loop, args=(self._listener,), daemon=True).start()

    def stop(self) -> None:
        if self._listener is not None:
            self._listener.close()
            self._listener = None

    def _accept_loop(self, listener: socket.socket) -> None:
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:  # listener closed by stop()
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn: socket.socket) -> None:
        with conn:
            conn.settimeout(SOCKET_TIMEOUT_S)
            try:
                self._run_session(_Channel(conn))
            except (OSError, *_PROTOCOL_ERRORS) as exc:
                with self._lock:
                    self.errors.append(f"{type(exc).__name__}: {exc}")

    def _run_session(self, channel: _Channel) -> None:
        m1 = channel.expect("M1")
        device_id, session_id = m1["device_id"], m1["session_id"]
        vault = self.devices.get(device_id)
        if vault is None:
            raise AuthenticationError("Unknown device.")

        session_key = self._authenticate(channel, vault, (device_id, session_id))
        while True:
            message = channel.recv()
            if message.get("type") == "CLOSE":
                with self._lock:
                    vault.rotate_hmac(bytes(channel.transcript))
                return
            if message.get("type") != "DATA":
                raise AuthenticationError(f"Unexpected {message.get('type')!r} in session.")
            payload = _open(message, session_key, self.cipher_mode)
            with self._lock:
                self.received.append((device_id, payload))

    def _authenticate(
        self, channel: _Channel, vault: ReferenceVault, pending_key: Tuple[str, str]
    ) -> bytes:
        c1 = _new_challenge(vault.n, self.challenge_size_p)
        r1 = os.urandom(NONCE_BYTES)
        with self._lock:
            if pending_key in self.pending_challenges:
                raise AuthenticationError("Session id already in use.")
            self.pending_challenges[pending_key] = (c1, r1)
        try:
            channel.send({"type": "M2", "c1": c1, "r1": _b64(r1)})
            m3 = channel.expect("M3")
        finally:
            with self._lock:
                del self.pending_challenges[pending_key]

        with self._lock:
            k1 = vault.derive_challenge_key(c1)
        body = json.loads(_open(m3, k1, self.cipher_mode))
        if not hmac.compare_digest(_unb64(body["r1"]), r1):
            raise AuthenticationError("Device returned the wrong r1.")
        c2 = _check_challenge(body["c2"], vault.n)
        if set(c2) == set(c1):
            raise AuthenticationError("C2 must differ from C1.")

        t1 = _unb64(body["t1"])
        t2 = os.urandom(vault.key_bytes)
        with self._lock:
            k2 = vault.derive_challenge_key(c2)
        reply = {"r2": body["r2"], "t2": _b64(t2)}
        channel.send(_seal("M4", xor_bytes([k2, t1]), json.dumps(reply).encode(), self.cipher_mode))
        return xor_bytes([t1, t2])
