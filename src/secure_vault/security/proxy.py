"""Block B (José Ignacio): Configurable local TCP attack proxy.

Sits between the device and the server, reads the length-prefixed frames defined in
docs/protocol_spec.md, logs them, and forwards them. Four modes:

* ``passive``   - forward every frame byte for byte (pure eavesdropping).
* ``replay``    - forward normally, but capture the client's frames so a whole session
                  can be replayed to the server afterwards via ``replay_session``.
* ``bitflip``   - tamper with one bit of a chosen message's ciphertext in flight, to
                  contrast AES-CBC malleability (silently accepted) with AES-GCM
                  (rejected by the auth tag).
* ``drop-last`` - drop the client's CLOSE frame, so the device rotates its vault but the
                  server never does, leaving the two permanently out of sync.

Every mode still logs what crossed the wire, including what it tampered with or dropped.
"""

import base64
import json
import socket
import struct
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional, Set, Union

from secure_vault.common.protocol import HEADER_FMT, HEADER_SIZE, recv_exact

AttackMode = Literal["passive", "replay", "bitflip", "drop-last"]
Direction = Literal["client->server", "server->client"]
VALID_MODES = ("passive", "replay", "bitflip", "drop-last")

CONNECT_TIMEOUT_S = 5.0
REPLAY_TIMEOUT_S = 5.0


@dataclass(frozen=True)
class FrameRecord:
    """One observed frame. msg_type, message and wire_bytes describe the ORIGINAL frame
    the attacker saw; tampered/dropped say what the proxy then did to it."""

    time_s: float                       # seconds since the proxy started
    connection: int                     # 1 for the first client connection, 2 for the next...
    direction: Direction
    msg_type: Optional[str]             # "M1", "M2"... or None if the frame is not valid JSON
    wire_bytes: int                     # length prefix + body, as seen on the wire
    message: Optional[Dict[str, Any]]   # decoded JSON; encrypted fields stay encrypted
    tampered: bool = False              # proxy changed a bit before forwarding
    dropped: bool = False               # proxy did not forward this frame at all


@dataclass
class ReplayResult:
    """Outcome of replaying a captured session back to the server."""

    server_message_types: List[str]
    accepted: bool                      # True if the server got as far as sending M4


@dataclass
class _ConnState:
    """Per-connection scratch state for the active modes."""

    flipped: bool = False               # bitflip: have we already tampered with one frame?


class AttackProxy:
    """Intercepts client <-> server TCP traffic to run active/passive scenarios."""

    def __init__(
        self,
        listen_host: str = "127.0.0.1",
        listen_port: int = 9001,
        target_host: str = "127.0.0.1",
        target_port: int = 9000,
        mode: AttackMode = "passive",
        bitflip_target: str = "DATA",   # which message type to tamper with
        bitflip_field: str = "iv",      # which base64 field: "iv" (controlled) or "ciphertext"
    ) -> None:
        self.listen_host = listen_host
        self.listen_port = listen_port  # 0 picks a free port; start() stores the real one here
        self.target_host = target_host
        self.target_port = target_port
        self.mode = mode
        self.bitflip_target = bitflip_target
        self.bitflip_field = bitflip_field
        self.records: List[FrameRecord] = []
        self._captured: Dict[int, List[bytes]] = {}  # connection -> client->server frames
        self._lock = threading.Lock()
        self._listener: Optional[socket.socket] = None
        self._open_sockets: Set[socket.socket] = set()
        self._started_at = 0.0

    def __enter__(self) -> "AttackProxy":
        self.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.stop()

    def start(self) -> None:
        """Listen in the background and forward each client connection to the target."""
        if self.mode not in VALID_MODES:
            raise ValueError(f"Unknown proxy mode: {self.mode!r}")
        self._started_at = time.perf_counter()
        self._listener = socket.create_server((self.listen_host, self.listen_port))
        self.listen_port = self._listener.getsockname()[1]
        threading.Thread(target=self._accept_loop, args=(self._listener,), daemon=True).start()

    def stop(self) -> None:
        """Stop listening and cut any connection that is still open."""
        with self._lock:
            listener, self._listener = self._listener, None
            open_sockets = list(self._open_sockets)
        if listener is not None:
            listener.close()
        for sock in open_sockets:
            _shutdown(sock, socket.SHUT_RDWR)

    def replay_session(
        self, connection: int = 1, timeout: float = REPLAY_TIMEOUT_S
    ) -> ReplayResult:
        """Replay a captured session's client frames to the server in a fresh connection.

        The server issues a new challenge each session, so stale frames should be rejected;
        this method lets a test confirm the protocol's replay resistance.
        """
        with self._lock:
            frames = list(self._captured.get(connection, []))
        if not frames:
            raise ValueError(f"No captured client frames for connection {connection}.")
        # The attack only needs to resend M1 and the challenge response M3; replaying the
        # later DATA/CLOSE would just leave unread bytes that reset the socket on close.
        replayed = [f for f in frames if _msg_type(f[HEADER_SIZE:]) in ("M1", "M3")]
        types: List[str] = []

        def read_type() -> Optional[str]:
            header = recv_exact(sock, HEADER_SIZE)
            body = recv_exact(sock, struct.unpack(HEADER_FMT, header)[0])
            return _msg_type(body)

        with socket.create_connection(
            (self.target_host, self.target_port), timeout=timeout
        ) as sock:
            sock.settimeout(timeout)
            try:
                for frame in replayed:
                    sock.sendall(frame)
                    if _msg_type(frame[HEADER_SIZE:]) == "M1":
                        types.append(read_type())   # the server's fresh M2 challenge
                while True:                           # after M3: M4 if accepted, else close
                    types.append(read_type())
            except OSError:  # server closed or reset the connection
                pass
        return ReplayResult(
            server_message_types=[t for t in types if t is not None],
            accepted="M4" in types,
        )

    def write_log(self, path: Union[str, Path]) -> None:
        """Save the observed frames as JSON Lines, one frame per line."""
        with self._lock:
            records = list(self.records)
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8", newline="\n") as f:
            for record in records:
                f.write(json.dumps(asdict(record)) + "\n")

    def _accept_loop(self, listener: socket.socket) -> None:
        connection = 0
        while True:
            try:
                client, _ = listener.accept()
            except OSError:  # listener closed by stop()
                return
            connection += 1
            threading.Thread(target=self._handle, args=(client, connection), daemon=True).start()

    def _handle(self, client: socket.socket, connection: int) -> None:
        with client:
            try:
                server = socket.create_connection(
                    (self.target_host, self.target_port), timeout=CONNECT_TIMEOUT_S
                )
            except OSError:  # target is down: hang up, as a direct connection would
                return
            with server:
                # The endpoints own the protocol timeouts; the proxy only relays.
                server.settimeout(None)
                with self._lock:
                    if self._listener is None:  # stop() ran while we were connecting
                        return
                    self._open_sockets |= {client, server}
                state = _ConnState()
                try:
                    upstream = threading.Thread(
                        target=self._pump,
                        args=(client, server, connection, "client->server", state),
                        daemon=True,
                    )
                    upstream.start()
                    self._pump(server, client, connection, "server->client", state)
                    upstream.join()
                finally:
                    with self._lock:
                        self._open_sockets -= {client, server}

    def _pump(
        self,
        source: socket.socket,
        sink: socket.socket,
        connection: int,
        direction: Direction,
        state: _ConnState,
    ) -> None:
        """Relay frames one way until the source hangs up, then pass the hang-up on."""
        try:
            while True:
                header = recv_exact(source, HEADER_SIZE)
                body = recv_exact(source, struct.unpack(HEADER_FMT, header)[0])
                if direction == "client->server":
                    self._capture(connection, header + body)
                out_body, tampered = self._transform(state, direction, body)
                # Log first, so a reply can never be recorded before what caused it.
                self._record(connection, direction, body, out_body, tampered)
                if out_body is not None:
                    sink.sendall(struct.pack(HEADER_FMT, len(out_body)) + out_body)
        except OSError:  # includes the ConnectionError recv_exact raises at end of stream
            pass
        finally:
            _shutdown(sink, socket.SHUT_WR)

    def _transform(
        self, state: _ConnState, direction: Direction, body: bytes
    ) -> "tuple[Optional[bytes], bool]":
        """Return (bytes to forward or None to drop, whether a bit was tampered)."""
        if self.mode in ("passive", "replay"):
            return body, False
        if self.mode == "drop-last":
            if direction == "client->server" and _msg_type(body) == "CLOSE":
                return None, False
            return body, False
        if self.mode == "bitflip":
            if (
                direction == "client->server"
                and not state.flipped
                and _msg_type(body) == self.bitflip_target
            ):
                mutated = _flip_bit(body, self.bitflip_field)
                if mutated is not None:
                    state.flipped = True
                    return mutated, True
            return body, False
        return body, False

    def _capture(self, connection: int, frame: bytes) -> None:
        with self._lock:
            self._captured.setdefault(connection, []).append(frame)

    def _record(
        self,
        connection: int,
        direction: Direction,
        original_body: bytes,
        forwarded_body: Optional[bytes],
        tampered: bool,
    ) -> None:
        message = _decode(original_body)
        with self._lock:
            self.records.append(
                FrameRecord(
                    time_s=time.perf_counter() - self._started_at,
                    connection=connection,
                    direction=direction,
                    msg_type=None if message is None else message.get("type"),
                    wire_bytes=0 if forwarded_body is None else HEADER_SIZE + len(forwarded_body),
                    message=message,
                    tampered=tampered,
                    dropped=forwarded_body is None,
                )
            )


def _decode(body: bytes) -> Optional[Dict[str, Any]]:
    try:
        message = json.loads(body)
    except ValueError:
        return None
    return message if isinstance(message, dict) else None


def _msg_type(body: bytes) -> Optional[str]:
    message = _decode(body)
    return None if message is None else message.get("type")


def _flip_bit(body: bytes, field_name: str) -> Optional[bytes]:
    """Flip the lowest bit of the first byte of a base64 field, re-encoding the frame.

    Returns None if the frame is not JSON or lacks a usable field, so the caller forwards
    it unchanged instead.
    """
    message = _decode(body)
    if message is None or not isinstance(message.get(field_name), str):
        return None
    try:
        raw = bytearray(base64.b64decode(message[field_name], validate=True))
    except (ValueError, TypeError):
        return None
    if not raw:
        return None
    raw[0] ^= 0x01
    message[field_name] = base64.b64encode(bytes(raw)).decode("ascii")
    return json.dumps(message, separators=(",", ":")).encode("utf-8")


def _shutdown(sock: socket.socket, how: int) -> None:
    try:
        sock.shutdown(how)
    except OSError:  # already closed
        pass
