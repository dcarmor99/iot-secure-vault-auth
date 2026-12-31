"""Block B (José Ignacio): Configurable local TCP attack proxy.

Sits between the device and the server, reads the length-prefixed frames defined in
docs/protocol_spec.md, logs them, and forwards them. Only "passive" is implemented:
every complete frame is forwarded byte for byte, so the endpoints cannot tell it is there.
"""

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

CONNECT_TIMEOUT_S = 5.0


@dataclass(frozen=True)
class FrameRecord:
    """One observed frame: exactly what an eavesdropper on the link can see."""

    time_s: float                       # seconds since the proxy started
    connection: int                     # 1 for the first client connection, 2 for the next...
    direction: Direction
    msg_type: Optional[str]             # "M1", "M2"... or None if the frame is not valid JSON
    wire_bytes: int                     # length prefix + body
    message: Optional[Dict[str, Any]]   # decoded JSON; encrypted fields stay encrypted


class AttackProxy:
    """Intercepts client <-> server TCP traffic to run active/passive scenarios."""

    def __init__(
        self,
        listen_host: str = "127.0.0.1",
        listen_port: int = 9001,
        target_host: str = "127.0.0.1",
        target_port: int = 9000,
        mode: AttackMode = "passive",
    ) -> None:
        self.listen_host = listen_host
        self.listen_port = listen_port  # 0 picks a free port; start() stores the real one here
        self.target_host = target_host
        self.target_port = target_port
        self.mode = mode
        self.records: List[FrameRecord] = []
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
        if self.mode != "passive":
            raise NotImplementedError(f"Proxy mode {self.mode!r} is not implemented yet.")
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
                try:
                    upstream = threading.Thread(
                        target=self._pump,
                        args=(client, server, connection, "client->server"),
                        daemon=True,
                    )
                    upstream.start()
                    self._pump(server, client, connection, "server->client")
                    upstream.join()
                finally:
                    with self._lock:
                        self._open_sockets -= {client, server}

    def _pump(
        self, source: socket.socket, sink: socket.socket, connection: int, direction: Direction
    ) -> None:
        """Relay frames one way until the source hangs up, then pass the hang-up on."""
        try:
            while True:
                header = recv_exact(source, HEADER_SIZE)
                body = recv_exact(source, struct.unpack(HEADER_FMT, header)[0])
                # Log first, so a reply can never be recorded before what caused it.
                self._record(connection, direction, body)
                sink.sendall(header + body)
        except OSError:  # includes the ConnectionError recv_exact raises at end of stream
            pass
        finally:
            _shutdown(sink, socket.SHUT_WR)

    def _record(self, connection: int, direction: Direction, body: bytes) -> None:
        try:
            message = json.loads(body)
        except ValueError:
            message = None
        if not isinstance(message, dict):
            message = None
        with self._lock:
            self.records.append(
                FrameRecord(
                    time_s=time.perf_counter() - self._started_at,
                    connection=connection,
                    direction=direction,
                    msg_type=None if message is None else message.get("type"),
                    wire_bytes=HEADER_SIZE + len(body),
                    message=message,
                )
            )


def _shutdown(sock: socket.socket, how: int) -> None:
    try:
        sock.shutdown(how)
    except OSError:  # already closed
        pass
