"""Shared TCP length-prefixed JSON framing and message helpers."""

import json
import socket
import struct
from typing import Any, Dict

HEADER_FMT = "!I"
HEADER_SIZE = struct.calcsize(HEADER_FMT)


def encode_message(message: Dict[str, Any]) -> bytes:
    """Serialize a dict to a 4-byte length-prefixed UTF-8 JSON frame."""
    body = json.dumps(message, separators=(",", ":")).encode("utf-8")
    return struct.pack(HEADER_FMT, len(body)) + body


def recv_exact(sock: socket.socket, n_bytes: int) -> bytes:
    """Read exactly n_bytes from a TCP socket or raise ConnectionError."""
    chunks = []
    remaining = n_bytes
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise ConnectionError("Socket closed before receiving expected bytes.")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def send_message(sock: socket.socket, message: Dict[str, Any]) -> int:
    """Send a framed JSON message and return total bytes sent on the wire."""
    frame = encode_message(message)
    sock.sendall(frame)
    return len(frame)


def recv_message(sock: socket.socket) -> tuple[Dict[str, Any], int]:
    """Receive a framed JSON message and return (message_dict, total_wire_bytes)."""
    header = recv_exact(sock, HEADER_SIZE)
    (length,) = struct.unpack(HEADER_FMT, header)
    body = recv_exact(sock, length)
    return json.loads(body.decode("utf-8")), HEADER_SIZE + length
