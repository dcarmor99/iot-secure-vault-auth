"""Block B (José Ignacio): Configurable local TCP attack proxy."""

from typing import Literal

AttackMode = Literal["passive", "replay", "bitflip", "drop-last"]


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
        self.listen_port = listen_port
        self.target_host = target_host
        self.target_port = target_port
        self.mode = mode

    def start(self) -> None:
        raise NotImplementedError("Implement TCP forwarding and per-mode packet manipulation.")
