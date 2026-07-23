from __future__ import annotations

from typing import Any

import psutil

from ..models import EventCategory, Observation
from .base import BaseCollector

ConnectionSignature = tuple[int | None, str, int, str, int, str]


class NetworkCollector(BaseCollector):
    def __init__(self, **kwargs: Any) -> None:
        super().__init__(name="network", **kwargs)
        self._known: set[ConnectionSignature] = set()

    def initialise(self) -> None:
        self._known = set(self._snapshot())

    def collect(self) -> None:
        current = self._snapshot()
        for signature, process_details in current.items():
            if signature in self._known:
                continue
            pid, local_ip, local_port, remote_ip, remote_port, status = signature
            process_name = str(process_details.get("name") or "unknown")
            self.emit(
                Observation(
                    category=EventCategory.NETWORK,
                    event_type="network.connection",
                    title="New network connection",
                    message=(
                        f"{process_name} connected {local_ip}:{local_port} "
                        f"-> {remote_ip}:{remote_port}"
                    ),
                    attributes={
                        "pid": pid,
                        "process_name": process_name,
                        "process_executable": process_details.get("executable") or "",
                        "local_ip": local_ip,
                        "local_port": local_port,
                        "remote_ip": remote_ip,
                        "remote_port": remote_port,
                        "status": status,
                    },
                    fingerprint_hint=f"network:{pid}:{process_name}:{remote_ip}:{remote_port}",
                )
            )
        self._known = set(current)

    def _snapshot(self) -> dict[ConnectionSignature, dict[str, str]]:
        snapshot: dict[ConnectionSignature, dict[str, str]] = {}
        for connection in psutil.net_connections(kind="inet"):
            if not connection.raddr:
                continue
            local_ip = getattr(connection.laddr, "ip", "")
            local_port = int(getattr(connection.laddr, "port", 0) or 0)
            remote_ip = getattr(connection.raddr, "ip", "")
            remote_port = int(getattr(connection.raddr, "port", 0) or 0)
            signature: ConnectionSignature = (
                connection.pid,
                local_ip,
                local_port,
                remote_ip,
                remote_port,
                connection.status,
            )
            snapshot[signature] = self._process_details(connection.pid)
        return snapshot

    @staticmethod
    def _process_details(pid: int | None) -> dict[str, str]:
        if pid is None:
            return {"name": "unknown", "executable": ""}
        try:
            process = psutil.Process(pid)
            return {"name": process.name(), "executable": process.exe()}
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
            return {"name": "unknown", "executable": ""}
