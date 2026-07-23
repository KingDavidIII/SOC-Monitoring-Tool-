from __future__ import annotations

from typing import Any

import psutil

from ..models import EventCategory, Observation
from .base import BaseCollector


class ProcessCollector(BaseCollector):
    def __init__(self, **kwargs: Any) -> None:
        super().__init__(name="process", **kwargs)
        self._known: set[tuple[int, float]] = set()

    def initialise(self) -> None:
        self._known = set(self._snapshot())

    def collect(self) -> None:
        current = self._snapshot()
        for identity, attributes in current.items():
            if identity in self._known:
                continue
            pid, create_time = identity
            name = str(attributes.get("name") or "unknown")
            self.emit(
                Observation(
                    category=EventCategory.PROCESS,
                    event_type="process.created",
                    title="New process",
                    message=f"New process: {name} (PID {pid})",
                    attributes={**attributes, "pid": pid, "create_time": create_time},
                    fingerprint_hint=f"process:{pid}:{create_time}",
                )
            )
        self._known = set(current)

    def _snapshot(self) -> dict[tuple[int, float], dict[str, object]]:
        snapshot: dict[tuple[int, float], dict[str, object]] = {}
        for process in psutil.process_iter(
            ["pid", "name", "exe", "cmdline", "username", "ppid", "create_time"]
        ):
            try:
                info = process.info
                create_time = float(info.get("create_time") or 0.0)
                identity = (int(info["pid"]), create_time)
                parent_name = self._parent_name(int(info.get("ppid") or 0))
                cmdline = info.get("cmdline") or []
                snapshot[identity] = {
                    "name": info.get("name") or "unknown",
                    "executable": info.get("exe") or "",
                    "command_line": " ".join(str(part) for part in cmdline),
                    "username": info.get("username") or "",
                    "parent_pid": int(info.get("ppid") or 0),
                    "parent_name": parent_name,
                }
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
                continue
        return snapshot

    @staticmethod
    def _parent_name(parent_pid: int) -> str:
        if parent_pid <= 0:
            return ""
        try:
            return psutil.Process(parent_pid).name()
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
            return ""
