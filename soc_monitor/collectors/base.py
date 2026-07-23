from __future__ import annotations

import logging
import threading
import time
from abc import ABC, abstractmethod
from collections.abc import Callable

from ..models import EventCategory, Observation

ObservationHandler = Callable[[Observation], None]
HeartbeatHandler = Callable[[str, str | None], None]


class BaseCollector(threading.Thread, ABC):
    def __init__(
        self,
        *,
        name: str,
        interval_seconds: float,
        stop_event: threading.Event,
        emit: ObservationHandler,
        heartbeat: HeartbeatHandler,
        logger: logging.Logger,
    ) -> None:
        super().__init__(name=f"collector-{name}", daemon=True)
        self.collector_name = name
        self.interval_seconds = interval_seconds
        self.stop_event = stop_event
        self.emit = emit
        self.heartbeat = heartbeat
        self.logger = logger.getChild(name)

    def run(self) -> None:
        self.logger.info("Collector starting")
        self.heartbeat(self.collector_name, None)
        self.emit(
            Observation(
                category=EventCategory.SYSTEM,
                event_type="collector.started",
                title=f"{self.collector_name.title()} collector started",
                message=f"Collector {self.collector_name} started",
                attributes={"collector": self.collector_name},
                fingerprint_hint=f"collector:{self.collector_name}:started",
            )
        )
        try:
            self.initialise()
            while not self.stop_event.is_set():
                started = time.monotonic()
                try:
                    self.collect()
                    self.heartbeat(self.collector_name, None)
                except Exception as exc:
                    # This is the collector boundary; expected OS errors are handled lower down.
                    self.logger.exception("Collector iteration failed")
                    self.heartbeat(self.collector_name, str(exc))
                    self.emit(
                        Observation(
                            category=EventCategory.SYSTEM,
                            event_type="collector.error",
                            title=f"{self.collector_name.title()} collector error",
                            message=f"Collector {self.collector_name} failed: {exc}",
                            attributes={"collector": self.collector_name, "error": str(exc)},
                            fingerprint_hint=(
                                f"collector:{self.collector_name}:error:{type(exc).__name__}"
                            ),
                        )
                    )
                elapsed = time.monotonic() - started
                self.stop_event.wait(max(0.0, self.interval_seconds - elapsed))
        finally:
            self.logger.info("Collector stopped")
            self.emit(
                Observation(
                    category=EventCategory.SYSTEM,
                    event_type="collector.stopped",
                    title=f"{self.collector_name.title()} collector stopped",
                    message=f"Collector {self.collector_name} stopped",
                    attributes={"collector": self.collector_name},
                    fingerprint_hint=f"collector:{self.collector_name}:stopped",
                )
            )

    def initialise(self) -> None:
        """Build a baseline before change detection begins."""

    @abstractmethod
    def collect(self) -> None:
        raise NotImplementedError
