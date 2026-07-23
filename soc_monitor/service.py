from __future__ import annotations

import ctypes
import logging
import platform
import socket
import threading
from dataclasses import dataclass
from datetime import UTC, datetime

from .collectors import FilesystemCollector, NetworkCollector, ProcessCollector
from .collectors.base import BaseCollector
from .config import AppConfig
from .detection import DetectionEngine
from .models import EventCategory, Observation, SecurityEvent, Severity
from .storage import EventRepository, JsonlEventWriter


@dataclass(frozen=True, slots=True)
class CollectorHealth:
    name: str
    last_heartbeat: datetime | None
    last_error: str | None
    alive: bool


class MonitoringService:
    def __init__(
        self,
        config: AppConfig,
        repository: EventRepository,
        engine: DetectionEngine,
        event_writer: JsonlEventWriter,
        logger: logging.Logger,
    ) -> None:
        self.config = config
        self.repository = repository
        self.engine = engine
        self.event_writer = event_writer
        self.logger = logger
        self._stop_event = threading.Event()
        self._collectors: list[BaseCollector] = []
        self._health: dict[str, tuple[datetime | None, str | None]] = {}
        self._health_lock = threading.Lock()
        self._started = False

    def start(self) -> None:
        if self._started:
            return
        self._started = True
        self.repository.purge_older_than(self.config.application.retention_days)
        self._emit_startup_event()
        self._collectors = self._build_collectors()
        for collector in self._collectors:
            collector.start()
        self.logger.info("Monitoring service started with %d collectors", len(self._collectors))

    def stop(self, timeout: float = 10.0) -> None:
        if not self._started:
            return
        self._stop_event.set()
        for collector in self._collectors:
            collector.join(timeout=timeout)
        self._handle_observation(
            Observation(
                category=EventCategory.SYSTEM,
                event_type="application.stopped",
                title="SOC Monitoring stopped",
                message="SOC Monitoring service stopped cleanly",
                attributes={"collectors": len(self._collectors)},
                fingerprint_hint="application:stopped",
            )
        )
        self._started = False
        self.logger.info("Monitoring service stopped")

    def collector_health(self) -> list[CollectorHealth]:
        with self._health_lock:
            state = dict(self._health)
        collectors = {collector.collector_name: collector for collector in self._collectors}
        return [
            CollectorHealth(
                name=name,
                last_heartbeat=state.get(name, (None, None))[0],
                last_error=state.get(name, (None, None))[1],
                alive=collector.is_alive(),
            )
            for name, collector in sorted(collectors.items())
        ]

    def _build_collectors(self) -> list[BaseCollector]:
        common = {
            "stop_event": self._stop_event,
            "emit": self._handle_observation,
            "heartbeat": self._heartbeat,
            "logger": self.logger,
        }
        collectors: list[BaseCollector] = []
        if self.config.process.enabled:
            collectors.append(
                ProcessCollector(interval_seconds=self.config.process.interval_seconds, **common)
            )
        if self.config.network.enabled:
            collectors.append(
                NetworkCollector(interval_seconds=self.config.network.interval_seconds, **common)
            )
        if self.config.filesystem.enabled and self.config.filesystem.paths:
            collectors.append(
                FilesystemCollector(
                    config=self.config.filesystem,
                    interval_seconds=self.config.filesystem.interval_seconds,
                    **common,
                )
            )
        return collectors

    def _handle_observation(self, observation: Observation) -> None:
        event = self.engine.evaluate(observation)
        if event is None:
            return
        try:
            self.repository.insert(event)
            self.event_writer.append(event)
            self._log_event(event)
        except Exception:
            self.logger.exception("Failed to persist security event")

    def _heartbeat(self, collector_name: str, error: str | None) -> None:
        with self._health_lock:
            self._health[collector_name] = (datetime.now(UTC), error)

    def _emit_startup_event(self) -> None:
        self._handle_observation(
            Observation(
                category=EventCategory.SYSTEM,
                event_type="application.started",
                title="SOC Monitoring started",
                message="SOC Monitoring service started",
                attributes={
                    "hostname": socket.gethostname(),
                    "platform": platform.platform(),
                    "python_version": platform.python_version(),
                    "elevated": self._is_elevated(),
                    "config_path": str(self.config.config_path),
                },
                fingerprint_hint="application:started",
            )
        )

    def _log_event(self, event: SecurityEvent) -> None:
        message = f"[{event.rule_id}] {event.title} | risk={event.risk_score} | {event.message}"
        if event.severity < self.config.detection.minimum_alert_severity:
            self.logger.info(message)
        elif event.severity >= Severity.CRITICAL:
            self.logger.critical(message)
        elif event.severity >= Severity.HIGH:
            self.logger.error(message)
        else:
            self.logger.warning(message)

    @staticmethod
    def _is_elevated() -> bool:
        if platform.system() != "Windows":
            return False
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (AttributeError, OSError):
            return False
