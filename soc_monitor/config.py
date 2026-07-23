from __future__ import annotations

import json
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path, PureWindowsPath
from typing import Any

from .models import Severity


class ConfigurationError(ValueError):
    """Raised when application configuration is invalid."""


def _positive_number(value: Any, name: str, *, minimum: float = 0.1) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigurationError(f"{name} must be a number")
    if value < minimum:
        raise ConfigurationError(f"{name} must be at least {minimum}")
    return float(value)


def _string_list(value: Any, name: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise ConfigurationError(f"{name} must be a list of strings")
    return tuple(item.strip() for item in value if item.strip())


def _resolve_path(value: str, base_dir: Path) -> Path:
    expanded_value = os.path.expandvars(os.path.expanduser(value))
    expanded = Path(expanded_value)
    if expanded.is_absolute() or PureWindowsPath(expanded_value).is_absolute():
        return expanded
    return (base_dir / expanded).resolve()


@dataclass(frozen=True, slots=True)
class ApplicationConfig:
    database_file: Path
    log_file: Path
    jsonl_event_file: Path
    log_level: str = "INFO"
    retention_days: int = 30


@dataclass(frozen=True, slots=True)
class ProcessCollectorConfig:
    enabled: bool = True
    interval_seconds: float = 3.0


@dataclass(frozen=True, slots=True)
class NetworkCollectorConfig:
    enabled: bool = True
    interval_seconds: float = 5.0
    suspicious_ports: tuple[int, ...] = ()
    common_ports: tuple[int, ...] = ()
    allowlisted_destinations: tuple[str, ...] = ()
    blocklisted_destinations: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class FilesystemCollectorConfig:
    enabled: bool = True
    interval_seconds: float = 30.0
    paths: tuple[Path, ...] = ()
    exclude_patterns: tuple[str, ...] = ()
    critical_extensions: tuple[str, ...] = ()
    max_hash_size_mb: int = 32


@dataclass(frozen=True, slots=True)
class DetectionConfig:
    minimum_persisted_severity: Severity = Severity.INFO
    minimum_alert_severity: Severity = Severity.MEDIUM
    deduplication_window_seconds: float = 60.0
    suspicious_process_names: tuple[str, ...] = ()
    suspicious_command_tokens: tuple[str, ...] = ()
    office_process_names: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class DashboardConfig:
    refresh_interval_ms: int = 1000
    max_rows: int = 500


@dataclass(frozen=True, slots=True)
class AppConfig:
    application: ApplicationConfig
    process: ProcessCollectorConfig
    network: NetworkCollectorConfig
    filesystem: FilesystemCollectorConfig
    detection: DetectionConfig
    dashboard: DashboardConfig
    config_path: Path = field(repr=False)

    @classmethod
    def load(cls, config_path: str | Path) -> AppConfig:
        path = Path(config_path).expanduser().resolve()
        if not path.exists():
            raise ConfigurationError(f"Configuration file does not exist: {path}")
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ConfigurationError(f"Invalid JSON in {path}: {exc}") from exc
        if not isinstance(raw, dict):
            raise ConfigurationError("Configuration root must be a JSON object")
        if cls._looks_legacy(raw):
            raw = cls._migrate_legacy(raw)
        return cls._from_mapping(raw, path)

    @staticmethod
    def _looks_legacy(raw: Mapping[str, Any]) -> bool:
        legacy_keys = ("scan_interval_seconds", "monitored_paths", "process_monitor")
        return any(key in raw for key in legacy_keys)

    @staticmethod
    def _migrate_legacy(raw: Mapping[str, Any]) -> dict[str, Any]:
        interval = raw.get("scan_interval_seconds", 5)
        return {
            "application": {
                "database_file": "data/soc_events.db",
                "log_file": raw.get("log_file", "logs/soc_monitor.log"),
                "jsonl_event_file": "logs/security_events.jsonl",
                "log_level": "INFO",
                "retention_days": 30,
            },
            "collectors": {
                "process": {
                    "enabled": raw.get("process_monitor", True),
                    "interval_seconds": interval,
                },
                "network": {
                    "enabled": raw.get("network_monitor", True),
                    "interval_seconds": interval,
                },
                "filesystem": {
                    "enabled": bool(raw.get("monitored_paths", [])),
                    "interval_seconds": max(float(interval), 15.0),
                    "paths": raw.get("monitored_paths", []),
                },
            },
            "detection": {},
            "dashboard": {},
        }

    @classmethod
    def _from_mapping(cls, raw: Mapping[str, Any], path: Path) -> AppConfig:
        base_dir = path.parent
        application_raw = cls._mapping(raw.get("application", {}), "application")
        collectors_raw = cls._mapping(raw.get("collectors", {}), "collectors")
        process_raw = cls._mapping(collectors_raw.get("process", {}), "collectors.process")
        network_raw = cls._mapping(collectors_raw.get("network", {}), "collectors.network")
        filesystem_raw = cls._mapping(collectors_raw.get("filesystem", {}), "collectors.filesystem")
        detection_raw = cls._mapping(raw.get("detection", {}), "detection")
        dashboard_raw = cls._mapping(raw.get("dashboard", {}), "dashboard")

        retention_days = int(application_raw.get("retention_days", 30))
        if retention_days < 1:
            raise ConfigurationError("application.retention_days must be at least 1")

        log_level = str(application_raw.get("log_level", "INFO")).upper()
        if log_level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            raise ConfigurationError("application.log_level is invalid")

        application = ApplicationConfig(
            database_file=_resolve_path(
                str(application_raw.get("database_file", "data/soc_events.db")),
                base_dir,
            ),
            log_file=_resolve_path(
                str(application_raw.get("log_file", "logs/soc_monitor.log")),
                base_dir,
            ),
            jsonl_event_file=_resolve_path(
                str(application_raw.get("jsonl_event_file", "logs/security_events.jsonl")), base_dir
            ),
            log_level=log_level,
            retention_days=retention_days,
        )

        process = ProcessCollectorConfig(
            enabled=bool(process_raw.get("enabled", True)),
            interval_seconds=_positive_number(
                process_raw.get("interval_seconds", 3), "collectors.process.interval_seconds"
            ),
        )

        suspicious_ports = cls._port_list(
            network_raw.get("suspicious_ports", [23, 445, 1337, 4444, 5555, 6667, 3389]),
            "collectors.network.suspicious_ports",
        )
        common_ports = cls._port_list(
            network_raw.get("common_ports", [53, 80, 123, 443, 5228, 8080]),
            "collectors.network.common_ports",
        )
        network = NetworkCollectorConfig(
            enabled=bool(network_raw.get("enabled", True)),
            interval_seconds=_positive_number(
                network_raw.get("interval_seconds", 5), "collectors.network.interval_seconds"
            ),
            suspicious_ports=suspicious_ports,
            common_ports=common_ports,
            allowlisted_destinations=_string_list(
                network_raw.get("allowlisted_destinations", []),
                "collectors.network.allowlisted_destinations",
            ),
            blocklisted_destinations=_string_list(
                network_raw.get("blocklisted_destinations", []),
                "collectors.network.blocklisted_destinations",
            ),
        )

        default_exclusions = [
            "*/wbem/logs/*",
            "*/wbem/repository/*",
            "*/catroot2/*",
            "*/softwaredistribution/*",
            "*/temp/*",
            "*/logs/*",
            "*.tmp",
            "*.log",
        ]
        default_extensions = [".exe", ".dll", ".sys", ".ps1", ".bat", ".cmd", ".vbs", ".js"]
        paths = tuple(
            _resolve_path(value, base_dir)
            for value in _string_list(
                filesystem_raw.get("paths", []),
                "collectors.filesystem.paths",
            )
        )
        max_hash_size_mb = int(filesystem_raw.get("max_hash_size_mb", 32))
        if max_hash_size_mb < 1:
            raise ConfigurationError("collectors.filesystem.max_hash_size_mb must be at least 1")
        filesystem = FilesystemCollectorConfig(
            enabled=bool(filesystem_raw.get("enabled", bool(paths))),
            interval_seconds=_positive_number(
                filesystem_raw.get("interval_seconds", 30),
                "collectors.filesystem.interval_seconds",
                minimum=1.0,
            ),
            paths=paths,
            exclude_patterns=tuple(
                item.lower().replace("\\", "/")
                for item in _string_list(
                    filesystem_raw.get("exclude_patterns", default_exclusions),
                    "collectors.filesystem.exclude_patterns",
                )
            ),
            critical_extensions=tuple(
                item.lower() if item.startswith(".") else f".{item.lower()}"
                for item in _string_list(
                    filesystem_raw.get("critical_extensions", default_extensions),
                    "collectors.filesystem.critical_extensions",
                )
            ),
            max_hash_size_mb=max_hash_size_mb,
        )

        detection = DetectionConfig(
            minimum_persisted_severity=Severity.parse(
                detection_raw.get("minimum_persisted_severity", "INFO")
            ),
            minimum_alert_severity=Severity.parse(
                detection_raw.get("minimum_alert_severity", "MEDIUM")
            ),
            deduplication_window_seconds=_positive_number(
                detection_raw.get("deduplication_window_seconds", 60),
                "detection.deduplication_window_seconds",
                minimum=0.0,
            ),
            suspicious_process_names=tuple(
                value.lower()
                for value in _string_list(
                    detection_raw.get(
                        "suspicious_process_names",
                        [
                            "powershell.exe",
                            "pwsh.exe",
                            "cmd.exe",
                            "wscript.exe",
                            "cscript.exe",
                            "mshta.exe",
                            "rundll32.exe",
                            "regsvr32.exe",
                            "certutil.exe",
                            "bitsadmin.exe",
                            "schtasks.exe",
                        ],
                    ),
                    "detection.suspicious_process_names",
                )
            ),
            suspicious_command_tokens=tuple(
                value.lower()
                for value in _string_list(
                    detection_raw.get(
                        "suspicious_command_tokens",
                        [
                            "-encodedcommand",
                            " -enc ",
                            "frombase64string",
                            "downloadstring",
                            "invoke-webrequest",
                            "invoke-expression",
                            " iwr ",
                            " iex ",
                            "executionpolicy bypass",
                            "windowstyle hidden",
                        ],
                    ),
                    "detection.suspicious_command_tokens",
                )
            ),
            office_process_names=tuple(
                value.lower()
                for value in _string_list(
                    detection_raw.get(
                        "office_process_names",
                        ["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"],
                    ),
                    "detection.office_process_names",
                )
            ),
        )
        if detection.minimum_alert_severity < detection.minimum_persisted_severity:
            raise ConfigurationError(
                "detection.minimum_alert_severity cannot be lower than minimum_persisted_severity"
            )

        refresh_interval_ms = int(dashboard_raw.get("refresh_interval_ms", 1000))
        max_rows = int(dashboard_raw.get("max_rows", 500))
        if refresh_interval_ms < 250:
            raise ConfigurationError("dashboard.refresh_interval_ms must be at least 250")
        if not 50 <= max_rows <= 10_000:
            raise ConfigurationError("dashboard.max_rows must be between 50 and 10000")
        dashboard = DashboardConfig(refresh_interval_ms=refresh_interval_ms, max_rows=max_rows)

        return cls(
            application=application,
            process=process,
            network=network,
            filesystem=filesystem,
            detection=detection,
            dashboard=dashboard,
            config_path=path,
        )

    @staticmethod
    def _mapping(value: Any, name: str) -> Mapping[str, Any]:
        if not isinstance(value, dict):
            raise ConfigurationError(f"{name} must be a JSON object")
        return value

    @staticmethod
    def _port_list(value: Any, name: str) -> tuple[int, ...]:
        if not isinstance(value, list):
            raise ConfigurationError(f"{name} must be a list")
        ports: list[int] = []
        for item in value:
            if isinstance(item, bool) or not isinstance(item, int) or not 1 <= item <= 65535:
                raise ConfigurationError(f"{name} contains invalid port: {item!r}")
            ports.append(item)
        return tuple(sorted(set(ports)))
