from __future__ import annotations

import json
from pathlib import Path

import pytest

from soc_monitor.config import AppConfig


@pytest.fixture
def config_factory(tmp_path: Path):
    def build(**overrides: object) -> AppConfig:
        raw: dict[str, object] = {
            "application": {
                "database_file": "events.db",
                "log_file": "monitor.log",
                "jsonl_event_file": "events.jsonl",
                "retention_days": 30,
            },
            "collectors": {
                "process": {"enabled": True, "interval_seconds": 1},
                "network": {
                    "enabled": True,
                    "interval_seconds": 1,
                    "suspicious_ports": [445, 4444],
                    "common_ports": [53, 80, 443],
                    "allowlisted_destinations": [],
                    "blocklisted_destinations": [],
                },
                "filesystem": {
                    "enabled": True,
                    "interval_seconds": 1,
                    "paths": [str(tmp_path / "watched")],
                    "exclude_patterns": ["*.tmp"],
                    "critical_extensions": [".exe", ".dll", ".sys", ".ps1"],
                    "max_hash_size_mb": 4,
                },
            },
            "detection": {
                "minimum_persisted_severity": "INFO",
                "minimum_alert_severity": "MEDIUM",
                "deduplication_window_seconds": 60,
                "suspicious_process_names": ["powershell.exe", "cmd.exe", "mshta.exe"],
                "suspicious_command_tokens": ["-encodedcommand", "downloadstring"],
                "office_process_names": ["winword.exe", "excel.exe"],
            },
            "dashboard": {"refresh_interval_ms": 1000, "max_rows": 500},
        }
        for section, value in overrides.items():
            if isinstance(value, dict) and isinstance(raw.get(section), dict):
                raw[section] = {**raw[section], **value}  # type: ignore[arg-type]
            else:
                raw[section] = value
        path = tmp_path / "config.json"
        path.write_text(json.dumps(raw), encoding="utf-8")
        return AppConfig.load(path)

    return build
