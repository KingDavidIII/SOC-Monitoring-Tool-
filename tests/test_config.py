from __future__ import annotations

import json
from pathlib import Path

import pytest

from soc_monitor.config import AppConfig, ConfigurationError


def test_loads_legacy_configuration(tmp_path: Path) -> None:
    path = tmp_path / "legacy.json"
    path.write_text(
        json.dumps(
            {
                "scan_interval_seconds": 5,
                "log_file": "soc_logs.txt",
                "monitored_paths": [str(tmp_path / "watched")],
                "network_monitor": True,
                "process_monitor": False,
            }
        ),
        encoding="utf-8",
    )

    config = AppConfig.load(path)

    assert config.process.enabled is False
    assert config.network.enabled is True
    assert config.filesystem.enabled is True
    assert config.filesystem.interval_seconds == 15.0
    assert config.application.log_file == (tmp_path / "soc_logs.txt").resolve()


def test_rejects_invalid_port(config_factory, tmp_path: Path) -> None:
    raw = {
        "application": {},
        "collectors": {
            "process": {},
            "network": {"suspicious_ports": [70000]},
            "filesystem": {"paths": []},
        },
        "detection": {},
        "dashboard": {},
    }
    path = tmp_path / "invalid.json"
    path.write_text(json.dumps(raw), encoding="utf-8")

    with pytest.raises(ConfigurationError, match="invalid port"):
        AppConfig.load(path)


def test_rejects_alert_threshold_below_persist_threshold(tmp_path: Path) -> None:
    path = tmp_path / "invalid.json"
    path.write_text(
        json.dumps(
            {
                "application": {},
                "collectors": {"process": {}, "network": {}, "filesystem": {"paths": []}},
                "detection": {
                    "minimum_persisted_severity": "HIGH",
                    "minimum_alert_severity": "MEDIUM",
                },
                "dashboard": {},
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(ConfigurationError, match="cannot be lower"):
        AppConfig.load(path)
