from __future__ import annotations

import argparse
import json
import platform
import sqlite3
import sys
import tempfile
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path

from .config import AppConfig, ConfigurationError


@dataclass(frozen=True, slots=True)
class DiagnosticResult:
    name: str
    passed: bool
    detail: str
    required: bool = True


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Validate the SOC Monitoring Windows runtime")
    parser.add_argument("--config", type=Path, default=Path("config.json"))
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON")
    parser.add_argument(
        "--headless",
        action="store_true",
        help="Do not require the Tkinter dashboard runtime",
    )
    return parser


def _run_check(
    name: str,
    check: Callable[[], str],
    *,
    required: bool = True,
) -> DiagnosticResult:
    try:
        return DiagnosticResult(name=name, passed=True, detail=check(), required=required)
    except Exception as exc:  # Diagnostics must report every failure rather than crash.
        return DiagnosticResult(
            name=name,
            passed=False,
            detail=f"{type(exc).__name__}: {exc}",
            required=required,
        )


def _check_python() -> str:
    if sys.version_info < (3, 11):  # noqa: UP036 - validates unpackaged Windows runtimes
        raise RuntimeError(f"Python 3.11+ is required; found {platform.python_version()}")
    return f"Python {platform.python_version()} ({sys.executable})"


def _check_tkinter() -> str:
    import tkinter as tk

    root = tk.Tk()
    try:
        root.withdraw()
        version = root.tk.call("info", "patchlevel")
    finally:
        root.destroy()
    return f"Tk {version} dashboard runtime available"


def _check_psutil() -> str:
    import psutil

    process_count = len(psutil.pids())
    return f"psutil {psutil.__version__}; {process_count} processes visible"


def _load_config(config_path: Path) -> AppConfig:
    return AppConfig.load(config_path)


def _check_config(config_path: Path) -> str:
    config = _load_config(config_path)
    enabled = [
        name
        for name, state in (
            ("process", config.process.enabled),
            ("network", config.network.enabled),
            ("filesystem", config.filesystem.enabled),
        )
        if state
    ]
    return f"Valid configuration; enabled collectors: {', '.join(enabled) or 'none'}"


def _check_storage(config_path: Path) -> str:
    config = _load_config(config_path)
    database_path = config.application.database_file
    database_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(database_path) as connection:
        connection.execute("CREATE TABLE IF NOT EXISTS diagnostic_probe (id INTEGER PRIMARY KEY)")
        connection.execute("DROP TABLE diagnostic_probe")
    return f"SQLite storage writable: {database_path}"


def _check_output_directories(config_path: Path) -> str:
    config = _load_config(config_path)
    directories = {
        config.application.log_file.parent,
        config.application.jsonl_event_file.parent,
        config.application.database_file.parent,
    }
    for directory in directories:
        directory.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=directory, prefix="soc_probe_", delete=True):
            pass
    return "Runtime output directories are writable"


def _check_monitored_paths(config_path: Path) -> str:
    config = _load_config(config_path)
    missing = [str(path) for path in config.filesystem.paths if not path.exists()]
    if missing:
        raise RuntimeError("Missing paths: " + "; ".join(missing))
    return f"All {len(config.filesystem.paths)} monitored paths exist"


def run_diagnostics(
    config_path: Path,
    *,
    require_gui: bool = True,
) -> list[DiagnosticResult]:
    resolved = config_path.expanduser().resolve()
    return [
        _run_check("python", _check_python),
        _run_check("tkinter", _check_tkinter, required=require_gui),
        _run_check("psutil", _check_psutil),
        _run_check("configuration", lambda: _check_config(resolved)),
        _run_check("output-directories", lambda: _check_output_directories(resolved)),
        _run_check("sqlite", lambda: _check_storage(resolved)),
        _run_check(
            "monitored-paths",
            lambda: _check_monitored_paths(resolved),
            required=False,
        ),
    ]


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        results = run_diagnostics(args.config, require_gui=not args.headless)
    except ConfigurationError as exc:
        results = [
            DiagnosticResult(
                name="configuration",
                passed=False,
                detail=str(exc),
                required=True,
            )
        ]

    if args.json:
        print(json.dumps([asdict(result) for result in results], indent=2))
    else:
        print("SOC Monitoring runtime diagnostics")
        print("=" * 34)
        for result in results:
            status = "PASS" if result.passed else ("WARN" if not result.required else "FAIL")
            print(f"[{status}] {result.name}: {result.detail}")

    return 1 if any(not result.passed and result.required for result in results) else 0


if __name__ == "__main__":
    raise SystemExit(main())
