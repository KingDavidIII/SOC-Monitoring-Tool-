from __future__ import annotations

import argparse
import logging
import signal
import sys
import threading
import traceback
from pathlib import Path

from .config import AppConfig, ConfigurationError
from .detection import DetectionEngine
from .logging_setup import configure_logging
from .service import MonitoringService
from .storage import EventRepository, JsonlEventWriter


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="SOC Monitoring v2 endpoint security monitor")
    parser.add_argument(
        "--config",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "config.json",
        help="Path to the JSON configuration file",
    )
    parser.add_argument("--headless", action="store_true", help="Run without the Tkinter dashboard")
    parser.add_argument("--export-csv", type=Path, help="Export stored events to CSV and exit")
    return parser


def create_runtime(config: AppConfig) -> tuple[MonitoringService, EventRepository]:
    logger = configure_logging(config.application.log_file, config.application.log_level)
    repository = EventRepository(config.application.database_file)
    engine = DetectionEngine(config)
    writer = JsonlEventWriter(config.application.jsonl_event_file)
    service = MonitoringService(config, repository, engine, writer, logger)
    return service, repository


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    service: MonitoringService | None = None
    logger: logging.Logger | None = None

    try:
        config = AppConfig.load(args.config)
        service, repository = create_runtime(config)
        logger = logging.getLogger("soc_monitor")

        if args.export_csv:
            count = repository.export_csv(args.export_csv.resolve())
            print(f"Exported {count} events to {args.export_csv.resolve()}")
            return 0

        service.start()
        if args.headless:
            return _run_headless(service)

        try:
            from .gui import SOCDashboard
        except (ImportError, ModuleNotFoundError) as exc:
            raise RuntimeError(
                "The Tkinter dashboard runtime is unavailable. Reinstall standard Python "
                "3.11+ with Tcl/Tk support, or launch with --headless."
            ) from exc

        dashboard = SOCDashboard(service, repository, config)
        dashboard.mainloop()
        return 0
    except ConfigurationError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    except Exception as exc:  # Keep fatal startup/runtime errors visible to launchers and logs.
        message = f"Fatal SOC Monitoring error: {type(exc).__name__}: {exc}"
        print(message, file=sys.stderr)
        traceback.print_exc(file=sys.stderr)
        if logger is not None:
            logger.critical(message, exc_info=True)
        _show_fatal_dialog(message)
        return 1
    finally:
        if service is not None:
            try:
                service.stop()
            except Exception:
                if logger is not None:
                    logger.exception("Failed while stopping the monitoring service")
                else:
                    traceback.print_exc(file=sys.stderr)


def _show_fatal_dialog(message: str) -> None:
    try:
        import tkinter as tk
        from tkinter import messagebox

        root = tk.Tk()
        root.withdraw()
        try:
            messagebox.showerror(
                "SOC Monitoring could not start",
                message + "\n\nSee logs\\launcher.log and logs\\soc_monitor.log for details.",
                parent=root,
            )
        finally:
            root.destroy()
    except Exception:
        # The original failure may be a missing/broken Tk installation.
        return


def _run_headless(service: MonitoringService) -> int:
    shutdown = threading.Event()

    def request_shutdown(_signum: int, _frame: object) -> None:
        shutdown.set()

    signal.signal(signal.SIGINT, request_shutdown)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, request_shutdown)
    while not shutdown.wait(1.0):
        pass
    return 0
