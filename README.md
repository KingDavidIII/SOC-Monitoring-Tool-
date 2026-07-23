# SOC Monitoring v2.0.4

[![CI](https://github.com/KingDavidIII/SOC-Monitoring-Tool-/actions/workflows/ci.yml/badge.svg)](https://github.com/KingDavidIII/SOC-Monitoring-Tool-/actions/workflows/ci.yml)

A production-oriented refactor of the original Windows SOC monitoring prototype. It collects host telemetry, normalises observations, applies deterministic risk scoring, suppresses duplicate noise, stores structured events in SQLite, writes JSONL security events, and presents an incremental Tkinter dashboard.

## Dashboard preview

![SOC Monitoring Tool dashboard](docs/images/dashboard-overview.png)

The dashboard provides live visibility into process, network, and filesystem activity, with contextual risk scoring, severity filtering, persistent event history, CSV export, and collector-health monitoring.

## What changed

- Stoppable, supervised collector threads with health and error reporting
- Structured immutable observations and security events
- Deterministic process, network, and filesystem risk scoring
- Loopback and allowlisted destinations no longer become warning alerts
- Network events are correlated with owning process information when Windows permits it
- Process events include executable path, parent process, command line, user, and creation time
- Filesystem scanning uses metadata baselines and hashes only changed files within a size limit
- Configurable path exclusions, suspicious ports, allowlists, blocklists, and detection tokens
- Duplicate suppression to reduce alert fatigue
- SQLite event persistence with retention and CSV export
- Rotating operational logs plus structured JSONL event output
- Dashboard reads new database rows incrementally instead of rereading the complete log every second
- Automated tests and lint configuration

## Requirements

- Windows 10 or Windows 11
- Python 3.11 or newer
- Administrator privileges are recommended for complete process and network visibility

Tkinter is included with standard Windows Python installations.

## Setup

Double-click `setup_windows.bat`, then run `run_soc_monitor.bat`.

Manual setup:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python main.py
```

Headless mode:

```powershell
python main.py --headless
```

Export all stored events:

```powershell
python main.py --export-csv exports\soc_events.csv
```

Run tests:

```powershell
python -m pip install -r requirements-dev.txt
python -m pytest
python -m ruff check .
```

## Data files

- `data/soc_events.db`: structured SQLite event database
- `logs/soc_monitor.log`: rotating operational log
- `logs/security_events.jsonl`: one structured security event per line

## Detection model

The tool does not label every new process or connection as malicious. Observations are scored using context such as destination port, blocklists, owning process, executable location, command-line patterns, parent-child process relationships, file type, and sensitive filesystem locations.

### Process command-line safety

Command-line indicators are matched with token boundaries and executable scope. PowerShell-specific indicators are evaluated only for `powershell.exe` and `pwsh.exe`; therefore `iex` is detected in a real PowerShell command but is not matched inside a filename such as `msiexec.exe`. Existing custom tokens remain supported and are restricted to the configured script-capable/LOLBIN process names.

### Windows Installer context

`msiexec.exe` is assessed separately using executable path, parent process, launch mode, package source, and unattended-install flags. A `System32` or `SysWOW64` `msiexec.exe -Embedding ...` child of `msiexec.exe` is retained as informational telemetry rather than promoted to a medium alert. Unexpected paths, remote MSI packages, user-writable package locations, and suspicious parents increase the risk score. Path context is not a substitute for digital-signature verification.

This project is an endpoint monitoring and learning tool, not a replacement for Microsoft Defender for Endpoint, Sysmon, or a managed SIEM. External reputation lookups are intentionally disabled by default to avoid leaking telemetry or requiring paid API keys.

## Startup troubleshooting

`run_soc_monitor.bat` now performs runtime checks before starting the dashboard. When startup fails, the command window remains open and writes the full traceback to:

- `logs/launcher.log`
- `logs/soc_monitor.log`

For an interactive diagnosis, run `diagnose_windows.bat`. To keep all runtime output visible, run `run_soc_monitor_debug.bat`.

A failed Tkinter check means the installed Python distribution does not include a working Tcl/Tk runtime. Install the standard 64-bit Python 3.11+ distribution with Tcl/Tk support, delete `.venv`, and rerun `setup_windows.bat`.

When only the dashboard runtime is unavailable, `run_soc_monitor_headless.bat` starts all collectors without Tkinter. Press `Ctrl+C` in its command window to stop monitoring cleanly.
