# Changelog

## 2.0.4 - 2026-07-23

### Added

- Windows GitHub Actions validation across Python 3.11, 3.12, 3.13, and 3.14.
- CI status badge and public dashboard preview in the project README.
- Repository description and cybersecurity-focused discovery topics.
- Published GitHub release workflow and archived prototype branch.

### Changed

- Promoted the tested post-v2.0.3 repository state to v2.0.4.
- Improved repository presentation and release documentation.

## 2.0.3 — Process detection hardening

### Fixed

- Eliminated the `msiexec.exe` false positive caused by matching the PowerShell alias `iex` as an arbitrary substring.
- Command-line indicators now use case-insensitive token boundaries instead of raw substring matching.
- PowerShell-only indicators such as `iex`, `Invoke-Expression`, `-EncodedCommand`, `iwr`, and `DownloadString` are evaluated only for `powershell.exe` and `pwsh.exe`.
- Windows paths are normalised with Windows semantics on every host OS, making path tests deterministic during development and CI.

### Added

- Dedicated `process_rules` module with immutable process contexts, compiled indicators, structured findings, and deterministic rule precedence.
- Context-aware Windows Installer rules for trusted `System32`/`SysWOW64` COM workers, unexpected executable paths, remote MSI packages, user-writable package locations, suspicious parents, and unattended untrusted installs.
- Exact regression tests for both reported `msiexec.exe -Embedding ...` events.
- Regression coverage proving that a real PowerShell `iex` invocation remains detectable while `iex` embedded inside another word does not match.

### Compatibility

- Existing `suspicious_command_tokens` configuration remains supported. Known indicators receive safe executable scoping automatically; custom indicators are limited to configured script-capable/LOLBIN process names.

## 2.0.0 — 2026-07-10

### Rebuilt

- Replaced import-time global configuration with validated immutable configuration objects.
- Replaced unmanaged infinite-loop threads with stoppable supervised collectors.
- Replaced plaintext-only events with structured immutable observations and security events.
- Replaced blanket network warnings with contextual deterministic risk scoring.
- Replaced full-log GUI polling with incremental SQLite queries.

### Added

- Process context: path, command line, parent, user, PID, and creation time.
- Network-to-process correlation when operating-system permissions allow it.
- Filesystem baselines, exclusions, changed-file hashing, and deletion detection.
- Loopback handling, destination allowlists, destination blocklists, and suspicious-port rules.
- Process masquerading, Office-child, suspicious command-line, and user-writable-path rules.
- Event fingerprints and configurable duplicate suppression.
- SQLite WAL persistence, indexed queries, retention, and CSV export.
- Structured JSONL event stream and rotating operational logs.
- Collector health reporting and graceful shutdown.
- Windows setup and run scripts.
- Fourteen automated tests covering migration, scoring, suppression, storage, and export.

## 2.0.1 — Windows launcher reliability

- Added mandatory runtime preflight checks for Python, Tkinter, psutil, configuration, SQLite, and writable output directories.
- Added `diagnose_windows.bat` and `run_soc_monitor_debug.bat`.
- Changed `run_soc_monitor.bat` to preserve startup tracebacks in `logs/launcher.log` and pause on failure instead of closing immediately.
- Changed `setup_windows.bat` to retain installation errors and validate the completed environment.
- Added a top-level fatal exception boundary with application logging and a Windows error dialog where Tkinter is available.
- Added `run_soc_monitor_headless.bat` so monitoring remains usable when only the Tkinter dashboard runtime is unavailable.

## 2.0.2 — Python runtime detection

- Fixed false-positive detection of `py -3.11` when the Windows Python launcher is installed but Python 3.11 is not.
- Setup now resolves and verifies the actual `python.exe` path before creating the virtual environment.
- Added automatic fallback across installed Python 3.11, 3.12, 3.13, and 3.14 runtimes.
- Added safe reuse of valid virtual environments and cleanup of incomplete environments.
- Improved setup diagnostics by listing runtimes registered with `py -0p`.
