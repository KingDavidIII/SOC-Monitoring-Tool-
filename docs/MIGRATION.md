# Migration from the original prototype

The original `main.py`, `detector.py`, `logger.py`, and `gui.py` have been replaced by a package-based implementation.

The new loader can still read the old flat `config.json` shape. Legacy settings are mapped automatically, but the new nested configuration format is recommended because it supports collector-specific intervals, exclusions, detection thresholds, allowlists, blocklists, retention, and dashboard settings.

The former plaintext log remains conceptually available as `logs/soc_monitor.log`, while security events are now also stored in SQLite and JSONL.
