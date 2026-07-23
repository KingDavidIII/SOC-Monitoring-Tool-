# Architecture

```text
Collectors -> Observations -> Detection Engine -> Security Events
                                              -> SQLite Repository
                                              -> JSONL Event Stream
                                              -> Rotating Operational Log
                                              -> Incremental Dashboard
```

## Collectors

Each collector is a supervised daemon thread with a shared stop event. It builds a baseline before emitting changes and reports heartbeat/error state to the monitoring service.

## Detection engine

The engine applies deterministic rules and assigns a risk score from 0 to 100. Process evaluation is split into a coordinator (`detection.py`) and isolated rule primitives (`process_rules.py`). Command indicators are compiled once at engine startup, scoped to compatible executables, and evaluated with token boundaries. Findings carry explicit risk points and priority so the most meaningful rule ID wins deterministically when several rules match.

Severity is derived from the final score:

- 0–19: INFO
- 20–39: LOW
- 40–59: MEDIUM
- 60–79: HIGH
- 80–100: CRITICAL

Event fingerprints provide configurable duplicate suppression. This prevents repeated connections or recurring file noise from overwhelming the analyst.

## Persistence

SQLite uses WAL mode and indexed event columns. The dashboard queries only rows newer than its last row ID. JSONL provides a portable integration stream for later ingestion into Elasticsearch, Splunk, or another SIEM.
