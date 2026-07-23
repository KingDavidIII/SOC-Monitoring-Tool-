from __future__ import annotations

import csv
import json
import sqlite3
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path

from .models import EventCategory, SecurityEvent, Severity


class EventRepository:
    def __init__(self, database_path: Path) -> None:
        self.database_path = database_path
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self._initialise()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.database_path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA synchronous=NORMAL")
        return connection

    def _initialise(self) -> None:
        with self._connect() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS security_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    observed_at TEXT NOT NULL,
                    source TEXT NOT NULL,
                    category TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    severity_value INTEGER NOT NULL,
                    risk_score INTEGER NOT NULL,
                    rule_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    message TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    attributes_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_events_observed_at
                    ON security_events(observed_at DESC);
                CREATE INDEX IF NOT EXISTS idx_events_severity
                    ON security_events(severity_value DESC);
                CREATE INDEX IF NOT EXISTS idx_events_category
                    ON security_events(category);
                """
            )

    def insert(self, event: SecurityEvent) -> int:
        with self._connect() as connection:
            cursor = connection.execute(
                """
                INSERT INTO security_events (
                    event_id, observed_at, source, category, event_type,
                    severity, severity_value, risk_score, rule_id, title,
                    message, fingerprint, attributes_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.event_id,
                    event.observed_at.isoformat(),
                    event.source,
                    event.category.value,
                    event.event_type,
                    event.severity.name,
                    int(event.severity),
                    event.risk_score,
                    event.rule_id,
                    event.title,
                    event.message,
                    event.fingerprint,
                    json.dumps(dict(event.attributes), sort_keys=True, default=str),
                ),
            )
            return int(cursor.lastrowid)

    def fetch_after(self, row_id: int, *, limit: int = 500) -> list[tuple[int, SecurityEvent]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM security_events WHERE id > ? ORDER BY id ASC LIMIT ?",
                (row_id, limit),
            ).fetchall()
        return [(int(row["id"]), self._from_row(row)) for row in rows]

    def fetch_recent(self, *, limit: int = 500) -> list[tuple[int, SecurityEvent]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM security_events ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [(int(row["id"]), self._from_row(row)) for row in reversed(rows)]

    def summary_counts(self, *, hours: int = 24) -> dict[str, int]:
        since = (datetime.now(UTC) - timedelta(hours=hours)).isoformat()
        counts = {severity.name: 0 for severity in Severity}
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT severity, COUNT(*) AS count
                FROM security_events
                WHERE observed_at >= ?
                GROUP BY severity
                """,
                (since,),
            ).fetchall()
        for row in rows:
            counts[str(row["severity"])] = int(row["count"])
        counts["TOTAL"] = sum(counts.values())
        return counts

    def purge_older_than(self, days: int) -> int:
        cutoff = (datetime.now(UTC) - timedelta(days=days)).isoformat()
        with self._connect() as connection:
            cursor = connection.execute(
                "DELETE FROM security_events WHERE observed_at < ?",
                (cutoff,),
            )
            return int(cursor.rowcount)

    def export_csv(self, destination: Path) -> int:
        destination.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as connection:
            rows = connection.execute("SELECT * FROM security_events ORDER BY id ASC").fetchall()
        with destination.open("w", newline="", encoding="utf-8-sig") as handle:
            writer = csv.writer(handle)
            writer.writerow(
                [
                    "id",
                    "event_id",
                    "observed_at",
                    "severity",
                    "risk_score",
                    "category",
                    "event_type",
                    "rule_id",
                    "title",
                    "message",
                    "source",
                    "attributes_json",
                ]
            )
            for row in rows:
                writer.writerow(
                    [
                        row["id"],
                        row["event_id"],
                        row["observed_at"],
                        row["severity"],
                        row["risk_score"],
                        row["category"],
                        row["event_type"],
                        row["rule_id"],
                        row["title"],
                        row["message"],
                        row["source"],
                        row["attributes_json"],
                    ]
                )
        return len(rows)

    @staticmethod
    def _from_row(row: sqlite3.Row) -> SecurityEvent:
        return SecurityEvent(
            event_id=str(row["event_id"]),
            observed_at=datetime.fromisoformat(str(row["observed_at"])),
            source=str(row["source"]),
            category=EventCategory(str(row["category"])),
            event_type=str(row["event_type"]),
            severity=Severity.parse(str(row["severity"])),
            risk_score=int(row["risk_score"]),
            rule_id=str(row["rule_id"]),
            title=str(row["title"]),
            message=str(row["message"]),
            fingerprint=str(row["fingerprint"]),
            attributes=json.loads(str(row["attributes_json"])),
        )


class JsonlEventWriter:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def append(self, event: SecurityEvent) -> None:
        payload = json.dumps(event.to_dict(), sort_keys=True, default=str)
        with self._lock, self.path.open("a", encoding="utf-8") as handle:
            handle.write(payload + "\n")
