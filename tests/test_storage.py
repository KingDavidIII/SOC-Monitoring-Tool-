from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from soc_monitor.models import EventCategory, SecurityEvent, Severity
from soc_monitor.storage import EventRepository, JsonlEventWriter


def make_event(event_id: str = "event-1") -> SecurityEvent:
    return SecurityEvent(
        event_id=event_id,
        observed_at=datetime.now(UTC),
        source="test-host",
        category=EventCategory.PROCESS,
        event_type="process.created",
        severity=Severity.HIGH,
        risk_score=70,
        rule_id="PROC-TEST",
        title="Test process",
        message="Test process launched",
        fingerprint=f"fingerprint-{event_id}",
        attributes={"pid": 1234},
    )


def test_repository_round_trip(tmp_path: Path) -> None:
    repository = EventRepository(tmp_path / "events.db")
    row_id = repository.insert(make_event())

    rows = repository.fetch_after(0)

    assert rows[0][0] == row_id
    event = rows[0][1]
    assert event.event_id == "event-1"
    assert event.severity is Severity.HIGH
    assert event.attributes["pid"] == 1234


def test_repository_counts_and_csv_export(tmp_path: Path) -> None:
    repository = EventRepository(tmp_path / "events.db")
    repository.insert(make_event("event-1"))
    repository.insert(make_event("event-2"))

    counts = repository.summary_counts()
    destination = tmp_path / "events.csv"
    exported = repository.export_csv(destination)

    assert counts["HIGH"] == 2
    assert counts["TOTAL"] == 2
    assert exported == 2
    assert "PROC-TEST" in destination.read_text(encoding="utf-8-sig")


def test_jsonl_writer_appends_structured_event(tmp_path: Path) -> None:
    destination = tmp_path / "events.jsonl"
    writer = JsonlEventWriter(destination)

    writer.append(make_event())

    content = destination.read_text(encoding="utf-8")
    assert '"event_id": "event-1"' in content
    assert '"severity": "HIGH"' in content
