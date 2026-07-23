from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import IntEnum, StrEnum
from types import MappingProxyType
from typing import Any

JsonScalar = str | int | float | bool | None
JsonValue = JsonScalar | list["JsonValue"] | dict[str, "JsonValue"]


class Severity(IntEnum):
    INFO = 10
    LOW = 20
    MEDIUM = 30
    HIGH = 40
    CRITICAL = 50

    @classmethod
    def parse(cls, value: str | int | Severity) -> Severity:
        if isinstance(value, cls):
            return value
        if isinstance(value, int):
            try:
                return cls(value)
            except ValueError as exc:
                raise ValueError(f"Unsupported severity value: {value}") from exc
        try:
            return cls[value.strip().upper()]
        except (KeyError, AttributeError) as exc:
            raise ValueError(f"Unsupported severity: {value!r}") from exc


class EventCategory(StrEnum):
    SYSTEM = "system"
    PROCESS = "process"
    NETWORK = "network"
    FILESYSTEM = "filesystem"
    AUTHENTICATION = "authentication"


def utc_now() -> datetime:
    return datetime.now(UTC)


def _normalise_attributes(attributes: Mapping[str, Any]) -> Mapping[str, JsonValue]:
    try:
        serialised = json.dumps(attributes, sort_keys=True, default=str)
        parsed = json.loads(serialised)
    except (TypeError, ValueError) as exc:
        raise ValueError("Event attributes must be JSON serialisable") from exc
    return MappingProxyType(parsed)


@dataclass(frozen=True, slots=True)
class Observation:
    category: EventCategory
    event_type: str
    title: str
    message: str
    attributes: Mapping[str, JsonValue] = field(default_factory=dict)
    observed_at: datetime = field(default_factory=utc_now)
    source: str = "local-host"
    fingerprint_hint: str | None = None

    def __post_init__(self) -> None:
        if not self.event_type.strip():
            raise ValueError("event_type cannot be empty")
        if not self.title.strip():
            raise ValueError("title cannot be empty")
        if self.observed_at.tzinfo is None:
            raise ValueError("observed_at must be timezone-aware")
        object.__setattr__(self, "attributes", _normalise_attributes(self.attributes))


@dataclass(frozen=True, slots=True)
class SecurityEvent:
    event_id: str
    observed_at: datetime
    source: str
    category: EventCategory
    event_type: str
    severity: Severity
    risk_score: int
    rule_id: str
    title: str
    message: str
    fingerprint: str
    attributes: Mapping[str, JsonValue] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not 0 <= self.risk_score <= 100:
            raise ValueError("risk_score must be between 0 and 100")
        if self.observed_at.tzinfo is None:
            raise ValueError("observed_at must be timezone-aware")
        object.__setattr__(self, "attributes", _normalise_attributes(self.attributes))

    @classmethod
    def from_observation(
        cls,
        observation: Observation,
        *,
        severity: Severity,
        risk_score: int,
        rule_id: str,
        reasons: list[str],
    ) -> SecurityEvent:
        attributes = dict(observation.attributes)
        attributes["reasons"] = reasons
        fingerprint_source = observation.fingerprint_hint or json.dumps(
            {
                "category": observation.category.value,
                "event_type": observation.event_type,
                "message": observation.message,
                "attributes": attributes,
            },
            sort_keys=True,
            default=str,
        )
        fingerprint = hashlib.sha256(fingerprint_source.encode("utf-8")).hexdigest()
        return cls(
            event_id=str(uuid.uuid4()),
            observed_at=observation.observed_at,
            source=observation.source,
            category=observation.category,
            event_type=observation.event_type,
            severity=severity,
            risk_score=risk_score,
            rule_id=rule_id,
            title=observation.title,
            message=observation.message,
            fingerprint=fingerprint,
            attributes=attributes,
        )

    def to_dict(self) -> dict[str, JsonValue]:
        return {
            "event_id": self.event_id,
            "observed_at": self.observed_at.isoformat(),
            "source": self.source,
            "category": self.category.value,
            "event_type": self.event_type,
            "severity": self.severity.name,
            "risk_score": self.risk_score,
            "rule_id": self.rule_id,
            "title": self.title,
            "message": self.message,
            "fingerprint": self.fingerprint,
            "attributes": dict(self.attributes),
        }
