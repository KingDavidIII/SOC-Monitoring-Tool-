from __future__ import annotations

import ipaddress
import threading
import time
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import PureWindowsPath

from .config import AppConfig
from .models import EventCategory, Observation, SecurityEvent, Severity
from .process_rules import (
    ProcessContext,
    RuleFinding,
    assess_command_line,
    assess_windows_installer,
    compile_command_indicators,
    normalise_windows_path,
)


@dataclass(frozen=True, slots=True)
class Assessment:
    risk_score: int
    rule_id: str
    reasons: list[str]


class DetectionEngine:
    """Converts raw host observations into scored, deduplicated security events."""

    def __init__(self, config: AppConfig) -> None:
        self._config = config
        self._seen: dict[str, float] = {}
        self._lock = threading.Lock()
        self._command_indicators = compile_command_indicators(
            config.detection.suspicious_command_tokens,
            config.detection.suspicious_process_names,
        )

    def evaluate(self, observation: Observation) -> SecurityEvent | None:
        assessment = self._assess(observation)
        severity = self._severity_for_score(assessment.risk_score)
        event = SecurityEvent.from_observation(
            observation,
            severity=severity,
            risk_score=assessment.risk_score,
            rule_id=assessment.rule_id,
            reasons=assessment.reasons,
        )
        if severity < self._config.detection.minimum_persisted_severity:
            return None
        if observation.category is not EventCategory.SYSTEM and self._is_duplicate(
            event.fingerprint
        ):
            return None
        return event

    def _assess(self, observation: Observation) -> Assessment:
        if observation.category is EventCategory.PROCESS:
            return self._assess_process(observation)
        if observation.category is EventCategory.NETWORK:
            return self._assess_network(observation)
        if observation.category is EventCategory.FILESYSTEM:
            return self._assess_filesystem(observation)
        if observation.category is EventCategory.AUTHENTICATION:
            return self._assess_authentication(observation)
        return self._assess_system(observation)

    def _assess_process(self, observation: Observation) -> Assessment:
        attributes = observation.attributes
        context = ProcessContext.create(
            name=attributes.get("name", ""),
            executable=attributes.get("executable", ""),
            command_line=attributes.get("command_line", ""),
            parent_name=attributes.get("parent_name", ""),
        )
        score = 5
        reasons = ["New process observed"]
        baseline_rule_id, findings, neutral_reasons = assess_windows_installer(context)
        reasons.extend(neutral_reasons)

        if context.name in self._config.detection.suspicious_process_names:
            findings.append(
                RuleFinding(
                    rule_id="PROC-LOLBIN",
                    risk_points=15,
                    reason="Living-off-the-land or script-capable process",
                    priority=20,
                )
            )

        command_finding = assess_command_line(context, self._command_indicators)
        if command_finding is not None:
            findings.append(command_finding)

        if context.executable and self._is_user_writable_executable(context.executable):
            findings.append(
                RuleFinding(
                    rule_id="PROC-USERPATH",
                    risk_points=25,
                    reason="Executable launched from a user-writable or temporary location",
                    priority=40,
                )
            )

        if (
            context.parent_name in self._config.detection.office_process_names
            and context.name in self._config.detection.suspicious_process_names
        ):
            findings.append(
                RuleFinding(
                    rule_id="PROC-OFFICE-CHILD",
                    risk_points=35,
                    reason="Office application spawned a script-capable process",
                    priority=90,
                )
            )

        protected_names = {
            "svchost.exe",
            "lsass.exe",
            "services.exe",
            "winlogon.exe",
            "csrss.exe",
            "smss.exe",
        }
        if (
            context.name in protected_names
            and context.executable
            and not self._is_expected_system_binary(context.executable, context.name)
        ):
            findings.append(
                RuleFinding(
                    rule_id="PROC-MASQUERADE",
                    risk_points=70,
                    reason="Protected Windows process name is running from an unexpected path",
                    priority=100,
                )
            )

        if not findings:
            return Assessment(score, baseline_rule_id, reasons)

        for finding in findings:
            score += finding.risk_points
            reasons.append(finding.reason)
        dominant = max(findings, key=lambda item: (item.priority, item.risk_points))
        return Assessment(min(score, 100), dominant.rule_id, reasons)

    def _assess_network(self, observation: Observation) -> Assessment:
        attributes = observation.attributes
        remote_ip = str(attributes.get("remote_ip", ""))
        remote_port = int(attributes.get("remote_port", 0) or 0)
        process_name = str(attributes.get("process_name", "")).lower()
        process_executable = str(attributes.get("process_executable", "")).lower()
        score = 5
        reasons = ["New outbound or established connection observed"]
        rule_id = "NET-001"

        if self._ip_in_networks(remote_ip, self._config.network.allowlisted_destinations):
            return Assessment(0, "NET-ALLOWLIST", ["Destination is allowlisted"])

        if self._is_loopback(remote_ip):
            return Assessment(0, "NET-LOOPBACK", ["Loopback communication"])

        if self._ip_in_networks(remote_ip, self._config.network.blocklisted_destinations):
            score = 95
            reasons.append("Destination matches the configured blocklist")
            rule_id = "NET-BLOCKLIST"

        if remote_port in self._config.network.suspicious_ports:
            score += 45
            reasons.append(f"Connection uses a high-risk port: {remote_port}")
            rule_id = "NET-RISKY-PORT"
        elif remote_port and remote_port not in self._config.network.common_ports:
            score += 10
            reasons.append(f"Connection uses a non-standard destination port: {remote_port}")

        if process_name in self._config.detection.suspicious_process_names:
            score += 25
            reasons.append("Connection is owned by a script-capable process")
            rule_id = "NET-SUSPICIOUS-PROCESS"

        if process_executable and self._is_user_writable_executable(process_executable):
            score += 20
            reasons.append("Network-owning process is running from a user-writable location")
            rule_id = "NET-USERPATH"

        if remote_port == 445 and not self._is_private(remote_ip):
            score += 35
            reasons.append("Public SMB connection")
            rule_id = "NET-PUBLIC-SMB"

        return Assessment(min(score, 100), rule_id, reasons)

    def _assess_filesystem(self, observation: Observation) -> Assessment:
        attributes = observation.attributes
        path = str(attributes.get("path", ""))
        suffix = PureWindowsPath(path).suffix.lower()
        event_type = observation.event_type
        score = {"file.created": 10, "file.modified": 8, "file.deleted": 15}.get(event_type, 5)
        reasons = [f"Filesystem event: {event_type}"]
        rule_id = "FILE-001"
        lowered = path.lower().replace("/", "\\")

        if suffix in self._config.filesystem.critical_extensions:
            score += 25
            reasons.append(f"Security-sensitive file extension: {suffix}")
            rule_id = "FILE-EXECUTABLE"

        if any(token in lowered for token in ("\\startup\\", "\\start menu\\programs\\startup\\")):
            score += 45
            reasons.append("Persistence-related Startup folder changed")
            rule_id = "FILE-STARTUP"

        if lowered.endswith("\\drivers\\etc\\hosts"):
            score += 45
            reasons.append("Windows hosts file changed")
            rule_id = "FILE-HOSTS"

        if "\\windows\\system32\\" in lowered and suffix in {".exe", ".dll", ".sys"}:
            score += 35
            reasons.append("Executable content changed under System32")
            rule_id = "FILE-SYSTEM32"

        if event_type == "file.deleted":
            score += 10
            reasons.append("File deletion carries additional impact")

        return Assessment(min(score, 100), rule_id, reasons)

    @staticmethod
    def _assess_authentication(observation: Observation) -> Assessment:
        failures = int(observation.attributes.get("failure_count", 1) or 1)
        score = min(100, 20 + failures * 10)
        return Assessment(score, "AUTH-FAILURES", [f"Authentication failures observed: {failures}"])

    @staticmethod
    def _assess_system(observation: Observation) -> Assessment:
        if observation.event_type.endswith(".error"):
            return Assessment(
                65,
                "SYS-COLLECTOR-ERROR",
                ["A monitoring component reported an error"],
            )
        if observation.event_type.endswith(".stopped"):
            return Assessment(15, "SYS-STOPPED", ["Monitoring component stopped"])
        return Assessment(0, "SYS-INFO", ["Application lifecycle event"])

    @staticmethod
    def _severity_for_score(score: int) -> Severity:
        if score >= 80:
            return Severity.CRITICAL
        if score >= 60:
            return Severity.HIGH
        if score >= 40:
            return Severity.MEDIUM
        if score >= 20:
            return Severity.LOW
        return Severity.INFO

    def _is_duplicate(self, fingerprint: str) -> bool:
        window = self._config.detection.deduplication_window_seconds
        if window <= 0:
            return False
        now = time.monotonic()
        with self._lock:
            previous = self._seen.get(fingerprint)
            self._seen[fingerprint] = now
            if len(self._seen) > 10_000:
                cutoff = now - window
                self._seen = {key: value for key, value in self._seen.items() if value >= cutoff}
        return previous is not None and now - previous < window

    @staticmethod
    def _is_user_writable_executable(path: str) -> bool:
        normalised = path.lower().replace("/", "\\")
        indicators = (
            "\\appdata\\",
            "\\temp\\",
            "\\downloads\\",
            "\\users\\public\\",
            "\\programdata\\",
        )
        return any(indicator in normalised for indicator in indicators)

    @staticmethod
    def _is_expected_system_binary(path: str, name: str) -> bool:
        normalised = normalise_windows_path(path)
        expected = normalise_windows_path(f"C:/Windows/System32/{name}")
        return normalised == expected

    @staticmethod
    def _is_loopback(address: str) -> bool:
        try:
            return ipaddress.ip_address(address).is_loopback
        except ValueError:
            return False

    @staticmethod
    def _is_private(address: str) -> bool:
        try:
            return ipaddress.ip_address(address).is_private
        except ValueError:
            return False

    @staticmethod
    def _ip_in_networks(address: str, networks: Iterable[str]) -> bool:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return False
        for candidate in networks:
            try:
                if "/" in candidate:
                    if ip in ipaddress.ip_network(candidate, strict=False):
                        return True
                elif ip == ipaddress.ip_address(candidate):
                    return True
            except ValueError:
                continue
        return False
