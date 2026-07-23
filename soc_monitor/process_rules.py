from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import PureWindowsPath
from re import Pattern

_POWERSHELL_NAMES = frozenset({"powershell.exe", "pwsh.exe"})
_WINDOWS_INSTALLER_NAME = "msiexec.exe"
_TRUSTED_WINDOWS_INSTALLER_PATHS = frozenset(
    {
        r"c:\windows\system32\msiexec.exe",
        r"c:\windows\syswow64\msiexec.exe",
    }
)

_USER_WRITABLE_PATH_MARKERS = (
    "\\appdata\\",
    "\\temp\\",
    "\\downloads\\",
    "\\users\\public\\",
)

_OFFICE_NAMES = frozenset({"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"})
_SCRIPT_HOST_NAMES = frozenset(
    {
        "powershell.exe",
        "pwsh.exe",
        "cmd.exe",
        "wscript.exe",
        "cscript.exe",
        "mshta.exe",
    }
)

_EMBEDDING_PATTERN = re.compile(r"(?i)(?<![\w-])-embedding(?![\w-])\s+(?:\{?[0-9a-f-]{16,}\}?)")
_REMOTE_PACKAGE_PATTERN = re.compile(r"(?i)https?://[^\s\"']+\.msi(?:\?[^\s\"']*)?")
_MSI_PACKAGE_PATTERN = re.compile(r"(?i)(?:\"[^\"]+\.msi\"|\S+\.msi)(?:\s|$)")
_SILENT_INSTALL_PATTERN = re.compile(r"(?i)(?<![\w-])/(?:q|quiet|qn|passive)(?![\w-])")


@dataclass(frozen=True, slots=True)
class ProcessContext:
    name: str
    executable: str
    command_line: str
    parent_name: str

    @classmethod
    def create(
        cls,
        *,
        name: object,
        executable: object,
        command_line: object,
        parent_name: object,
    ) -> ProcessContext:
        executable_text = str(executable or "")
        name_text = _normalise_process_name(str(name or ""), executable_text)
        return cls(
            name=name_text,
            executable=normalise_windows_path(executable_text),
            command_line=str(command_line or ""),
            parent_name=_normalise_process_name(str(parent_name or ""), ""),
        )


@dataclass(frozen=True, slots=True)
class RuleFinding:
    rule_id: str
    risk_points: int
    reason: str
    priority: int


@dataclass(frozen=True, slots=True)
class CommandIndicator:
    canonical: str
    rule_id: str
    process_names: frozenset[str]
    risk_points: int
    reason: str
    priority: int


@dataclass(frozen=True, slots=True)
class CompiledIndicator:
    definition: CommandIndicator
    pattern: Pattern[str]


_KNOWN_INDICATORS: dict[str, CommandIndicator] = {
    "-encodedcommand": CommandIndicator(
        canonical="-encodedcommand",
        rule_id="PROC-PS-ENCODED",
        process_names=_POWERSHELL_NAMES,
        risk_points=35,
        reason="PowerShell encoded command",
        priority=70,
    ),
    "-enc": CommandIndicator(
        canonical="-enc",
        rule_id="PROC-PS-ENCODED",
        process_names=_POWERSHELL_NAMES,
        risk_points=35,
        reason="PowerShell encoded command",
        priority=70,
    ),
    "invoke-expression": CommandIndicator(
        canonical="invoke-expression",
        rule_id="PROC-PS-INVOKE-EXPRESSION",
        process_names=_POWERSHELL_NAMES,
        risk_points=30,
        reason="PowerShell Invoke-Expression usage",
        priority=65,
    ),
    "iex": CommandIndicator(
        canonical="iex",
        rule_id="PROC-PS-INVOKE-EXPRESSION",
        process_names=_POWERSHELL_NAMES,
        risk_points=30,
        reason="PowerShell Invoke-Expression alias usage",
        priority=65,
    ),
    "invoke-webrequest": CommandIndicator(
        canonical="invoke-webrequest",
        rule_id="PROC-PS-DOWNLOAD",
        process_names=_POWERSHELL_NAMES,
        risk_points=25,
        reason="PowerShell web download command",
        priority=55,
    ),
    "iwr": CommandIndicator(
        canonical="iwr",
        rule_id="PROC-PS-DOWNLOAD",
        process_names=_POWERSHELL_NAMES,
        risk_points=25,
        reason="PowerShell web download alias",
        priority=55,
    ),
    "downloadstring": CommandIndicator(
        canonical="downloadstring",
        rule_id="PROC-PS-DOWNLOAD",
        process_names=_POWERSHELL_NAMES,
        risk_points=30,
        reason="PowerShell DownloadString usage",
        priority=60,
    ),
    "frombase64string": CommandIndicator(
        canonical="frombase64string",
        rule_id="PROC-PS-BASE64",
        process_names=_POWERSHELL_NAMES,
        risk_points=25,
        reason="PowerShell Base64 decoding",
        priority=55,
    ),
    "executionpolicy bypass": CommandIndicator(
        canonical="executionpolicy bypass",
        rule_id="PROC-PS-POLICY-BYPASS",
        process_names=_POWERSHELL_NAMES,
        risk_points=25,
        reason="PowerShell execution policy bypass",
        priority=55,
    ),
    "windowstyle hidden": CommandIndicator(
        canonical="windowstyle hidden",
        rule_id="PROC-PS-HIDDEN",
        process_names=_POWERSHELL_NAMES,
        risk_points=20,
        reason="PowerShell hidden-window execution",
        priority=50,
    ),
}


def normalise_windows_path(path: str) -> str:
    """Return a case-insensitive Windows path representation on every host OS."""

    if not path:
        return ""
    return str(PureWindowsPath(path.replace("/", "\\"))).casefold()


def _normalise_process_name(name: str, executable: str) -> str:
    candidate = name.strip() or executable.strip()
    if not candidate:
        return ""
    return PureWindowsPath(candidate.replace("/", "\\")).name.casefold()


def _normalise_indicator(token: str) -> str:
    return " ".join(token.casefold().strip().split())


def _compile_boundary_pattern(token: str) -> Pattern[str]:
    pieces = [re.escape(piece) for piece in token.split()]
    body = r"\s+".join(pieces)
    return re.compile(rf"(?i)(?<![\w]){body}(?![\w-])")


def compile_command_indicators(
    configured_tokens: Iterable[str], suspicious_process_names: Iterable[str]
) -> tuple[CompiledIndicator, ...]:
    """Compile configured command indicators with process scope and token boundaries.

    Known PowerShell indicators are limited to PowerShell-family executables. Unknown
    administrator-supplied indicators are limited to the configured script/LOLBIN process
    names. This keeps configuration extensible without applying a raw substring search to
    every process on the endpoint.
    """

    generic_scope = frozenset(name.casefold() for name in suspicious_process_names)
    compiled: list[CompiledIndicator] = []
    seen: set[tuple[str, frozenset[str]]] = set()

    for raw_token in configured_tokens:
        token = _normalise_indicator(raw_token)
        if not token:
            continue
        known = _KNOWN_INDICATORS.get(token)
        definition = known or CommandIndicator(
            canonical=token,
            rule_id="PROC-CMDLINE-CONFIG",
            process_names=generic_scope,
            risk_points=25,
            reason=f"Configured command-line indicator: {token}",
            priority=45,
        )
        identity = (definition.canonical, definition.process_names)
        if identity in seen:
            continue
        seen.add(identity)
        compiled.append(
            CompiledIndicator(
                definition=definition,
                pattern=_compile_boundary_pattern(definition.canonical),
            )
        )

    return tuple(compiled)


def assess_command_line(
    context: ProcessContext, compiled_indicators: Iterable[CompiledIndicator]
) -> RuleFinding | None:
    matches: list[CompiledIndicator] = []
    for indicator in compiled_indicators:
        if context.name not in indicator.definition.process_names:
            continue
        if indicator.pattern.search(context.command_line):
            matches.append(indicator)

    if not matches:
        return None

    # Multiple indicators increase confidence, but cap the contribution to avoid one
    # command line reaching CRITICAL solely because aliases overlap.
    unique_rules = {match.definition.rule_id for match in matches}
    highest_points = max(match.definition.risk_points for match in matches)
    points = min(60, highest_points + 10 * (len(unique_rules) - 1))
    dominant = max(
        matches,
        key=lambda match: (match.definition.priority, match.definition.risk_points),
    ).definition
    indicators = ", ".join(match.definition.canonical for match in matches[:4])
    return RuleFinding(
        rule_id=dominant.rule_id,
        risk_points=points,
        reason=f"{dominant.reason}; matched: {indicators}",
        priority=dominant.priority,
    )


def assess_windows_installer(context: ProcessContext) -> tuple[str, list[RuleFinding], list[str]]:
    """Assess ``msiexec.exe`` using path, parent and package-source context.

    Returns the baseline rule ID, risk findings and neutral explanatory reasons. A normal
    SysWOW64/System32 COM worker is recognised explicitly instead of being evaluated as a
    PowerShell command merely because the filename contains the letters ``iex``.
    """

    if context.name != _WINDOWS_INSTALLER_NAME:
        return "PROC-001", [], []

    findings: list[RuleFinding] = []
    neutral_reasons: list[str] = []
    trusted_binary = context.executable in _TRUSTED_WINDOWS_INSTALLER_PATHS
    embedding_worker = bool(_EMBEDDING_PATTERN.search(context.command_line))

    if not trusted_binary:
        findings.append(
            RuleFinding(
                rule_id="PROC-MSI-MASQUERADE",
                risk_points=70,
                reason="Windows Installer process is running from an unexpected path",
                priority=100,
            )
        )

    remote_package = bool(_REMOTE_PACKAGE_PATTERN.search(context.command_line))
    if remote_package:
        findings.append(
            RuleFinding(
                rule_id="PROC-MSI-REMOTE-PACKAGE",
                risk_points=35,
                reason="Windows Installer references a remote MSI package",
                priority=75,
            )
        )

    package_match = _MSI_PACKAGE_PATTERN.search(context.command_line)
    package_text = package_match.group(0).casefold() if package_match else ""
    user_writable_package = bool(package_text) and any(
        marker in package_text.replace("/", "\\") for marker in _USER_WRITABLE_PATH_MARKERS
    )
    if user_writable_package:
        findings.append(
            RuleFinding(
                rule_id="PROC-MSI-USER-PACKAGE",
                risk_points=25,
                reason="Windows Installer package is located in a user-writable directory",
                priority=65,
            )
        )

    suspicious_parent = context.parent_name in (_OFFICE_NAMES | _SCRIPT_HOST_NAMES)
    if suspicious_parent:
        findings.append(
            RuleFinding(
                rule_id="PROC-MSI-SUSPICIOUS-PARENT",
                risk_points=35,
                reason=f"Windows Installer was spawned by {context.parent_name}",
                priority=80,
            )
        )

    if (remote_package or user_writable_package) and _SILENT_INSTALL_PATTERN.search(
        context.command_line
    ):
        findings.append(
            RuleFinding(
                rule_id="PROC-MSI-UNATTENDED-UNTRUSTED",
                risk_points=10,
                reason="Unattended installation flags accompany an untrusted package source",
                priority=60,
            )
        )

    if trusted_binary and embedding_worker and context.parent_name == _WINDOWS_INSTALLER_NAME:
        neutral_reasons.append("Trusted Windows Installer COM worker pattern")
        return "PROC-MSI-EMBEDDING", findings, neutral_reasons

    if trusted_binary:
        neutral_reasons.append("Microsoft Windows Installer binary from a trusted system path")
        return "PROC-MSIEXEC", findings, neutral_reasons

    return "PROC-MSIEXEC", findings, neutral_reasons
