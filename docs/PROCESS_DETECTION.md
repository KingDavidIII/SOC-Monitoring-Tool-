# Process Detection Rules

## Design goals

- Preserve complete process telemetry without treating every process as an alert.
- Avoid substring-based command-line matches.
- Scope interpreter-specific behavior to the compatible executable family.
- Keep rule output deterministic and explainable.
- Preserve backward compatibility with `suspicious_command_tokens`.

## Command-line indicators

Configured indicators are normalised, compiled once, and matched case-insensitively with token boundaries. Known PowerShell indicators are scoped to `powershell.exe` and `pwsh.exe`. Unknown administrator-defined indicators are scoped to `suspicious_process_names`; they are never applied to every process on the host.

Examples:

| Command line | Result |
| --- | --- |
| `powershell.exe -Command "iex $payload"` | `PROC-PS-INVOKE-EXPRESSION` |
| `pwsh.exe -EncodedCommand AAAA` | `PROC-PS-ENCODED` |
| `C:\Windows\SysWOW64\msiexec.exe -Embedding ABC...` | No PowerShell-token match |
| `powershell.exe -Command "Write-Output msiexec.exe"` | No `iex` match |

## Windows Installer rules

| Rule ID | Condition |
| --- | --- |
| `PROC-MSI-EMBEDDING` | Trusted Windows path, `-Embedding` worker, parent is `msiexec.exe` |
| `PROC-MSIEXEC` | Trusted Windows Installer process without higher-risk context |
| `PROC-MSI-MASQUERADE` | `msiexec.exe` name from an unexpected executable path |
| `PROC-MSI-REMOTE-PACKAGE` | Command line references a remote `.msi` URL |
| `PROC-MSI-USER-PACKAGE` | MSI package originates from a user-writable directory |
| `PROC-MSI-SUSPICIOUS-PARENT` | Parent is an Office application or script host |
| `PROC-MSI-UNATTENDED-UNTRUSTED` | Quiet/passive flags are combined with an untrusted package source |

A trusted path is useful context but does not prove file integrity. Digital-signature verification can be added later as a separate collector/enrichment capability.
