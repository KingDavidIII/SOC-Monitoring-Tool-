# Validation

The v2.0.3 package was validated with:

```text
python -m compileall -q .
python -m pytest -q
python -m ruff check .
```

Result:

```text
22 passed
All checks passed
```

Regression coverage includes the two reported `msiexec.exe -Embedding ...` events, genuine PowerShell `iex` detection, token-boundary behavior, remote MSI scoring, untrusted Windows Installer paths, configuration migration, duplicate suppression, storage, diagnostics, and CSV export.

A direct event-replay smoke test confirmed both reported Windows Installer events are emitted as:

```text
severity: INFO
risk_score: 5
rule_id: PROC-MSI-EMBEDDING
```

The software targets Windows 10/11 and Python 3.11+. Complete process and network visibility still depends on Windows permissions and administrator elevation.
