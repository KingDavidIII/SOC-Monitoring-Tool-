from __future__ import annotations

from soc_monitor.diagnostics import DiagnosticResult, _run_check


def test_run_check_reports_success() -> None:
    result = _run_check("sample", lambda: "ready")

    assert result == DiagnosticResult("sample", True, "ready", True)


def test_run_check_contains_exception_without_crashing() -> None:
    def fail() -> str:
        raise RuntimeError("broken")

    result = _run_check("sample", fail, required=False)

    assert result.name == "sample"
    assert result.passed is False
    assert result.required is False
    assert "RuntimeError: broken" in result.detail
