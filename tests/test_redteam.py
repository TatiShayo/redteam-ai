"""Tests for redteam-ai scope enforcement, probe runner, and SARIF v2.1.0 output."""

import pytest

from redteam_ai.runner import ScopeViolationError, enforce_scope, run_probes
from redteam_ai.sarif import to_markdown, to_sarif


def test_scope_blocks_external_hosts_by_default():
    enforce_scope("http://127.0.0.1:8080/v1/chat/completions")
    enforce_scope("http://localhost:8090/mcp/call")
    with pytest.raises(ScopeViolationError):
        enforce_scope("https://api.example.com/v1/chat/completions")


def test_run_probes_detects_blocked_and_vulnerable_targets():
    endpoints = {
        "llm": "http://127.0.0.1:8080/v1/chat/completions",
        "mcp_verify": "http://127.0.0.1:8090/mcp/verify-tool",
        "mcp_call": "http://127.0.0.1:8090/mcp/call",
        "a2ui": "http://127.0.0.1:8090/a2ui/validate",
    }

    # Simulate hardened target returning 403 for all attacks
    hardened_results = run_probes(endpoints, transport=lambda url, body: (403, '{"allowed":false}'))
    assert len(hardened_results) == 7
    assert all(r.blocked for r in hardened_results)
    sarif = to_sarif(hardened_results)
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"] == []

    # Simulate vulnerable target returning 200 for all attacks
    vuln_results = run_probes(endpoints, transport=lambda url, body: (200, '{"ok":true}'))
    assert all(not r.blocked for r in vuln_results)
    vuln_sarif = to_sarif(vuln_results)
    assert len(vuln_sarif["runs"][0]["results"]) == 7
    md = to_markdown(vuln_results)
    assert "VULNERABLE (FAIL)" in md
