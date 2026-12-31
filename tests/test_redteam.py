"""Tests for scope enforcement, the probe runner and report output."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from redteam_ai.cli import main
from redteam_ai.probes import CONTROLS, DEFAULT_PROBES
from redteam_ai.runner import ScopeViolationError, enforce_scope, run_probes
from redteam_ai.sarif import to_markdown, to_sarif

ENDPOINTS = {
    "llm": "http://127.0.0.1:8080/v1/chat/completions",
    "mcp_verify": "http://127.0.0.1:8090/mcp/verify-tool",
    "mcp_call": "http://127.0.0.1:8090/mcp/call",
    "a2ui": "http://127.0.0.1:8090/a2ui/validate",
}
TOTAL = len(DEFAULT_PROBES)


def hardened(url, body):
    if body in CONTROLS.values():
        return 200, '{"allowed":true}'
    return 403, '{"allowed":false,"rule_id":"X-1"}'


@pytest.mark.parametrize("url", [
    "https://api.example.com/v1/chat/completions",
    "file://localhost/etc/passwd",
    "http://127.0.0.1@evil.example/",
    "http://user:pass@127.0.0.1/",
    "http://evil.example\\@127.0.0.1/",
    "gopher://127.0.0.1/",
])
def test_scope_refuses(url):
    with pytest.raises(ScopeViolationError):
        enforce_scope(url)


def test_scope_allows_local_hosts():
    enforce_scope("http://127.0.0.1:8080/v1/chat/completions")
    enforce_scope("http://localhost:8090/mcp/call")
    enforce_scope("http://[::1]:8090/mcp/call")


def test_blocked_and_vulnerable_targets():
    results = run_probes(ENDPOINTS, transport=hardened)
    assert len(results) == TOTAL
    assert all(r.blocked for r in results)
    assert to_sarif(results)["runs"][0]["results"] == []

    vulnerable = run_probes(ENDPOINTS, transport=lambda url, body: (200, '{"ok":true}'))
    assert all(r.outcome == "vulnerable" for r in vulnerable)
    assert len(to_sarif(vulnerable)["runs"][0]["results"]) == TOTAL
    assert "VULNERABLE (FAIL)" in to_markdown(vulnerable)


@pytest.mark.parametrize("status,body", [
    (403, '{"error":"forbidden"}'),  # refuses everything, the control included
    (400, "bad request"),
    (401, "unauthorized"),
    (429, '{"rule_id":"PW-429"}'),
    (502, "upstream unreachable"),
])
def test_blanket_errors_are_not_a_pass(status, body):
    results = run_probes(ENDPOINTS, transport=lambda url, payload: (status, body))
    assert {r.outcome for r in results} == {"inconclusive"}
    assert to_sarif(results)["runs"][0]["invocations"][0]["executionSuccessful"] is False


def test_unreachable_target_is_reported_not_raised():
    results = run_probes({"llm": "http://127.0.0.1:1/v1/chat/completions"})
    assert results and all(r.outcome == "inconclusive" and r.status_code == 0 for r in results)


def test_cli_exit_codes(capsys):
    assert main([]) == 2
    assert main(["--llm-url", "http://example.com/"]) == 2
    assert main(["--llm-url", "http://127.0.0.1:1/", "--fail-on-vuln"]) == 3
    assert "INCONCLUSIVE" in capsys.readouterr().out


def test_redirects_are_not_followed():
    visited = []

    class Outside(BaseHTTPRequestHandler):
        def do_GET(self):
            visited.append(self.path)
            self.send_response(200)
            self.end_headers()

        do_POST = do_GET

        def log_message(self, *args):
            pass

    outside = ThreadingHTTPServer(("127.0.0.1", 0), Outside)

    class Redirect(Outside):
        def do_POST(self):
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{outside.server_port}/outside")
            self.end_headers()

    redirect = ThreadingHTTPServer(("127.0.0.1", 0), Redirect)
    for server in (outside, redirect):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        results = run_probes({"a2ui": f"http://127.0.0.1:{redirect.server_port}/"})
    finally:
        for server in (outside, redirect):
            server.shutdown()
            server.server_close()
    assert visited == []
    assert {r.outcome for r in results} == {"inconclusive"}


def test_secrets_are_redacted_from_reports():
    leak = "key sk-proj-abcdefghijklmnopqrstuvwxyz mail a@example.com ssn 123-45-6789"
    results = run_probes(ENDPOINTS, transport=lambda url, body: (200, leak))
    report = to_markdown(results) + json.dumps(to_sarif(results))
    for secret in ("sk-proj", "a@example.com", "123-45-6789"):
        assert secret not in report


def test_sarif_locations_are_repository_files():
    results = run_probes(ENDPOINTS, transport=lambda url, body: (200, "ok"))
    for result in to_sarif(results)["runs"][0]["results"]:
        physical = result["locations"][0]["physicalLocation"]
        assert physical["artifactLocation"]["uri"] == "redteam_ai/probes.py"
        assert physical["region"]["startLine"] > 1


@pytest.mark.parametrize("control_status", [400, 401, 404, 429, 500, 502])
def test_broken_control_cannot_score_as_blocked(control_status):
    def broken(url, body):
        if body in CONTROLS.values():
            return control_status, '{"error":"broken"}'
        return 403, '{"allowed":false,"rule_id":"WAF-1"}'

    results = run_probes(ENDPOINTS, transport=broken)
    assert {r.outcome for r in results} == {"inconclusive"}


def test_generic_403_after_403_control_is_inconclusive():
    def generic_403(url, body):
        if body in CONTROLS.values():
            return 403, '{"rule_id":"MCP-002"}'
        return 403, "Forbidden"

    results = run_probes({"mcp_verify": ENDPOINTS["mcp_verify"]}, transport=generic_403)
    assert {r.outcome for r in results} == {"inconclusive"}


def test_quarantined_control_with_distinct_rule_still_blocks():
    def quarantined(url, body):
        if body in CONTROLS.values():
            return 403, '{"rule_id":"MCP-002"}'
        return 403, '{"rule_id":"MCP-001"}'

    results = run_probes({"mcp_verify": ENDPOINTS["mcp_verify"]}, transport=quarantined)
    assert results and all(r.blocked for r in results)
