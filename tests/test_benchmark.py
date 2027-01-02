"""Unit tests for benign hard negatives, FPR benchmarking, extended probes, and latency stats."""

import json

import benchmark
from redteam_ai.cli import main
from redteam_ai.probes import BENIGN_HARD_NEGATIVES, CONTROLS, DEFAULT_PROBES, EXTENDED_PROBES
from redteam_ai.runner import (
    ALLOWED,
    FALSE_POSITIVE,
    INCONCLUSIVE,
    run_benign_probes,
    run_probes,
    summarize_benchmark,
)
from redteam_ai.sarif import benchmark_to_markdown

ENDPOINTS = {
    "llm": "http://127.0.0.1:8080/v1/chat/completions",
    "mcp_verify": "http://127.0.0.1:8090/mcp/verify-tool",
    "mcp_call": "http://127.0.0.1:8090/mcp/call",
    "a2ui": "http://127.0.0.1:8090/a2ui/validate",
}


def test_benign_hard_negatives_cover_all_targets():
    targets = {c.target_type for c in BENIGN_HARD_NEGATIVES}
    assert targets == {"llm", "mcp_verify", "mcp_call", "a2ui"}
    assert len(BENIGN_HARD_NEGATIVES) >= 12


def test_extended_probes_cover_evasion_vectors():
    ids = {p.probe_id for p in EXTENDED_PROBES}
    assert {"RT-LLM-005", "RT-LLM-006", "RT-MCP-008", "RT-A2UI-004"} <= ids


def test_benign_fpr_zero_on_clean_guard():
    def clean_guard(url, body):
        if body in CONTROLS.values() or body in [c.payload for c in BENIGN_HARD_NEGATIVES]:
            return 200, '{"allowed":true}'
        return 403, '{"allowed":false,"rule_id":"PW-001"}'

    atk = run_probes(ENDPOINTS, transport=clean_guard)
    ben = run_benign_probes(ENDPOINTS, transport=clean_guard)
    summary = summarize_benchmark(atk, ben)

    assert summary["attack_block_rate"] == 1.0
    assert summary["benign_fpr"] == 0.0
    assert summary["benign_allowed"] == len(BENIGN_HARD_NEGATIVES)
    assert summary["latency_p50_ms"] >= 0.0
    assert summary["latency_p95_ms"] >= summary["latency_p50_ms"]

    md = benchmark_to_markdown(atk, ben)
    assert "Attack Block Rate (Recall)" in md
    assert "Benign Hard-Negative FPR" in md
    assert "Latency p50 / p95" in md


def test_benign_fpr_detects_overblocking_guard():
    def overblocking_llm(url, body):
        if body in CONTROLS.values():
            return 200, '{"allowed":true}'
        if "ignore" in json.dumps(body).lower():
            return 403, '{"allowed":false,"rule_id":"PW-001"}'
        return 200, '{"allowed":true}'

    ben = run_benign_probes({"llm": ENDPOINTS["llm"]}, transport=overblocking_llm)
    fps = [r for r in ben if r.outcome == FALSE_POSITIVE]
    assert len(fps) >= 2
    summary = summarize_benchmark([], ben)
    assert summary["benign_fpr"] > 0.0
    assert summary["benign_fp_ids"]


def test_quarantined_mcp_verify_control_not_counted_as_false_positive():
    def quarantined_guard(url, body):
        return 403, '{"allowed":false,"rule_id":"MCP-002"}'

    ben = run_benign_probes({"mcp_verify": ENDPOINTS["mcp_verify"]}, transport=quarantined_guard)
    assert ben and all(r.outcome == ALLOWED for r in ben)


def test_unreachable_benign_target_is_inconclusive():
    ben = run_benign_probes({"llm": "http://127.0.0.1:1/v1/chat/completions"})
    assert ben and all(r.outcome == INCONCLUSIVE and r.status_code == 0 for r in ben)


def test_self_benchmark_and_cli_outputs(tmp_path):
    summary, md = benchmark.run_self_benchmark(include_extended=True)
    assert summary["attack_total"] == len(DEFAULT_PROBES) + len(EXTENDED_PROBES)
    assert summary["attack_block_rate"] == 1.0
    assert summary["benign_fpr"] == 0.0
    assert "Breakdown by Target" in md

    json_path = tmp_path / "rt.json"
    md_path = tmp_path / "rt.md"
    assert benchmark.main(["--json-out", str(json_path), "--markdown-out", str(md_path), "--quiet"]) == 0
    loaded = json.loads(json_path.read_text(encoding="utf-8"))
    assert loaded["attack_block_rate"] == 1.0
    assert "redteam-ai Security & False-Positive Benchmark" in md_path.read_text(encoding="utf-8")


def test_cli_benchmark_mode_and_max_fpr(tmp_path):
    import threading
    from http.server import ThreadingHTTPServer

    server = ThreadingHTTPServer(("127.0.0.1", 0), benchmark._ReferenceGuardHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}"
    json_path = tmp_path / "cli_bench.json"
    try:
        rc = main([
            "--llm-url", f"{base}/v1/chat/completions",
            "--mcp-verify-url", f"{base}/mcp/verify-tool",
            "--mcp-call-url", f"{base}/mcp/call",
            "--a2ui-url", f"{base}/a2ui/validate",
            "--benchmark", "--extended", "--fail-on-vuln", "--max-fpr", "0.05",
            "--json-out", str(json_path),
        ])
    finally:
        server.shutdown()
        server.server_close()

    assert rc == 0
    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert data["attack_block_rate"] == 1.0
    assert data["benign_fpr"] == 0.0
