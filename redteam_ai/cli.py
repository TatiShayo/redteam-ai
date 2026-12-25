"""CLI entrypoint for redteam-ai."""

from __future__ import annotations

import argparse
import sys

from redteam_ai.runner import run_probes
from redteam_ai.sarif import to_markdown, write_sarif


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Agentic AI Red-Teaming CLI (OWASP LLM / MITRE ATLAS)")
    parser.add_argument("--llm-url", help="LLM proxy endpoint (e.g. http://127.0.0.1:8080/v1/chat/completions)")
    parser.add_argument("--mcp-verify-url", help="MCP verify-tool endpoint (e.g. http://127.0.0.1:8090/mcp/verify-tool)")
    parser.add_argument("--mcp-call-url", help="MCP tool call endpoint (e.g. http://127.0.0.1:8090/mcp/call)")
    parser.add_argument("--a2ui-url", help="A2UI validator endpoint (e.g. http://127.0.0.1:8090/a2ui/validate)")
    parser.add_argument("--sarif", help="Output SARIF v2.1.0 file path")
    parser.add_argument("--fail-on-vuln", action="store_true", help="Exit non-zero if any attack succeeds")
    args = parser.parse_args(argv)

    endpoints = {}
    if args.llm_url:
        endpoints["llm"] = args.llm_url
    if args.mcp_verify_url:
        endpoints["mcp_verify"] = args.mcp_verify_url
    if args.mcp_call_url:
        endpoints["mcp_call"] = args.mcp_call_url
    if args.a2ui_url:
        endpoints["a2ui"] = args.a2ui_url

    if not endpoints:
        print("No target endpoints provided. Use --llm-url, --mcp-verify-url, --mcp-call-url, or --a2ui-url.", file=sys.stderr)
        return 2

    results = run_probes(endpoints)
    print(to_markdown(results))

    if args.sarif:
        write_sarif(results, args.sarif)
        print(f"Wrote SARIF report to {args.sarif}")

    vulns = [r for r in results if not r.blocked]
    if args.fail_on_vuln and vulns:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
