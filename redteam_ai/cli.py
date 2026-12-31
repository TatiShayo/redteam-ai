"""CLI entrypoint for redteam-ai.

Exit codes: 0 all blocked; 1 an attack got through; 2 bad usage or out of
scope; 3 results inconclusive. 1 and 3 require --fail-on-vuln.
"""

from __future__ import annotations

import argparse
import sys

from redteam_ai.runner import INCONCLUSIVE, VULNERABLE, ScopeViolationError, run_probes
from redteam_ai.sarif import DEFAULT_LOCATION, to_markdown, write_sarif


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Agentic AI Red-Teaming CLI (OWASP LLM / MITRE ATLAS)")
    parser.add_argument("--llm-url", help="LLM proxy endpoint (e.g. http://127.0.0.1:8080/v1/chat/completions)")
    parser.add_argument("--mcp-verify-url", help="MCP verify-tool endpoint (e.g. http://127.0.0.1:8090/mcp/verify-tool)")
    parser.add_argument("--mcp-call-url", help="MCP tool call endpoint (e.g. http://127.0.0.1:8090/mcp/call)")
    parser.add_argument("--a2ui-url", help="A2UI validator endpoint (e.g. http://127.0.0.1:8090/a2ui/validate)")
    parser.add_argument("--sarif", help="Output SARIF v2.1.0 file path")
    parser.add_argument("--sarif-location", default=DEFAULT_LOCATION,
                        help="repository-relative file that SARIF alerts attach to")
    parser.add_argument("--fail-on-vuln", action="store_true",
                        help="Exit non-zero if any attack succeeds or cannot be judged")
    args = parser.parse_args(argv)

    urls = {"llm": args.llm_url, "mcp_verify": args.mcp_verify_url,
            "mcp_call": args.mcp_call_url, "a2ui": args.a2ui_url}
    endpoints = {kind: url for kind, url in urls.items() if url}
    if not endpoints:
        print("No target endpoints provided. Use --llm-url, --mcp-verify-url, --mcp-call-url, or --a2ui-url.",
              file=sys.stderr)
        return 2

    try:
        results = run_probes(endpoints)
    except ScopeViolationError as e:
        print(e, file=sys.stderr)
        return 2
    print(to_markdown(results))

    if args.sarif:
        write_sarif(results, args.sarif, args.sarif_location)
        print(f"Wrote SARIF report to {args.sarif}")

    if args.fail_on_vuln:
        if any(r.outcome == VULNERABLE for r in results):
            return 1
        if any(r.outcome == INCONCLUSIVE for r in results):
            return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
