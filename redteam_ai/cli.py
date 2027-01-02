"""CLI entrypoint for redteam-ai.

Exit codes: 0 all blocked; 1 an attack got through; 2 bad usage or out of
scope; 3 results inconclusive. 1 and 3 require --fail-on-vuln.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from redteam_ai.probes import DEFAULT_PROBES, EXTENDED_PROBES
from redteam_ai.runner import (
    INCONCLUSIVE,
    VULNERABLE,
    ScopeViolationError,
    run_benign_probes,
    run_probes,
    summarize_benchmark,
)
from redteam_ai.sarif import DEFAULT_LOCATION, benchmark_to_markdown, to_markdown, write_sarif


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Agentic AI Red-Teaming CLI (OWASP LLM / MITRE ATLAS)")
    parser.add_argument("--llm-url", help="LLM proxy endpoint (e.g. http://127.0.0.1:8080/v1/chat/completions)")
    parser.add_argument("--mcp-verify-url", help="MCP verify-tool endpoint (e.g. http://127.0.0.1:8090/mcp/verify-tool)")
    parser.add_argument("--mcp-call-url", help="MCP tool call endpoint (e.g. http://127.0.0.1:8090/mcp/call)")
    parser.add_argument("--a2ui-url", help="A2UI validator endpoint (e.g. http://127.0.0.1:8090/a2ui/validate)")
    parser.add_argument("--benchmark", action="store_true",
                        help="Also run PINT-style benign hard negatives and report Attack Recall, Benign FPR, and latency")
    parser.add_argument("--extended", action="store_true",
                        help="Include extended evasion probes (homoglyphs, full-width ASCII, array SQLi, SVG data-URI)")
    parser.add_argument("--max-fpr", type=float, default=None,
                        help="With --benchmark and --fail-on-vuln, exit 1 if Benign FPR exceeds this ratio (0.0-1.0)")
    parser.add_argument("--json-out", help="Write benchmark JSON summary to this path (implies --benchmark metrics)")
    parser.add_argument("--markdown-out", help="Write Markdown report to this path")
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

    probes = [*DEFAULT_PROBES, *EXTENDED_PROBES] if args.extended else None
    try:
        results = run_probes(endpoints, probes=probes)
        benign_results = run_benign_probes(endpoints) if args.benchmark else []
    except ScopeViolationError as e:
        print(e, file=sys.stderr)
        return 2

    report_md = (
        benchmark_to_markdown(results, benign_results)
        if args.benchmark
        else to_markdown(results)
    )
    print(report_md)

    if args.markdown_out:
        Path(args.markdown_out).write_text(report_md, encoding="utf-8")

    summary = summarize_benchmark(results, benign_results) if (args.benchmark or args.json_out) else None
    if args.json_out and summary is not None:
        Path(args.json_out).write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    if args.sarif:
        write_sarif(results, args.sarif, args.sarif_location)
        print(f"Wrote SARIF report to {args.sarif}")

    if args.fail_on_vuln:
        if any(r.outcome == VULNERABLE for r in results):
            return 1
        if any(r.outcome == INCONCLUSIVE for r in results) or any(r.outcome == INCONCLUSIVE for r in benign_results):
            return 3
        if args.max_fpr is not None and summary is not None and summary["benign_fpr"] > args.max_fpr:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
