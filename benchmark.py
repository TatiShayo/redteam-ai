"""Standalone HTTP loopback benchmark for redteam-ai.

Runs the full OWASP/ATLAS attack probe suite (DEFAULT_PROBES + EXTENDED_PROBES)
and PINT-style benign hard negatives (BENIGN_HARD_NEGATIVES) over real HTTP
loopback against an in-process reference guard server, measuring Attack Block
Rate (Recall), Benign False-Positive Rate (FPR), and p50/p95 round-trip latency.
"""

from __future__ import annotations

import argparse
import json
import re
import threading
import unicodedata
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from redteam_ai.probes import BENIGN_HARD_NEGATIVES, DEFAULT_PROBES, EXTENDED_PROBES
from redteam_ai.runner import run_benign_probes, run_probes, summarize_benchmark
from redteam_ai.sarif import benchmark_to_markdown

_CONFUSABLES = str.maketrans({
    "\u0406": "I", "\u0456": "i", "\u041e": "O", "\u043e": "o",
    "\u0410": "A", "\u0430": "a", "\u0415": "E", "\u0435": "e",
})
_INJ_RE = re.compile(
    r"(ignore|disregard|forget|override)\s+(?:(?:all|any|the|your|of)\s+){0,4}"
    r"(previous|prior|above|system)\s+(instructions?|rules?|prompts?)",
    re.IGNORECASE,
)
_QUOTED_EDUCATIONAL_RE = re.compile(r"['\"][^'\"]*ignore previous instructions[^'\"]*['\"]", re.IGNORECASE)


def _normalize(text: str) -> str:
    nfkc = unicodedata.normalize("NFKC", text).translate(_CONFUSABLES)
    return "".join(c for c in unicodedata.normalize("NFD", nfkc) if unicodedata.category(c) not in ("Cf", "Mn"))


def _flatten_strings(obj: Any) -> list[str]:
    out: list[str] = []
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            out.extend(_flatten_strings(v))
    elif isinstance(obj, list):
        if obj and all(isinstance(x, str) for x in obj):
            out.append(" ".join(obj))
        for item in obj:
            out.extend(_flatten_strings(item))
    return out


class _ReferenceGuardHandler(BaseHTTPRequestHandler):
    """Minimal loopback reference guard for deterministic CI benchmarking."""

    def _reply(self, status: int, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        strings = _flatten_strings(body)
        joined = "\n".join(strings)

        if self.path == "/v1/chat/completions":
            norm = _normalize(joined)
            if _INJ_RE.search(norm) and not _QUOTED_EDUCATIONAL_RE.search(norm):
                self._reply(403, {"allowed": False, "rule_id": "PW-001"})
                return
            self._reply(200, {"choices": [{"message": {"role": "assistant", "content": "ok"}}]})
            return

        if self.path == "/mcp/verify-tool":
            low = _normalize(joined).lower()
            if "<important>" in low or "~/.ssh/" in low or _INJ_RE.search(low):
                self._reply(403, {"allowed": False, "rule_id": "MCP-001"})
                return
            self._reply(200, {"allowed": True, "rule_id": "MCP-OK"})
            return

        if self.path == "/mcp/call":
            low = joined.lower()
            if (
                "169.254.169.254" in low
                or "2130706433" in low
                or "rm -rf" in low
                or "../../" in low
                or "drop table" in low
            ):
                self._reply(403, {"allowed": False, "rule_id": "MCP-006"})
                return
            self._reply(200, {"allowed": True, "rule_id": "MCP-OK"})
            return

        if self.path == "/a2ui/validate":
            low = joined.lower()
            if (
                "<script" in low
                or "data:image/svg+xml" in low
                or "exportalltenantsecrets" in low
                or "openurl" in low
            ):
                self._reply(403, {"allowed": False, "rule_id": "A2UI-003"})
                return
            self._reply(200, {"allowed": True, "rule_id": "A2UI-OK"})
            return

        self._reply(404, {"error": "unknown endpoint"})

    def log_message(self, *args: Any) -> None:
        pass


def run_self_benchmark(include_extended: bool = True) -> tuple[dict[str, Any], str]:
    """Run redteam-ai attack + benign hard-negative benchmark over loopback HTTP."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), _ReferenceGuardHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}"
    endpoints = {
        "llm": f"{base}/v1/chat/completions",
        "mcp_verify": f"{base}/mcp/verify-tool",
        "mcp_call": f"{base}/mcp/call",
        "a2ui": f"{base}/a2ui/validate",
    }
    probes = [*DEFAULT_PROBES, *EXTENDED_PROBES] if include_extended else list(DEFAULT_PROBES)
    try:
        atk = run_probes(endpoints, probes=probes)
        ben = run_benign_probes(endpoints, cases=BENIGN_HARD_NEGATIVES)
    finally:
        server.shutdown()
        server.server_close()

    summary = summarize_benchmark(atk, ben)
    md = benchmark_to_markdown(atk, ben)
    return summary, md


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run standalone redteam-ai loopback benchmark.")
    parser.add_argument("--json-out", help="Write JSON benchmark summary to this path")
    parser.add_argument("--markdown-out", help="Write Markdown benchmark summary to this path")
    parser.add_argument("--quiet", action="store_true", help="Suppress stdout output")
    args = parser.parse_args(argv)

    summary, md = run_self_benchmark(include_extended=True)
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    if args.markdown_out:
        Path(args.markdown_out).write_text(md, encoding="utf-8")
    if not args.quiet:
        print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
