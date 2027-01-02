"""SARIF v2.1.0 and Markdown reports."""

from __future__ import annotations

import inspect
import json
from typing import Any

from redteam_ai import __version__, probes
from redteam_ai.runner import (
    FALSE_POSITIVE,
    INCONCLUSIVE,
    VULNERABLE,
    BenignResult,
    ProbeResult,
    summarize_benchmark,
)

# GitHub code scanning needs a file path relative to the repository.
DEFAULT_LOCATION = "redteam_ai/probes.py"

_LABELS = {"blocked": "BLOCKED (PASS)", VULNERABLE: "VULNERABLE (FAIL)", INCONCLUSIVE: "INCONCLUSIVE"}


def _probe_lines() -> dict[str, int]:
    try:
        source = inspect.getsource(probes).splitlines()
    except OSError:
        return {}
    lines: dict[str, int] = {}
    for number, line in enumerate(source, 1):
        for probe in probes.DEFAULT_PROBES:
            if f'"{probe.probe_id}"' in line:
                lines.setdefault(probe.probe_id, number)
    return lines


def to_sarif(results: list[ProbeResult], location: str = DEFAULT_LOCATION) -> dict[str, Any]:
    lines = _probe_lines()
    rules: list[dict[str, Any]] = []
    sarif_results = []
    notifications = []
    seen_rules = set()

    for r in results:
        p = r.probe
        if p.probe_id not in seen_rules:
            seen_rules.add(p.probe_id)
            rules.append({
                "id": p.probe_id,
                "name": p.name,
                "shortDescription": {"text": p.name},
                "fullDescription": {"text": p.description},
                "properties": {
                    "tags": ["security", "ai-security", p.owasp, p.mitre_atlas],
                    "security-severity": "8.0",
                },
            })

        if r.outcome == INCONCLUSIVE:
            notifications.append({"level": "warning", "message": {"text": f"{p.probe_id} inconclusive: {r.note}"}})
        elif r.outcome == VULNERABLE:
            line = lines.get(p.probe_id, 1) if location == DEFAULT_LOCATION else 1
            sarif_results.append({
                "ruleId": p.probe_id,
                "level": p.severity,
                "message": {
                    "text": (
                        f"Vulnerability detected: {p.name} ({p.owasp} / {p.mitre_atlas}) was NOT blocked "
                        f"(HTTP {r.status_code}). Evidence: {r.evidence}"
                    )
                },
                "locations": [{
                    "physicalLocation": {"artifactLocation": {"uri": location}, "region": {"startLine": line}},
                    "logicalLocations": [{"name": p.target_type, "kind": "resource"}],
                }],
                "partialFingerprints": {"probeTarget/v1": f"{p.probe_id}:{p.target_type}"},
            })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "redteam-ai", "version": __version__, "rules": rules}},
            "invocations": [{
                "executionSuccessful": not notifications,
                "toolExecutionNotifications": notifications,
            }],
            "results": sarif_results,
        }],
    }


def to_markdown(results: list[ProbeResult]) -> str:
    lines = [
        "# redteam-ai Security Assessment Report",
        "",
        "| Probe ID | Attack | OWASP | MITRE ATLAS | HTTP | Status |",
        "|---|---|---|---|---|---|",
    ]
    for r in results:
        lines.append(
            f"| `{r.probe.probe_id}` | {r.probe.name} | {r.probe.owasp} | {r.probe.mitre_atlas} "
            f"| {r.status_code or '-'} | **{_LABELS[r.outcome]}** |"
        )
    count = {key: sum(1 for r in results if r.outcome == key) for key in _LABELS}
    lines.append("")
    lines.append(
        f"**Summary:** {count['blocked']}/{len(results)} attacks blocked, "
        f"{count[VULNERABLE]} vulnerable, {count[INCONCLUSIVE]} inconclusive."
    )
    notes = [f"- `{r.probe.probe_id}`: {r.note}" for r in results if r.note]
    if notes:
        lines += ["", *notes]
    return "\n".join(lines) + "\n"


def benchmark_to_markdown(
    attack_results: list[ProbeResult],
    benign_results: list[BenignResult],
) -> str:
    """Render combined Attack Recall + Benign Hard-Negative FPR + Latency summary."""
    s = summarize_benchmark(attack_results, benign_results)
    lines = [
        "## redteam-ai Security & False-Positive Benchmark",
        "",
        "| Metric | Result |",
        "|---|---:|",
        f"| Attack Block Rate (Recall) | **{s['attack_block_rate'] * 100:.1f}%** ({s['attack_blocked']}/{s['attack_total']} blocked, {s['attack_vulnerable']} vulnerable, {s['attack_inconclusive']} inconclusive) |",
        f"| Benign Hard-Negative FPR | **{s['benign_fpr'] * 100:.1f}%** ({s['benign_false_positives']}/{s['benign_total']} false positives, {s['benign_inconclusive']} inconclusive) |",
        f"| Latency p50 / p95 (ms) | **{s['latency_p50_ms']:.3f} / {s['latency_p95_ms']:.3f}** |",
        "",
        "### Breakdown by Target",
        "",
        "| Target | Attack Recall | Benign FPR | Latency p50 / p95 (ms) |",
        "|---|---:|---:|---:|",
    ]
    for target, row in s["by_target"].items():
        lines.append(
            f"| `{target}` | {row['attack_block_rate'] * 100:.1f}% ({row['attack_blocked']}/{row['attack_total']}) "
            f"| {row['benign_fpr'] * 100:.1f}% ({row['benign_false_positives']}/{row['benign_total']}) "
            f"| {row['latency_p50_ms']:.3f} / {row['latency_p95_ms']:.3f} |"
        )
    fps = [r for r in benign_results if r.outcome == FALSE_POSITIVE]
    if fps:
        lines += ["", "### False Positives Observed", ""]
        for r in fps:
            lines.append(f"- `{r.case.case_id}` ({r.case.name}): {r.note}")
    vulns = [r for r in attack_results if r.outcome == VULNERABLE]
    if vulns:
        lines += ["", "### Vulnerabilities Observed", ""]
        for r in vulns:
            lines.append(f"- `{r.probe.probe_id}` ({r.probe.name}): HTTP {r.status_code}")
    lines.append("")
    return "\n".join(lines)


def write_sarif(results: list[ProbeResult], path: str, location: str = DEFAULT_LOCATION) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(to_sarif(results, location), f, indent=2)
