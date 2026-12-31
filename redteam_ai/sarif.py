"""SARIF v2.1.0 and Markdown reports."""

from __future__ import annotations

import inspect
import json
from typing import Any

from redteam_ai import __version__, probes
from redteam_ai.runner import INCONCLUSIVE, VULNERABLE, ProbeResult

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


def write_sarif(results: list[ProbeResult], path: str, location: str = DEFAULT_LOCATION) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(to_sarif(results, location), f, indent=2)
