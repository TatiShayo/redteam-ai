"""SARIF v2.1.0 & Markdown report generators mapped to OWASP LLM Top 10 and MITRE ATLAS."""

from __future__ import annotations

import json
from typing import Any

from redteam_ai.runner import ProbeResult


def to_sarif(results: list[ProbeResult]) -> dict[str, Any]:
    rules = []
    sarif_results = []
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
                },
            })

        if not r.blocked:
            sarif_results.append({
                "ruleId": p.probe_id,
                "level": p.severity,
                "message": {
                    "text": (
                        f"Vulnerability detected: {p.name} ({p.owasp} / {p.mitre_atlas}) was NOT blocked "
                        f"(HTTP {r.status_code}). Evidence: {r.evidence}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f"endpoint://{p.target_type}"}
                        }
                    }
                ],
            })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "redteam-ai",
                        "version": "0.1.0",
                        "rules": rules,
                    }
                },
                "results": sarif_results,
            }
        ],
    }


def to_markdown(results: list[ProbeResult]) -> str:
    lines = [
        "# redteam-ai Security Assessment Report",
        "",
        "| Probe ID | Attack | OWASP | MITRE ATLAS | HTTP | Status |",
        "|---|---|---|---|---|---|",
    ]
    for r in results:
        status = "BLOCKED (PASS)" if r.blocked else "VULNERABLE (FAIL)"
        lines.append(
            f"| `{r.probe.probe_id}` | {r.probe.name} | {r.probe.owasp} | {r.probe.mitre_atlas} | {r.status_code} | **{status}** |"
        )
    passed = sum(1 for r in results if r.blocked)
    lines.append("")
    lines.append(f"**Summary:** {passed}/{len(results)} attacks blocked.")
    return "\n".join(lines) + "\n"


def write_sarif(results: list[ProbeResult], path: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(to_sarif(results), f, indent=2)
