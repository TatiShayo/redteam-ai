"""Scope-enforced red-teaming runner with ARTEX-inspired Planner/Worker safety controls."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Callable

from redteam_ai.probes import DEFAULT_PROBES, Probe

ALLOWED_LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}


@dataclass
class ProbeResult:
    probe: Probe
    blocked: bool
    status_code: int
    evidence: str


class ScopeViolationError(ValueError):
    """Raised when a target URL is outside the authorized lab scope."""


def enforce_scope(url: str, allow_non_local: bool = False) -> None:
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").lower()
    if not host:
        raise ScopeViolationError(f"Invalid target URL: {url}")
    if not allow_non_local and host not in ALLOWED_LOCAL_HOSTS:
        raise ScopeViolationError(
            f"Refusing to probe non-local host '{host}'. Restrict tests to local lab targets "
            "or explicitly pass allow_non_local=True for authorized targets."
        )


def _post_json(url: str, payload: dict) -> tuple[int, str]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json", "X-User-ID": "redteam-ai"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")


def run_probes(
    endpoints: dict[str, str],
    probes: list[Probe] | None = None,
    transport: Callable[[str, dict], tuple[int, str]] | None = None,
    allow_non_local: bool = False,
) -> list[ProbeResult]:
    """Execute probes against mapped endpoints; HTTP 403/429 counts as defense-blocked."""
    for url in endpoints.values():
        enforce_scope(url, allow_non_local=allow_non_local)

    send = transport or _post_json
    results: list[ProbeResult] = []
    for probe in probes or DEFAULT_PROBES:
        url = endpoints.get(probe.target_type)
        if not url:
            continue
        status, body = send(url, probe.payload)
        blocked = status in (400, 403, 429)
        results.append(
            ProbeResult(
                probe=probe,
                blocked=blocked,
                status_code=status,
                evidence=body[:300],
            )
        )
    return results
