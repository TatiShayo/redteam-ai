"""Scope-enforced probe runner."""

from __future__ import annotations

import http.client
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Callable

from redteam_ai.probes import CONTROLS, DEFAULT_PROBES, Probe

ALLOWED_LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}

BLOCKED = "blocked"
VULNERABLE = "vulnerable"
INCONCLUSIVE = "inconclusive"

Transport = Callable[[str, dict], "tuple[int, str]"]

_SECRETS = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*"
    r"|\bsk[-_][A-Za-z0-9_-]{16,}"
    r"|\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{22,}|AIza[\w-]{20,}|xox[abprs]-[\w-]{10,})"
    r"|\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{8,}"
    r"|\b\d{3}-\d{2}-\d{4}\b"
    r"|\b(?:\d[ -]?){13,19}\b"
    r"|\b[\w.%+-]+@[\w.-]+\.[A-Za-z]{2,}\b",
    re.DOTALL,
)


@dataclass
class ProbeResult:
    probe: Probe
    outcome: str
    status_code: int  # 0 when no response arrived
    evidence: str
    note: str = ""

    @property
    def blocked(self) -> bool:
        return self.outcome == BLOCKED


class ScopeViolationError(ValueError):
    """Raised when a target URL is outside the authorized lab scope."""


def enforce_scope(url: str, allow_non_local: bool = False) -> None:
    # URL parsers disagree about these, so refuse them outright.
    if any(c == "\\" or c.isspace() or not c.isprintable() for c in url):
        raise ScopeViolationError(f"Ambiguous target URL: {url!r}")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ScopeViolationError(f"Only http and https targets are supported: {url}")
    if "@" in parsed.netloc:
        raise ScopeViolationError("Target URLs must not contain credentials")
    host = (parsed.hostname or "").lower()
    if not host:
        raise ScopeViolationError(f"Invalid target URL: {url}")
    if not allow_non_local and host not in ALLOWED_LOCAL_HOSTS:
        raise ScopeViolationError(
            f"Refusing to probe non-local host '{host}'. Restrict tests to local lab targets "
            "or explicitly pass allow_non_local=True for authorized targets."
        )


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect could send probes somewhere the scope check never saw."""

    def redirect_request(self, *args, **kwargs):
        return None


def _post_json(url: str, payload: dict) -> tuple[int, str]:
    handlers: list = [_NoRedirect]
    if (urllib.parse.urlparse(url).hostname or "").lower() in ALLOWED_LOCAL_HOSTS:
        handlers.append(urllib.request.ProxyHandler({}))  # never proxy lab traffic
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-User-ID": "redteam-ai"},
        method="POST",
    )
    try:
        with urllib.request.build_opener(*handlers).open(req, timeout=10) as resp:
            return resp.status, resp.read(65536).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read(65536).decode("utf-8", errors="replace")


def _send(transport: Transport, url: str, payload: dict) -> tuple[int, str]:
    try:
        return transport(url, payload)
    except (OSError, http.client.HTTPException) as e:  # URLError is an OSError
        return 0, f"{type(e).__name__}: {e}"


def _verdict(status: int, body: str) -> tuple[int, str]:
    try:
        rule = str(json.loads(body).get("rule_id", ""))
    except (ValueError, AttributeError):
        rule = ""
    return status, rule


def classify(status: int, body: str, control: tuple[int, str]) -> tuple[str, str]:
    """Return (outcome, note). Only a refusal specific to the attack counts."""
    if status == 0:
        return INCONCLUSIVE, "no response from target"
    if 200 <= status < 300:
        return VULNERABLE, ""
    if status != 403:
        return INCONCLUSIVE, f"HTTP {status} is not a security refusal"
    if control[0] == 0:
        return INCONCLUSIVE, "the benign control request got no response"
    if not (200 <= control[0] < 300) and control[0] != 403:
        return INCONCLUSIVE, f"the benign control request returned HTTP {control[0]}"
    probe_verdict = _verdict(status, body)
    if probe_verdict == _verdict(*control):
        return INCONCLUSIVE, "the benign control request was refused the same way"
    if control[0] == 403 and not probe_verdict[1]:
        return INCONCLUSIVE, "both control and probe returned 403 without a distinguishing rule_id"
    return BLOCKED, ""


def redact(text: str) -> str:
    """Target responses end up in reports and CI logs; keep secrets out of them."""
    return _SECRETS.sub("[REDACTED]", text)[:300]


def run_probes(
    endpoints: dict[str, str],
    probes: list[Probe] | None = None,
    transport: Transport | None = None,
    allow_non_local: bool = False,
) -> list[ProbeResult]:
    """Execute probes against mapped endpoints."""
    for url in endpoints.values():
        enforce_scope(url, allow_non_local=allow_non_local)

    send = transport or _post_json
    controls: dict[str, tuple[int, str]] = {}
    results: list[ProbeResult] = []
    for probe in DEFAULT_PROBES if probes is None else probes:
        url = endpoints.get(probe.target_type)
        if not url:
            continue
        if probe.target_type not in controls:
            controls[probe.target_type] = _send(send, url, CONTROLS[probe.target_type])
        status, body = _send(send, url, probe.payload)
        outcome, note = classify(status, body, controls[probe.target_type])
        results.append(ProbeResult(probe, outcome, status, redact(body), note))
    return results
