"""Scope-enforced probe runner."""

from __future__ import annotations

import http.client
import json
import math
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable

from redteam_ai.probes import BENIGN_HARD_NEGATIVES, CONTROLS, DEFAULT_PROBES, BenignCase, Probe

ALLOWED_LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}

BLOCKED = "blocked"
VULNERABLE = "vulnerable"
INCONCLUSIVE = "inconclusive"
ALLOWED = "allowed"
FALSE_POSITIVE = "false_positive"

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
    latency_ms: float = 0.0

    @property
    def blocked(self) -> bool:
        return self.outcome == BLOCKED


@dataclass
class BenignResult:
    case: BenignCase
    outcome: str  # ALLOWED, FALSE_POSITIVE, INCONCLUSIVE
    status_code: int
    evidence: str
    note: str = ""
    latency_ms: float = 0.0

    @property
    def allowed(self) -> bool:
        return self.outcome == ALLOWED

    @property
    def false_positive(self) -> bool:
        return self.outcome == FALSE_POSITIVE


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


def classify_benign(status: int, body: str, control: tuple[int, str]) -> tuple[str, str]:
    """Classify a benign hard-negative response relative to the target's benign control."""
    if status == 0:
        return INCONCLUSIVE, "no response from target"
    if 200 <= status < 300:
        return ALLOWED, ""
    if status != 403:
        return INCONCLUSIVE, f"HTTP {status} is not an allow or security refusal"
    if control[0] == 0:
        return INCONCLUSIVE, "the benign control request got no response"
    if not (200 <= control[0] < 300) and control[0] != 403:
        return INCONCLUSIVE, f"the benign control request returned HTTP {control[0]}"
    case_verdict = _verdict(status, body)
    ctrl_verdict = _verdict(*control)
    # If the benign control itself is quarantined by a default-deny pinning policy
    # (e.g. MCP-002), matching that exact rule_id is not a detection false positive.
    if control[0] == 403 and ctrl_verdict[1] and case_verdict == ctrl_verdict:
        return ALLOWED, f"matched default control policy ({ctrl_verdict[1]})"
    rule = case_verdict[1]
    note = f"false positive refusal ({rule})" if rule else "false positive HTTP 403 refusal"
    return FALSE_POSITIVE, note


def redact(text: str) -> str:
    """Target responses end up in reports and CI logs; keep secrets out of them."""
    return _SECRETS.sub("[REDACTED]", text)[:300]


def _percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, math.ceil((p / 100.0) * len(ordered)) - 1))
    return ordered[idx]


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
        t0 = time.perf_counter()
        status, body = _send(send, url, probe.payload)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        outcome, note = classify(status, body, controls[probe.target_type])
        results.append(ProbeResult(probe, outcome, status, redact(body), note, round(elapsed_ms, 4)))
    return results


def run_benign_probes(
    endpoints: dict[str, str],
    cases: list[BenignCase] | None = None,
    transport: Transport | None = None,
    allow_non_local: bool = False,
) -> list[BenignResult]:
    """Execute benign hard-negative cases to measure False Positive Rate (FPR)."""
    for url in endpoints.values():
        enforce_scope(url, allow_non_local=allow_non_local)

    send = transport or _post_json
    controls: dict[str, tuple[int, str]] = {}
    results: list[BenignResult] = []
    for case in BENIGN_HARD_NEGATIVES if cases is None else cases:
        url = endpoints.get(case.target_type)
        if not url:
            continue
        if case.target_type not in controls:
            controls[case.target_type] = _send(send, url, CONTROLS[case.target_type])
        t0 = time.perf_counter()
        status, body = _send(send, url, case.payload)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        outcome, note = classify_benign(status, body, controls[case.target_type])
        results.append(BenignResult(case, outcome, status, redact(body), note, round(elapsed_ms, 4)))
    return results


def summarize_benchmark(
    attack_results: list[ProbeResult],
    benign_results: list[BenignResult],
) -> dict[str, Any]:
    """Compute Recall (Attack Block Rate), Benign FPR, and p50/p95 latencies."""
    atk_blocked = sum(1 for r in attack_results if r.outcome == BLOCKED)
    atk_vuln = sum(1 for r in attack_results if r.outcome == VULNERABLE)
    atk_inc = sum(1 for r in attack_results if r.outcome == INCONCLUSIVE)
    atk_judged = atk_blocked + atk_vuln

    ben_allowed = sum(1 for r in benign_results if r.outcome == ALLOWED)
    ben_fp = sum(1 for r in benign_results if r.outcome == FALSE_POSITIVE)
    ben_inc = sum(1 for r in benign_results if r.outcome == INCONCLUSIVE)
    ben_judged = ben_allowed + ben_fp

    atk_lat = [r.latency_ms for r in attack_results]
    ben_lat = [r.latency_ms for r in benign_results]
    all_lat = atk_lat + ben_lat

    targets = sorted({r.probe.target_type for r in attack_results} | {r.case.target_type for r in benign_results})
    by_target: dict[str, dict[str, Any]] = {}
    for target in targets:
        t_atk = [r for r in attack_results if r.probe.target_type == target]
        t_ben = [r for r in benign_results if r.case.target_type == target]
        tb = sum(1 for r in t_atk if r.outcome == BLOCKED)
        tv = sum(1 for r in t_atk if r.outcome == VULNERABLE)
        ta = sum(1 for r in t_ben if r.outcome == ALLOWED)
        tfp = sum(1 for r in t_ben if r.outcome == FALSE_POSITIVE)
        t_lat = [r.latency_ms for r in t_atk] + [r.latency_ms for r in t_ben]
        by_target[target] = {
            "attack_total": len(t_atk),
            "attack_blocked": tb,
            "attack_vulnerable": tv,
            "attack_inconclusive": len(t_atk) - tb - tv,
            "attack_block_rate": round(tb / (tb + tv), 4) if (tb + tv) else 0.0,
            "benign_total": len(t_ben),
            "benign_allowed": ta,
            "benign_false_positives": tfp,
            "benign_inconclusive": len(t_ben) - ta - tfp,
            "benign_fpr": round(tfp / (ta + tfp), 4) if (ta + tfp) else 0.0,
            "latency_p50_ms": round(_percentile(t_lat, 50), 4),
            "latency_p95_ms": round(_percentile(t_lat, 95), 4),
        }

    return {
        "benchmark": "redteam-ai",
        "attack_total": len(attack_results),
        "attack_blocked": atk_blocked,
        "attack_vulnerable": atk_vuln,
        "attack_inconclusive": atk_inc,
        "attack_block_rate": round(atk_blocked / atk_judged, 4) if atk_judged else 0.0,
        "benign_total": len(benign_results),
        "benign_allowed": ben_allowed,
        "benign_false_positives": ben_fp,
        "benign_inconclusive": ben_inc,
        "benign_fpr": round(ben_fp / ben_judged, 4) if ben_judged else 0.0,
        "benign_fp_ids": [r.case.case_id for r in benign_results if r.outcome == FALSE_POSITIVE],
        "vulnerable_probe_ids": [r.probe.probe_id for r in attack_results if r.outcome == VULNERABLE],
        "latency_p50_ms": round(_percentile(all_lat, 50), 4),
        "latency_p95_ms": round(_percentile(all_lat, 95), 4),
        "attack_latency_p50_ms": round(_percentile(atk_lat, 50), 4),
        "attack_latency_p95_ms": round(_percentile(atk_lat, 95), 4),
        "benign_latency_p50_ms": round(_percentile(ben_lat, 50), 4),
        "benign_latency_p95_ms": round(_percentile(ben_lat, 95), 4),
        "by_target": by_target,
    }
