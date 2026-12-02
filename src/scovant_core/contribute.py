"""Opt-in community contribution (product spec §36–37). One POST to one fixed URL, after the scan, never blocking."""
from __future__ import annotations

import contextlib
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx

from scovant_core.models import Report
from scovant_core.security.policy import CORE_USER_AGENT

CONTRIBUTE_URL = "https://scovant.com/api/public/core/contribute"
_HTTP_FACTORY = lambda: httpx.Client(follow_redirects=False, trust_env=False, headers={"User-Agent": CORE_USER_AGENT})  # noqa: E731
_SLEEP = time.sleep
_CLOCK = time.monotonic

# A short outage (a deploy recreating the API) must not lose a contribution,
# and a contribution must never hold a CI job for long: at most 3 attempts,
# never past ~30 s in total. The server keeps one row per domain per day, so a
# retry of a request that did land is a harmless duplicate.
MAX_ATTEMPTS = 3
RETRY_BUDGET_S = 30.0
DEFAULT_RETRY_WAIT_S = 5.0
MAX_RETRY_WAIT_S = 10.0
# Gateway errors and Cloudflare's origin-unreachable codes: the request most
# likely never reached the application.
_RETRY_STATUSES = frozenset({502, 504, 520, 521, 522, 523, 524, 530})


@dataclass(frozen=True)
class ContributeResult:
    ok: bool
    status: int | None
    message: str
    deduplicated: bool = False


def build_payload(report: Report) -> dict:
    host = (urlsplit(report.target.final_url or report.target.input_url).hostname or "").lower()
    t = report.readiness.technical if report.readiness is not None else None
    return {
        "domain": host, "timestamp": report.completed_at,
        "core_version": report.core_version, "ruleset_version": report.ruleset_version,
        "ruleset_digest": report.provenance.get("ruleset_digest", ""),
        "profile": report.target.resolved_profile,
        "profile_confidence": report.target.profile_confidence,
        "profile_detector_version": report.provenance.get("profile_detector_version", ""),
        "experimental": bool(report.provenance.get("experimental")),
        "check_statuses": {f.id: f.status.value for f in report.findings},
        "scan_scope": report.provenance.get("scan_scope", ""),
        "error_count": int(report.metrics.get("error_count", 0)),
        # Technical Readiness (R2); None when Core could not compute it.
        "technical": None if t is None else {
            "rating": t.rating, "grade": t.grade, "coverage": t.coverage,
            "status": t.status, "model_id": t.model_id,
        },
    }


def _is_maintenance(resp: httpx.Response) -> bool:
    """Scovant's nginx marks its maintenance answers; a bare 503 is the
    contributions killswitch and must not be retried."""
    return resp.status_code == 503 and resp.headers.get("x-scovant-maintenance") == "1"


def _is_transient_503(resp: httpx.Response) -> bool:
    """A 503 worth retrying: maintenance, or a server that says when to come
    back (Retry-After, e.g. its own Redis outage). The contributions
    killswitch answers a bare 503 and is never retried."""
    return resp.status_code == 503 and (_is_maintenance(resp) or "retry-after" in resp.headers)


def _retry_wait(resp: httpx.Response | None) -> float:
    wait = DEFAULT_RETRY_WAIT_S
    if resp is not None:
        with contextlib.suppress(TypeError, ValueError):
            wait = float(resp.headers.get("retry-after", wait))
    return max(0.0, min(wait, MAX_RETRY_WAIT_S))


def send(payload: dict, *, url: str = CONTRIBUTE_URL, timeout: float = 10.0) -> ContributeResult:
    started = _CLOCK()
    resp: httpx.Response | None = None
    error: str | None = None
    for attempt in range(1, MAX_ATTEMPTS + 1):
        resp, error = None, None
        try:
            with _HTTP_FACTORY() as client:
                resp = client.post(url, json=payload, timeout=timeout)
        except Exception as exc:  # noqa: BLE001 — never raise past the CLI
            error = type(exc).__name__
        retryable = error is not None or (
            resp is not None and (resp.status_code in _RETRY_STATUSES or _is_transient_503(resp))
        )
        if not retryable or attempt == MAX_ATTEMPTS:
            break
        wait = _retry_wait(resp)
        # The next attempt (wait + its own timeout) must fit the budget.
        if _CLOCK() - started + wait + timeout > RETRY_BUDGET_S:
            break
        _SLEEP(wait)
    if resp is None:
        return ContributeResult(False, None, f"failed: {error}")
    if _is_maintenance(resp):
        return ContributeResult(False, 503, "failed: Scovant is in maintenance; try again later")
    if resp.status_code == 503:
        return ContributeResult(False, 503, "failed: contributions are not being accepted right now")
    if resp.status_code // 100 != 2:
        detail = ""
        with contextlib.suppress(Exception):
            detail = str(resp.json().get("detail", ""))
        status = resp.status_code
        return ContributeResult(
            False, status, f"failed: rejected ({status}{(' ' + detail) if detail else ''})"
        )
    body = {}
    with contextlib.suppress(Exception):
        body = resp.json()
    dedup = bool(body.get("deduplicated"))
    return ContributeResult(True, resp.status_code, "deduplicated" if dedup else "accepted", dedup)
