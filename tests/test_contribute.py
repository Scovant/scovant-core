import json

import httpx
import pytest

from scovant_core import cli, contribute
from scovant_core.contribute import ContributeResult, build_payload, send
from tests.conftest import FIXTURES, FixtureTransport
from tests.test_report_markdown import _report

PAYLOAD_KEYS = {
    "domain", "timestamp", "core_version", "ruleset_version", "ruleset_digest",
    "profile", "profile_confidence", "profile_detector_version",
    "experimental", "check_statuses",
    "scan_scope", "error_count", "technical",
}


def test_payload_is_exactly_the_0_19_key_set():
    """0.19.0: no `score`/`score_status` — Technical Readiness and the
    selection scope are what Cloud's accept gate reads."""
    report = _report("commerce-good")
    p = build_payload(report)
    assert set(p) == PAYLOAD_KEYS and p["domain"] == "example.com"
    assert all(v in ("PASS", "WARN", "FAIL", "N/A", "ERROR") for v in p["check_statuses"].values())
    assert "http" not in json.dumps(p["check_statuses"])  # no URLs
    assert p["scan_scope"] == "CANONICAL"
    assert p["error_count"] == 0
    assert p["profile_confidence"] == report.target.profile_confidence
    assert p["profile_detector_version"] == "1.0"
    t = report.readiness.technical
    assert p["technical"] == {
        "rating": t.rating, "grade": t.grade, "coverage": t.coverage,
        "status": t.status, "model_id": t.model_id,
    }
    assert isinstance(p["technical"]["rating"], int)


def test_payload_technical_is_none_without_readiness():
    report = _report("commerce-good").model_copy(update={"readiness": None})
    p = build_payload(report)
    assert set(p) == PAYLOAD_KEYS and p["technical"] is None


def test_cli_skips_contribute_for_a_custom_scan(monkeypatch, capsys):
    calls = []
    monkeypatch.setattr(
        cli, "send",
        lambda payload, **kw: calls.append(payload) or ContributeResult(True, 202, "accepted"),
    )
    monkeypatch.setattr(cli, "_TRANSPORT_FACTORY", lambda: FixtureTransport(FIXTURES / "sites" / "commerce-good"))
    code = cli.main(
        ["scan", "https://example.com/", "--contribute", "--include", "CORE-ACCESS-003", "--quiet"]
    )
    err = capsys.readouterr().err
    assert code == 0 and calls == []
    assert "contributed: skipped (scan is CUSTOM; only canonical scans are accepted)" in err


def _factory(handler):
    return lambda: httpx.Client(transport=httpx.MockTransport(handler))


@pytest.mark.parametrize("status,body,expect", [
    (200, {"accepted": True, "deduplicated": False}, "accepted"),
    (200, {"accepted": True, "deduplicated": True}, "deduplicated"),
    (503, {"detail": "contributions_disabled"}, "failed: contributions are not being accepted right now"),
    (422, {"detail": "unknown_check"}, "failed: rejected (422 unknown_check)"),
    (429, {}, "failed: rejected (429)"),
])
def test_send_outcomes(monkeypatch, status, body, expect):
    seen = {}

    def handler(req):
        seen["url"], seen["method"] = str(req.url), req.method
        return httpx.Response(status, json=body)

    monkeypatch.setattr(contribute, "_HTTP_FACTORY", _factory(handler))
    r = send(build_payload(_report()))
    assert seen["url"] == contribute.CONTRIBUTE_URL and seen["method"] == "POST"
    assert expect in r.message


def test_send_never_raises_on_transport_error(monkeypatch):
    monkeypatch.setattr(contribute, "_SLEEP", lambda s: None)
    def handler(req):
        raise httpx.ConnectError("boom")

    monkeypatch.setattr(contribute, "_HTTP_FACTORY", _factory(handler))
    assert send({}).ok is False


def test_cli_contribute_prints_one_line_and_keeps_exit_code(monkeypatch, capsys):
    monkeypatch.setattr(cli, "_TRANSPORT_FACTORY", lambda: FixtureTransport(FIXTURES / "sites" / "commerce-bad"))
    monkeypatch.setattr(
        contribute, "_HTTP_FACTORY",
        _factory(lambda r: httpx.Response(200, json={"accepted": True, "deduplicated": False})),
    )
    code = cli.main(["scan", "https://example.com/", "--contribute", "--min-score", "100"])
    assert code == 1  # threshold unchanged by contribute
    assert "contributed: example.com (accepted)" in capsys.readouterr().err


def test_cli_without_flag_never_posts(monkeypatch):
    monkeypatch.setattr(cli, "_TRANSPORT_FACTORY", lambda: FixtureTransport(FIXTURES / "sites" / "commerce-good"))
    monkeypatch.setattr(
        contribute, "_HTTP_FACTORY",
        _factory(lambda r: (_ for _ in ()).throw(AssertionError("posted"))),
    )
    assert cli.main(["scan", "https://example.com/"]) == 0


def test_contribute_refuses_private_targets():
    assert cli.main(["scan", "http://127.0.0.1:8000/", "--allow-private-networks", "--contribute"]) == 2


def test_profiles_are_imported_not_duplicated():
    from scovant_core.profiles import PROFILES

    assert cli._PROFILES is PROFILES


# --- bounded retry on a short outage ---------------------------------------

@pytest.fixture
def no_sleep(monkeypatch):
    waits: list[float] = []
    monkeypatch.setattr(contribute, "_SLEEP", waits.append)
    return waits


def _sequence(monkeypatch, responses):
    calls = []

    def handler(req):
        calls.append(req)
        r = responses[min(len(calls), len(responses)) - 1]
        if isinstance(r, Exception):
            raise r
        return r

    monkeypatch.setattr(contribute, "_HTTP_FACTORY", _factory(handler))
    return calls


MAINT = {"x-scovant-maintenance": "1", "retry-after": "60"}


def test_maintenance_503_is_retried_then_accepted(monkeypatch, no_sleep):
    calls = _sequence(monkeypatch, [
        httpx.Response(503, headers=MAINT, json={"detail": "maintenance"}),
        httpx.Response(200, json={"accepted": True, "deduplicated": False}),
    ])
    r = send({})
    assert r.ok and r.message == "accepted" and len(calls) == 2
    assert no_sleep == [contribute.MAX_RETRY_WAIT_S]  # Retry-After 60 capped


@pytest.mark.parametrize("status", [502, 504, 522])
def test_gateway_errors_are_retried(monkeypatch, no_sleep, status):
    calls = _sequence(monkeypatch, [httpx.Response(status), httpx.Response(200, json={"accepted": True})])
    assert send({}).ok and len(calls) == 2


def test_transport_errors_are_retried(monkeypatch, no_sleep):
    calls = _sequence(monkeypatch, [httpx.ConnectError("down"), httpx.Response(200, json={"accepted": True})])
    assert send({}).ok and len(calls) == 2


def test_bare_503_is_the_killswitch_and_is_not_retried(monkeypatch, no_sleep):
    calls = _sequence(monkeypatch, [httpx.Response(503, json={"detail": "contributions_disabled"})])
    r = send({})
    assert not r.ok and len(calls) == 1 and no_sleep == []
    assert r.message == "failed: contributions are not being accepted right now"


@pytest.mark.parametrize("status", [400, 422, 429, 500])
def test_client_and_app_errors_are_not_retried(monkeypatch, no_sleep, status):
    calls = _sequence(monkeypatch, [httpx.Response(status, json={})])
    assert not send({}).ok and len(calls) == 1


def test_gives_up_after_max_attempts_with_maintenance_message(monkeypatch, no_sleep):
    calls = _sequence(monkeypatch, [httpx.Response(503, headers={"x-scovant-maintenance": "1"})])
    r = send({}, timeout=1.0)
    assert len(calls) == contribute.MAX_ATTEMPTS
    assert r.message == "failed: Scovant is in maintenance; try again later"


def test_never_waits_past_the_budget(monkeypatch):
    now = [0.0]
    monkeypatch.setattr(contribute, "_CLOCK", lambda: now[0])
    monkeypatch.setattr(contribute, "_SLEEP", lambda s: now.__setitem__(0, now[0] + s))

    def handler(req):
        now[0] += 10.0  # every attempt burns its full 10 s timeout
        raise httpx.ReadTimeout("slow")

    monkeypatch.setattr(contribute, "_HTTP_FACTORY", _factory(handler))
    r = send({})
    assert not r.ok
    assert now[0] <= contribute.RETRY_BUDGET_S


def test_transient_503_with_retry_after_is_retried(monkeypatch, no_sleep):
    calls = _sequence(monkeypatch, [
        httpx.Response(503, headers={"retry-after": "10"}, json={"detail": "contributions_unavailable"}),
        httpx.Response(200, json={"accepted": True}),
    ])
    assert send({}).ok and len(calls) == 2 and no_sleep == [10.0]
