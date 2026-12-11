"""Audit §8: one resolution per host, validated, then pinned — the connect
can never see a different answer than the guard."""
import socket

import httpx
import pytest

from scovant_core.security.pinned_transport import PinnedTransport
from scovant_core.security.policy import SecurityPolicy


class _Inner(httpx.BaseTransport):
    def __init__(self):
        self.seen: list[httpx.Request] = []

    def handle_request(self, request):
        self.seen.append(request)
        return httpx.Response(200, text="ok")


def _resolver(*answers):
    calls = {"n": 0}
    def resolve(host, port, *a, **k):
        ip = answers[min(calls["n"], len(answers) - 1)]
        calls["n"] += 1
        fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
        return [(fam, socket.SOCK_STREAM, 6, "", (ip, port))]
    resolve.calls = calls
    return resolve


def _client(transport):
    return httpx.Client(transport=transport, follow_redirects=False)


def test_public_address_is_pinned_with_host_and_sni():
    inner = _Inner()
    t = PinnedTransport(SecurityPolicy(), resolver=_resolver("93.184.216.34"), inner=inner)
    r = _client(t).get("https://example.com/path?q=1")
    assert r.status_code == 200
    req = inner.seen[0]
    assert req.url.host == "93.184.216.34" and req.url.path == "/path" and req.url.query == b"q=1"
    assert req.headers["host"] == "example.com"
    assert req.extensions["sni_hostname"] == "example.com"


def test_private_address_is_blocked_before_connect():
    inner = _Inner()
    t = PinnedTransport(SecurityPolicy(), resolver=_resolver("10.0.0.1"), inner=inner)
    with pytest.raises(httpx.ConnectError, match="non-public"):
        _client(t).get("https://evil.example/")
    assert inner.seen == []


def test_rebinding_between_calls_cannot_change_the_pinned_address():
    inner = _Inner()
    res = _resolver("93.184.216.34", "10.0.0.1")
    t = PinnedTransport(SecurityPolicy(), resolver=res, inner=inner)
    c = _client(t)
    c.get("https://example.com/a"); c.get("https://example.com/b")  # noqa: E702
    assert [r.url.host for r in inner.seen] == ["93.184.216.34", "93.184.216.34"]
    assert res.calls["n"] == 1                       # resolved once per (host, port)


def test_mixed_public_and_private_answers_are_blocked():
    inner = _Inner()
    # A single resolve() call returning BOTH a public and a private address —
    # a rebinding-adjacent multi-answer response must be blocked wholesale,
    # not pinned to whichever address happens to sort first.
    resolve_calls = {"n": 0}

    def resolve(host, port, *a, **k):
        resolve_calls["n"] += 1
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.1", port)),
        ]

    t = PinnedTransport(SecurityPolicy(), resolver=resolve, inner=inner)
    with pytest.raises(httpx.ConnectError, match="non-public"):
        _client(t).get("https://example.com/")
    assert inner.seen == []
    assert resolve_calls["n"] == 1
    assert t._cache == {}


def test_exempt_private_host_is_pinned_not_blocked():
    inner = _Inner()
    policy = SecurityPolicy(allow_private_networks=True, private_hosts=frozenset({"staging.test"}))
    t = PinnedTransport(policy, resolver=_resolver("10.0.0.5"), inner=inner)
    assert _client(t).get("http://staging.test:8080/").status_code == 200
    assert inner.seen[0].url.host == "10.0.0.5" and inner.seen[0].headers["host"] == "staging.test:8080"


def test_other_private_host_still_blocked_under_allow_private():
    policy = SecurityPolicy(allow_private_networks=True, private_hosts=frozenset({"staging.test"}))
    t = PinnedTransport(policy, resolver=_resolver("10.0.0.5"), inner=_Inner())
    with pytest.raises(httpx.ConnectError):
        _client(t).get("http://other.test/")


def test_ipv6_is_bracketed_and_ip_literal_passes_through():
    inner = _Inner()
    t = PinnedTransport(SecurityPolicy(), resolver=_resolver("2606:2800:220:1:248:1893:25c8:1946"), inner=inner)
    _client(t).get("https://example.com/")
    assert inner.seen[0].url.host == "2606:2800:220:1:248:1893:25c8:1946"
    assert inner.seen[0].url.raw_host == b"[2606:2800:220:1:248:1893:25c8:1946]" or "[" in str(inner.seen[0].url)
    t2 = PinnedTransport(SecurityPolicy(), resolver=_resolver("1.1.1.1"), inner=inner)
    _client(t2).get("https://93.184.216.34/")
    assert inner.seen[-1].url.host == "93.184.216.34" and "sni_hostname" not in inner.seen[-1].extensions


def test_secure_client_defaults_to_pinned_transport():
    from scovant_core.security.client import SecureClient
    c = SecureClient(SecurityPolicy(), "ua")
    assert isinstance(c.httpx._transport, PinnedTransport) and c.transport_mode == "pinned"
    c2 = SecureClient(SecurityPolicy(), "ua", transport=_Inner())
    assert c2.transport_mode == "injected"


# ── what the server sees is what an unpinned client would send ──────────────

def _plain_headers(method, url, **kw):
    inner = _Inner()
    httpx.Client(transport=inner).request(method, url, **kw)
    return dict(inner.seen[0].headers)


def _pinned_request(method, url, **kw):
    inner = _Inner()
    t = PinnedTransport(SecurityPolicy(), resolver=_resolver("93.184.216.34"), inner=inner)
    _client(t).request(method, url, **kw)
    return inner.seen[0]


def test_a_get_is_not_sent_with_a_chunked_body():
    """Rebuilding the request from `content=<stream>` made every body-less
    GET go out with `Transfer-Encoding: chunked`; some servers answer that
    with a truncated body (seen on about 5 % of a 400-site sample)."""
    sent = dict(_pinned_request("GET", "https://example.com/page").headers)
    assert "transfer-encoding" not in sent
    assert sent == _plain_headers("GET", "https://example.com/page")


def test_a_post_keeps_its_body_and_headers():
    request = _pinned_request("POST", "https://example.com/hook", json={"a": 1})
    assert dict(request.headers) == _plain_headers("POST", "https://example.com/hook", json={"a": 1})
    assert request.read() == b'{"a":1}'


def test_an_internationalised_host_goes_out_in_its_ascii_form():
    """The URL object decodes such a name (here to a name with an umlaut);
    in the Host header the decoded form raised UnicodeEncodeError."""
    request = _pinned_request("GET", "https://xn--bcher-kva.example.com/")
    assert request.headers["host"] == "xn--bcher-kva.example.com"
    assert request.extensions["sni_hostname"] == "xn--bcher-kva.example.com"
    assert request.url.host == "93.184.216.34"


def test_the_resolver_is_asked_for_the_ascii_name():
    asked = []

    def resolve(host, port, *a, **k):
        asked.append(host)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    t = PinnedTransport(SecurityPolicy(), resolver=resolve, inner=_Inner())
    _client(t).get("https://xn--bcher-kva.example.com/")
    assert asked == ["xn--bcher-kva.example.com"]


# ── one connection pool per host name ───────────────────────────────────────

def test_two_names_on_one_address_never_share_a_connection_pool():
    """The pool below is keyed by address. Two names on one address (an apex
    and its `www`, on a CDN) shared a connection, so the second name's
    request went out on a TLS session opened for the first; some servers
    answer that mismatch with 403."""
    t = PinnedTransport(SecurityPolicy(), resolver=_resolver("93.184.216.34"))
    apex, www = t._inner_for("example.com"), t._inner_for("www.example.com")
    assert apex is not www
    assert t._inner_for("example.com") is apex
    t.close()


def test_an_injected_inner_transport_serves_every_name():
    inner = _Inner()
    t = PinnedTransport(SecurityPolicy(), resolver=_resolver("93.184.216.34"), inner=inner)
    assert t._inner_for("example.com") is inner and t._inner_for("www.example.com") is inner


def test_requests_for_two_names_go_through_their_own_pools(monkeypatch):
    used = []
    t = PinnedTransport(SecurityPolicy(), resolver=_resolver("93.184.216.34"))

    def fake_inner_for(host):
        used.append(host)
        return _Inner()

    monkeypatch.setattr(t, "_inner_for", fake_inner_for)
    c = _client(t)
    c.get("https://example.com/")
    c.get("https://www.example.com/")
    assert used == ["example.com", "www.example.com"]


def test_the_host_header_keeps_its_usual_spelling():
    request = _pinned_request("GET", "https://example.com/")
    assert request.headers.raw[0] == (b"Host", b"example.com")


def test_transport_options_reach_every_per_name_pool():
    t = PinnedTransport(SecurityPolicy(), resolver=_resolver("93.184.216.34"), verify=False)
    import ssl
    assert t._inner_for("example.com")._pool._ssl_context.verify_mode == ssl.CERT_NONE
    t.close()
