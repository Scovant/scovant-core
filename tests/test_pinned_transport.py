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


# -- several addresses: the next CHECKED one, never a second lookup -------------

class _Flaky(httpx.BaseTransport):
    """Fails per address the way a connect does (nothing was sent)."""

    def __init__(self, dead: dict[str, Exception]):
        self.dead = dead
        self.tried: list[str] = []

    def handle_request(self, request):
        self.tried.append(request.url.host)
        if request.url.host in self.dead:
            raise self.dead[request.url.host]
        return httpx.Response(200, text="ok")


def _many(*ips):
    calls = {"n": 0}

    def resolve(host, port, *a, **k):
        calls["n"] += 1
        return [(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))
                for ip in ips]
    resolve.calls = calls
    return resolve


def test_a_dead_address_falls_to_the_next_checked_one():
    inner = _Flaky({"93.184.216.34": httpx.ConnectTimeout("timed out")})
    resolve = _many("93.184.216.34", "93.184.216.35")
    with _client(PinnedTransport(SecurityPolicy(), resolver=resolve, inner=inner)) as client:
        assert client.get("https://two.example/").status_code == 200
        assert inner.tried == ["93.184.216.34", "93.184.216.35"]
        assert client.get("https://two.example/again").status_code == 200
    # The one that answered goes first from then on; the name is looked up once.
    assert inner.tried == ["93.184.216.34", "93.184.216.35", "93.184.216.35"]
    assert resolve.calls["n"] == 1


def test_a_refused_connection_also_falls_to_the_next_address():
    inner = _Flaky({"93.184.216.34": httpx.ConnectError("refused")})
    with _client(PinnedTransport(SecurityPolicy(), resolver=_many("93.184.216.34", "93.184.216.35"),
                                 inner=inner)) as client:
        assert client.post("https://two.example/", content=b"body").status_code == 200


@pytest.mark.parametrize("error", [httpx.ReadTimeout("slow"), httpx.RemoteProtocolError("cut"),
                                   httpx.ReadError("reset"), httpx.WriteError("reset")])
def test_a_failure_after_the_connection_is_never_retried_elsewhere(error):
    # The request may have reached the server: sending it again is not ours to decide.
    inner = _Flaky({"93.184.216.34": error})
    with _client(PinnedTransport(SecurityPolicy(), resolver=_many("93.184.216.34", "93.184.216.35"),
                                 inner=inner)) as client, pytest.raises(type(error)):
        client.get("https://two.example/")
    assert inner.tried == ["93.184.216.34"]


def test_when_every_address_is_dead_the_last_error_comes_back_as_it_was():
    inner = _Flaky({"93.184.216.34": httpx.ConnectError("refused"),
                    "93.184.216.35": httpx.ConnectTimeout("timed out")})
    with _client(PinnedTransport(SecurityPolicy(), resolver=_many("93.184.216.34", "93.184.216.35"),
                                 inner=inner)) as client, pytest.raises(httpx.ConnectTimeout):
        client.get("https://two.example/")
    assert inner.tried == ["93.184.216.34", "93.184.216.35"]


def test_no_more_than_two_addresses_are_tried():
    from scovant_core.security.pinned_transport import MAX_ADDRESSES_TRIED

    ips = [f"93.184.216.{n}" for n in range(34, 46)]
    inner = _Flaky({ip: httpx.ConnectTimeout("timed out") for ip in ips})
    with _client(PinnedTransport(SecurityPolicy(), resolver=_many(*ips), inner=inner)) as client, \
            pytest.raises(httpx.ConnectTimeout):
        client.get("https://many.example/")
    assert MAX_ADDRESSES_TRIED == 2 and inner.tried == ips[:2]


def test_one_private_address_in_the_list_still_blocks_the_name_before_any_connect():
    inner = _Flaky({"93.184.216.34": httpx.ConnectTimeout("timed out")})
    with _client(PinnedTransport(SecurityPolicy(), resolver=_many("93.184.216.34", "10.0.0.5"),
                                 inner=inner)) as client, pytest.raises(httpx.ConnectError, match="non-public"):
        client.get("https://mixed.example/")
    assert inner.tried == []


def test_the_fallback_stays_inside_the_family_chosen_today():
    # IPv4 is used when there is any; an IPv6 address is not a fallback for it.
    inner = _Flaky({"93.184.216.34": httpx.ConnectTimeout("timed out")})
    with _client(PinnedTransport(SecurityPolicy(), inner=inner, resolver=_many(
            "2606:2800:220:1:248:1893:25c8:1946", "93.184.216.34", "93.184.216.34"))) as client, \
            pytest.raises(httpx.ConnectTimeout):
        client.get("https://dual.example/")
    assert inner.tried == ["93.184.216.34"]


def test_a_closed_address_and_an_open_one_on_real_sockets():
    import http.server
    import threading

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        # 127.0.0.2 has no listener on that port: the connection is refused.
        policy = SecurityPolicy(allow_private_networks=True, private_hosts=frozenset({"local.test"}))
        resolve = _many("127.0.0.2", "127.0.0.1")
        with httpx.Client(transport=PinnedTransport(policy, resolver=resolve), timeout=5) as client:
            assert client.get(f"http://local.test:{port}/").text == "ok"
            assert client.get(f"http://local.test:{port}/").text == "ok"
        assert resolve.calls["n"] == 1
    finally:
        server.shutdown()


def _tls_failure():
    # What the HTTP library really raises for a certificate that does not
    # verify: the same ConnectError as a refused connection, with the TLS
    # error as its cause (measured against a wrong-certificate listener).
    import ssl

    error = httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed")
    error.__cause__ = RuntimeError("wrapped")
    error.__cause__.__cause__ = ssl.SSLCertVerificationError("certificate verify failed")
    return error


def test_a_certificate_failure_is_reported_not_hidden_behind_another_address():
    # An ordinary client stops at a bad certificate. Moving on would make a
    # name with one bad-certificate address read as healthy.
    inner = _Flaky({"93.184.216.34": _tls_failure()})
    with _client(PinnedTransport(SecurityPolicy(), resolver=_many("93.184.216.34", "93.184.216.35"),
                                 inner=inner)) as client, pytest.raises(httpx.ConnectError, match="CERTIFICATE"):
        client.get("https://two.example/")
    assert inner.tried == ["93.184.216.34"]


def test_a_name_whose_addresses_are_all_dead_costs_one_attempt_from_then_on():
    # Otherwise every request to a dead site would wait for two connect
    # timeouts where it used to wait for one.
    dead = {"93.184.216.34": httpx.ConnectTimeout("timed out"), "93.184.216.35": httpx.ConnectTimeout("timed out")}
    inner = _Flaky(dead)
    with _client(PinnedTransport(SecurityPolicy(), resolver=_many(*dead), inner=inner)) as client:
        for _ in range(3):
            with pytest.raises(httpx.ConnectTimeout):
                client.get("https://dead.example/")
        assert inner.tried == ["93.184.216.34", "93.184.216.35", "93.184.216.34", "93.184.216.34"]
        del dead["93.184.216.34"]                       # it comes back
        assert client.get("https://dead.example/").status_code == 200
        del dead["93.184.216.35"]
        dead["93.184.216.34"] = httpx.ConnectTimeout("timed out")
        assert client.get("https://dead.example/").status_code == 200      # and the fallback is back too
    assert inner.tried[-2:] == ["93.184.216.34", "93.184.216.35"]
