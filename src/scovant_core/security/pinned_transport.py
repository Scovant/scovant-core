"""IP-pinned HTTP transport (audit §8). The SSRF guard validates what a
hostname resolves to; without pinning, the OS resolver runs AGAIN inside
the connect and a rebinding DNS server can answer the guard with a public
address and the connect with a private one. This transport resolves once,
validates every address, and connects to the address it validated — with
`Host` and TLS SNI/verification still against the original hostname.

A name with several addresses keeps the whole validated list. When the
connection to one cannot be opened, the next one FROM THAT LIST is tried —
never a second lookup — so a name with one dead address is still reachable,
as it is for an ordinary client."""
from __future__ import annotations

import ipaddress
import socket
import ssl
from collections.abc import Callable

import httpx

from scovant_core.security.policy import SecurityPolicy
from scovant_core.security.url_safety import UnsafeURLError, assert_public_address

Resolver = Callable[..., list[tuple]]

# How many validated addresses one request may try. Each dead one costs a
# full connect timeout, and a name can have a dozen.
MAX_ADDRESSES_TRIED = 2


def connection_not_opened(exc: BaseException) -> bool:
    """Whether a request failed before a connection existed — the only failure
    after which the next address may be tried: nothing was sent. A TLS failure
    arrives as the same `ConnectError` (the handshake is part of connecting)
    and is NOT one: an ordinary client stops at a bad certificate, and moving
    on would hide it behind a healthy address."""
    if not isinstance(exc, (httpx.ConnectError, httpx.ConnectTimeout)):
        return False
    seen: BaseException | None = exc
    for _ in range(10):
        if seen is None:
            break
        if isinstance(seen, ssl.SSLError):
            return False
        seen = seen.__cause__ or seen.__context__
    return True


def usable_addresses(addresses: list[str]) -> list[str]:
    """The validated addresses a request may connect to, in order: IPv4 when
    there is any (as before), otherwise all; duplicates dropped."""
    v4 = [a for a in addresses if ":" not in a]
    return list(dict.fromkeys(v4 or addresses))


class PinnedTransport(httpx.BaseTransport):
    def __init__(self, policy: SecurityPolicy, *, resolver: Resolver | None = None,
                 inner: httpx.BaseTransport | None = None, **transport_kwargs):
        self.policy = policy
        # None = the system resolver, looked up at call time (not bound at
        # import), so anything that replaces `socket.getaddrinfo` applies here too.
        self._resolver = resolver
        self._injected = inner
        self._transport_kwargs = transport_kwargs
        # Requests to an IP literal go here; named hosts get a pool each.
        self._inner = inner or httpx.HTTPTransport(**transport_kwargs)
        self._per_host: dict[str, httpx.BaseTransport] = {}
        self._cache: dict[tuple[str, int], list[str]] = {}
        # Names whose every tried address refused the last request: one
        # attempt each until one answers, so a dead site costs what it did.
        self._dead: set[tuple[str, int]] = set()

    # -- helpers ----------------------------------------------------------
    def _exempt(self, host: str) -> bool:
        return self.policy.allow_private_networks and host in self.policy.private_hosts

    def _inner_for(self, host: str) -> httpx.BaseTransport:
        """One connection pool per host name. The pool is keyed by the
        address we connect to, so two names on one address (an apex and its
        `www` on a CDN) would otherwise share a connection: the second name's
        request would go out on a TLS session opened for the first, and some
        servers answer that mismatch with 403."""
        if self._injected is not None:
            return self._injected
        inner = self._per_host.get(host)
        if inner is None:
            inner = self._per_host[host] = httpx.HTTPTransport(**self._transport_kwargs)
        return inner

    @staticmethod
    def _is_ip(host: str) -> bool:
        try:
            ipaddress.ip_address(host)
            return True
        except ValueError:
            return False

    def _pin(self, host: str, port: int) -> list[str]:
        key = (host, port)
        if key in self._cache:
            return self._cache[key]
        try:
            resolve = self._resolver or socket.getaddrinfo
            infos = resolve(host, port, 0, socket.SOCK_STREAM)
        except OSError as exc:
            raise httpx.ConnectError(f"could not resolve {host}") from exc
        addresses = [str(i[4][0]) for i in infos]
        if not addresses:
            raise httpx.ConnectError(f"could not resolve {host}")
        if not self._exempt(host):
            for ip in addresses:
                try:
                    assert_public_address(ip, host=host)
                except UnsafeURLError as exc:
                    raise httpx.ConnectError(f"blocked by security policy: {host} resolves to a non-public address") from exc
        chosen = self._cache[key] = usable_addresses(addresses)
        return chosen

    # -- transport --------------------------------------------------------
    def handle_request(self, request: httpx.Request) -> httpx.Response:
        # The host as it goes on the wire: `URL.host` is the decoded form of
        # an internationalised name and cannot be put in a header.
        host = request.url.raw_host.decode("ascii").lower()
        port = request.url.port or (443 if request.url.scheme == "https" else 80)
        if self._is_ip(host):
            if not self._exempt(host):
                try:
                    assert_public_address(host, host=host)
                except UnsafeURLError as exc:
                    raise httpx.ConnectError(str(exc)) from exc
            return self._inner.handle_request(request)
        key = (host, port)
        addresses = self._pin(host, port)
        for ip in addresses[:1 if key in self._dead else MAX_ADDRESSES_TRIED]:
            try:
                response = self._inner_for(host).handle_request(self._pinned(request, host, ip))
            except httpx.TransportError as exc:
                if not connection_not_opened(exc):
                    raise
                last = exc
                continue
            self._dead.discard(key)
            if addresses[0] != ip:        # the one that answered goes first from now on
                self._cache[key] = [ip, *(a for a in addresses if a != ip)]
            return response
        self._dead.add(key)
        raise last

    @staticmethod
    def _pinned(request: httpx.Request, host: str, ip: str) -> httpx.Request:
        pinned_host = f"[{ip}]" if ":" in ip else ip
        pinned_url = request.url.copy_with(host=pinned_host)
        headers = request.headers.copy()
        headers["Host"] = host if request.url.port is None else f"{host}:{request.url.port}"
        # The body is handed over as the stream it already is. Rebuilding it
        # from `content=` made a body-less GET go out with
        # `Transfer-Encoding: chunked`, which some servers answer with a
        # truncated body.
        return httpx.Request(request.method, pinned_url, headers=headers, stream=request.stream,
                             extensions={**request.extensions, "sni_hostname": host})

    def close(self) -> None:
        self._inner.close()
        for inner in self._per_host.values():
            inner.close()
