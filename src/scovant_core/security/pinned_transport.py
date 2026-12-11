"""IP-pinned HTTP transport (audit §8). The SSRF guard validates what a
hostname resolves to; without pinning, the OS resolver runs AGAIN inside
the connect and a rebinding DNS server can answer the guard with a public
address and the connect with a private one. This transport resolves once,
validates every address, and connects to the address it validated — with
`Host` and TLS SNI/verification still against the original hostname."""
from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable

import httpx

from scovant_core.security.policy import SecurityPolicy
from scovant_core.security.url_safety import UnsafeURLError, assert_public_address

Resolver = Callable[..., list[tuple]]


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
        self._cache: dict[tuple[str, int], str] = {}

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

    def _pin(self, host: str, port: int) -> str:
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
        v4 = [a for a in addresses if ":" not in a]
        chosen = (v4 or addresses)[0]
        self._cache[key] = chosen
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
        ip = self._pin(host, port)
        pinned_host = f"[{ip}]" if ":" in ip else ip
        pinned_url = request.url.copy_with(host=pinned_host)
        headers = request.headers.copy()
        headers["Host"] = host if request.url.port is None else f"{host}:{request.url.port}"
        # The body is handed over as the stream it already is. Rebuilding it
        # from `content=` made a body-less GET go out with
        # `Transfer-Encoding: chunked`, which some servers answer with a
        # truncated body.
        pinned = httpx.Request(request.method, pinned_url, headers=headers, stream=request.stream,
                               extensions={**request.extensions, "sni_hostname": host})
        return self._inner_for(host).handle_request(pinned)

    def close(self) -> None:
        self._inner.close()
        for inner in self._per_host.values():
            inner.close()
