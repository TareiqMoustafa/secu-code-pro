"""SSRF-safe networking, rate limiting. Developers: طارق مصطفى · مازن عمرو"""
import ipaddress
import socket
import ssl
import threading
import time
from urllib.parse import urljoin

import requests
from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool

from utils.heuristics import parse_url

SAFE_PORTS = {80, 443, 8080, 8443}


class BlockedAddress(Exception):
    pass


def is_public_ip(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return False
    a = getattr(a, "ipv4_mapped", None) or a
    return a.is_global and not a.is_multicast


def resolve_public(host: str) -> str:
    """Resolve host; refuse if ANY answer is non-public."""
    ips = [i[4][0] for i in socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)]
    if not ips or not all(is_public_ip(i) for i in ips):
        raise BlockedAddress("عنوان داخلي أو غير مسموح")
    return ips[0]


class _Guard:
    """Verify the connected peer before any byte is sent (defeats DNS rebinding)."""
    def _new_conn(self):
        sock = super()._new_conn()
        if not is_public_ip(sock.getpeername()[0]):
            sock.close()
            raise BlockedAddress("عنوان داخلي أو غير مسموح")
        return sock


class _HTTP(_Guard, HTTPConnection):
    pass


class _HTTPS(_Guard, HTTPSConnection):
    pass


class _HTTPPool(HTTPConnectionPool):
    ConnectionCls = _HTTP


class _HTTPSPool(HTTPSConnectionPool):
    ConnectionCls = _HTTPS


class _Adapter(HTTPAdapter):
    def init_poolmanager(self, *args, **kwargs):
        super().init_poolmanager(*args, **kwargs)
        self.poolmanager.pool_classes_by_scheme = {"http": _HTTPPool, "https": _HTTPSPool}


def safe_get(url: str, timeout: float = 5, max_bytes: int = 200_000, max_redirects: int = 5) -> dict:
    """GET with every redirect hop validated and the body size capped."""
    s = requests.Session()
    s.trust_env = False
    s.mount("http://", _Adapter())
    s.mount("https://", _Adapter())
    chain, deadline = [], time.monotonic() + timeout * 1.5
    with s:
        for _ in range(max_redirects + 1):
            t = parse_url(url)
            if t.port not in SAFE_PORTS:
                raise BlockedAddress("منفذ غير مسموح")
            resolve_public(t.host)          # refuse early; _Guard re-checks the real peer
            chain.append(t.url)
            with s.get(url, timeout=timeout, allow_redirects=False, stream=True,
                       headers={"User-Agent": "Mozilla/5.0 (compatible; SecuCodePro/3.0)"}) as r:
                if r.is_redirect:
                    url = urljoin(url, r.headers["location"])
                    continue
                body = b""
                for chunk in r.iter_content(16384):
                    body += chunk
                    if len(body) >= max_bytes or time.monotonic() > deadline:
                        break
                return {"final_url": t.url, "status": r.status_code, "headers": r.headers,
                        "text": body[:max_bytes].decode(r.encoding or "utf-8", "replace"), "chain": chain}
    raise BlockedAddress("تحويلات كثيرة جداً")


def tls_info(host: str, port: int = 443, timeout: float = 4) -> dict:
    ip = resolve_public(host)
    ctx = ssl.create_default_context()
    with socket.create_connection((ip, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as s:
            cert = s.getpeercert()
            days = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)
            issuer = dict(x[0] for x in cert.get("issuer", ()))
            return {"issuer": issuer.get("organizationName"), "days_left": days, "version": s.version()}


class RateLimiter:
    """Sliding window per key. Per instance only: a first line of defence on serverless."""
    def __init__(self):
        self._hits, self._lock = {}, threading.Lock()

    def allow(self, key: str, limit: int, window: int = 60, record: bool = True) -> bool:
        now = time.time()
        with self._lock:
            if len(self._hits) > 5000:
                self._hits.clear()
            hits = [h for h in self._hits.get(key, []) if now - h < window]
            ok = len(hits) < limit
            if ok and record:
                hits.append(now)
            self._hits[key] = hits
            return ok


limiter = RateLimiter()
