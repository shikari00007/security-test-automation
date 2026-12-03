"""Target guard + request budget. Every network request goes through LabClient, which enforces scope."""
from __future__ import annotations

import hashlib
import http.client
import ipaddress
import math
import re
import socket
import time
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit, parse_qsl

from .. import evidence
from ..policy import Scope

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
STATE_METHODS = {"POST"}                      # PUT/PATCH/DELETE are never sent
BAD_PATH = re.compile(r"[\s\x00-\x1f\x7f-\U0010ffff\\]")      # whitespace, control characters and every non-ASCII character
SENSITIVE_HEADERS = frozenset({"authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token"})
SENSITIVE_NAME = re.compile(r"token|secret|key|auth|password|session", re.I)
URL_HEADERS = frozenset({"location", "content-location", "referer", "origin", "refresh"})
REDACTED = "[REDACTED]"


def is_sensitive_header(name: str, extra=()) -> bool:
    n = str(name).lower()
    return n in SENSITIVE_HEADERS or n in extra or bool(SENSITIVE_NAME.search(n))


def redact_url(u: str) -> str:
    """Drop userinfo and replace every query-string value (names are kept for context)."""
    u = str(u)
    path, sep, q = u.partition("?")
    if "://" in path:
        sp = urlsplit(path)
        if sp.username is not None or sp.password is not None:
            host = sp.hostname or ""
            host = f"[{host}]" if ":" in host else host
            path = urlunsplit((sp.scheme, host + (f":{sp.port}" if sp.port else ""), sp.path, "", ""))
    if not sep:
        return path
    q, _, frag = q.partition("#")
    parts = [(p.split("=", 1)[0] + ("=" + REDACTED if "=" in p else "")) for p in q.split("&") if p]
    return path + "?" + "&".join(parts) + ("#" + REDACTED if frag else "")


LIMITS = {"max_requests": (1, 100_000), "max_rps": (0.01, 1000), "deadline_s": (0, 3600), "timeout_s": (0, 300)}      # (min, max]; see docs


def _opt_num(o: dict, key: str, default, *, integer: bool):
    v = o.get(key, default)
    if isinstance(v, bool) or not isinstance(v, (int, float)) or (integer and not (isinstance(v, int) or float(v).is_integer())) \
            or not math.isfinite(v) or v <= 0:
        raise ScopeViolation(f"scope option {key} must be a finite number > 0{' (integer)' if integer else ''}")
    lo, hi = LIMITS.get(key, (0, None))
    if v < lo or (hi is not None and v > hi):
        raise ScopeViolation(f"scope option {key} must be between {lo} and {hi} (got {v})")
    return int(v) if integer else float(v)


def norm_hostport(s) -> str:
    h, _, p = str(s).rpartition(":")
    return f"{h.strip('[]').lower()}:{p}"


class ScopeViolation(Exception):
    """A request or target outside the authorized lab scope was attempted (nothing was sent)."""


class BudgetExceeded(Exception):
    """Request budget / deadline exhausted."""


def _resolve_loopback(host: str) -> str | None:
    """Return a loopback IP literal for `host`, or None. The caller connects to this literal, so a name that is
    re-resolved to a different address later (DNS rebinding) can never redirect the traffic."""
    try:
        ip = ipaddress.ip_address(host)
        return host if ip.is_loopback else None
    except ValueError:
        if host != "localhost":
            return None
        infos = socket.getaddrinfo(host, None)
        if not infos or not all(ipaddress.ip_address(i[4][0]).is_loopback for i in infos):
            return None
        return infos[0][4][0]


def _is_ip_loopback(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip.split("%", 1)[0]).is_loopback
    except ValueError:
        return False


def _is_loopback(host: str) -> bool:
    return _resolve_loopback(host) is not None


@dataclass
class Response:
    seq: int
    status: int
    headers: dict          # lower-case name -> value (Set-Cookie joined with '\n')
    body: bytes
    truncated: bool


class LabClient:
    def __init__(self, base_url: str, scope: Scope, run_id: str):
        if scope.environment != "lab":
            raise ScopeViolation("dynamic testing is lab-only in this release (staging/production refused)")
        u = urlsplit(base_url)
        if u.scheme != "http" or not u.hostname or u.path not in ("", "/") or u.query or u.fragment or u.username:
            raise ScopeViolation("base URL must be http://host:port with no path, query or credentials")
        try:
            self.host, self.port = u.hostname, u.port or 80
        except ValueError:
            raise ScopeViolation("invalid port in base URL")
        self.hostport = f"[{self.host}]:{self.port}" if ":" in self.host else f"{self.host}:{self.port}"
        if not ({self.hostport, f"{self.host}:{self.port}"} & set(scope.targets)):       # IPv6: both "[::1]:80" and "::1:80" are accepted
            raise ScopeViolation(f"{self.hostport} is not listed in scope.targets")
        self.connect_host = _resolve_loopback(self.host)
        if self.connect_host is None:
            raise ScopeViolation("target must be a loopback address in this release")
        self.connect_ip = self.connect_host
        o = scope.options
        self.allow_state = o.get("allow_state_changing") is True
        self.allow_lockout = o.get("allow_lockout_test") is True
        self.max_requests = _opt_num(o, "max_requests", 300, integer=True)
        self.min_interval = 1.0 / _opt_num(o, "max_rps", 5, integer=False)
        self.max_bytes = _opt_num(o, "max_response_bytes", 1_000_000, integer=True)
        self.timeout = _opt_num(o, "timeout_s", 10, integer=False)
        self.deadline = time.monotonic() + _opt_num(o, "deadline_s", 600, integer=False)
        self.scope_sha256 = scope.raw_sha256
        self.sensitive: set = set()               # extra lower-case header names to redact (the profile's auth header)
        self.run_id, self.log, self._last = run_id, [], 0.0
        self.sent = 0
        self._prev = "0" * 64

    # ------------------------------------------------------------------------------------------
    def _append(self, entry: dict) -> None:
        entry["prev_hash"] = self._prev
        entry["entry_hash"] = evidence.sha256_bytes(evidence.canonical_json(entry) + self._prev.encode())
        self._prev = entry["entry_hash"]
        self.log.append(entry)

    def _red_headers(self, hdrs: dict) -> dict:
        out = {}
        for k, v in hdrs.items():
            if str(k).lower() in URL_HEADERS:
                out[k] = redact_url(v)
            elif str(k).lower() == "set-cookie":
                out[k] = "[cookie attributes only]"
            else:
                out[k] = REDACTED if is_sensitive_header(k, self.sensitive) else v
        return out

    def _read_body(self, r, sock):
        chunks, n = [], 0
        while n <= self.max_bytes and not r.isclosed():
            remaining = self.deadline - time.monotonic()
            if remaining <= 0:
                raise BudgetExceeded("deadline reached while reading the response")
            sock.settimeout(max(0.05, min(self.timeout, remaining)))
            try:
                c = r.read1(min(8192, self.max_bytes + 1 - n))
            except TimeoutError:
                if self.deadline - time.monotonic() <= 0:
                    raise BudgetExceeded("deadline reached while reading the response")
                raise
            except (ValueError, OSError):
                if r.isclosed():
                    break
                raise
            if not c:
                break
            chunks.append(c)
            n += len(c)
        return b"".join(chunks)

    def request(self, method: str, path: str, *, headers: dict | None = None, body: bytes | None = None) -> Response:
        method = method.upper()
        if method not in SAFE_METHODS | STATE_METHODS:
            raise ScopeViolation(f"method {method} is never sent")
        if method in STATE_METHODS and not self.allow_state:
            raise ScopeViolation("state-changing method requires scope.allow_state_changing=true")
        if not path.startswith("/") or path.startswith("//") or "://" in path or BAD_PATH.search(path):
            raise ScopeViolation("path must be a single-slash ASCII relative path without whitespace or control characters")
        if self.sent >= self.max_requests or time.monotonic() > self.deadline:
            raise BudgetExceeded("request budget or deadline exhausted")
        self.sent += 1                                   # counted BEFORE sending: failed/reset requests use budget too
        wait = self.min_interval - (time.monotonic() - self._last)
        if wait > 0:
            if wait > self.deadline - time.monotonic():          # never sleep past the deadline
                self.sent -= 1
                raise BudgetExceeded("deadline would be reached while pacing requests")
            time.sleep(wait)
        self._last = time.monotonic()
        hdrs = {"User-Agent": "security-skills-dynamic/experimental", "Accept": "*/*", "Host": self.hostport, **(headers or {})}
        t0 = time.monotonic()
        base = {"seq": self.sent, "method": method, "path": redact_url(path), "req_headers": self._red_headers(hdrs),
                "req_body_sha256": hashlib.sha256(body or b"").hexdigest(), "host": self.hostport}
        conn = http.client.HTTPConnection(self.connect_host, self.port, timeout=min(self.timeout, max(0.05, self.deadline - t0)))
        try:
            conn.connect()
            sock = conn.sock                           # kept: http.client drops conn.sock once a short response is complete
            peer = conn.sock.getpeername()[0]
            if not _is_ip_loopback(peer):
                raise ScopeViolation("connected peer is not a loopback address")
            self.connect_ip = peer
            conn.request(method, path, body=body, headers=hdrs)          # redirects are never followed
            r = conn.getresponse()
            data = self._read_body(r, sock)
            truncated = len(data) > self.max_bytes
            data = data[: self.max_bytes]
            rh: dict = {}
            for k, v in r.getheaders():
                k = k.lower()
                rh[k] = (rh[k] + "\n" + v) if k in rh else v
            status = r.status
        except BaseException as e:
            self._append({**base, "status": 0, "error": type(e).__name__, "req_body_sha256": base["req_body_sha256"],
                          "elapsed_ms": int((time.monotonic() - t0) * 1000)})
            raise
        finally:
            conn.close()
        entry = {**base, "status": status,
                 "resp_sha256": hashlib.sha256(data).hexdigest(), "resp_bytes": len(data), "truncated": truncated,
                 "resp_headers": self._red_headers(rh),
                 "set_cookie_attrs": [c.split("=", 1)[0] + "; " + ";".join(p.strip() for p in c.split(";")[1:])
                                      for c in rh.get("set-cookie", "").split("\n") if c],
                 "elapsed_ms": int((time.monotonic() - t0) * 1000)}
        self._append(entry)
        return Response(entry["seq"], status, rh, data, truncated)
