"""Nginx / Apache *combined* log format parser.

    $remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent
    "$http_referer" "$http_user_agent" [optional extra fields, e.g. $request_time]
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlsplit

from pydantic import BaseModel, Field

COMBINED = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] '
    r'"(?P<request>(?:[^"\\]|\\.)*)" (?P<status>\d{3}) (?P<size>\d+|-)'
    r'(?: "(?P<referer>(?:[^"\\]|\\.)*)" "(?P<ua>(?:[^"\\]|\\.)*)")?'
)
TIME_FMT = "%d/%b/%Y:%H:%M:%S %z"


@dataclass
class HttpRequest:
    source_ip: str
    timestamp: datetime
    method: str
    path: str
    query: str
    protocol: str
    status: int
    response_size: int
    referer: str = ""
    user_agent: str = ""
    host: str = ""
    body: str = ""                       # only available through the ingest API
    raw: str = ""
    extra: dict = field(default_factory=dict)

    @property
    def uri(self) -> str:
        return self.path + (("?" + self.query) if self.query else "")

    def to_dict(self) -> dict:
        d = asdict(self)
        d["timestamp"] = self.timestamp.isoformat()
        return d


class HttpLogIn(BaseModel):
    """Structured request accepted by ``POST /api/v1/ingest/http-batch``."""

    source_ip: str
    method: str = "GET"
    uri: str = Field(..., description="path + optional ?query")
    status: int = 200
    response_size: int = 0
    user_agent: str = ""
    referer: str = ""
    host: str = ""
    body: str = ""
    timestamp: datetime | None = None


def _unescape(s: str | None) -> str:
    if not s or s == "-":
        return ""
    return s.replace('\\"', '"').replace("\\\\", "\\")


def split_uri(uri: str) -> tuple[str, str]:
    if "?" in uri:
        p, q = uri.split("?", 1)
    else:
        p, q = uri, ""
    if p.startswith(("http://", "https://")):     # absolute-form request target (proxy probes)
        parts = urlsplit(p)
        p = parts.path or "/"
    return p or "/", q


def parse_line(line: str) -> HttpRequest | None:
    line = line.rstrip("\n")
    m = COMBINED.match(line)
    if not m:
        return None
    request = _unescape(m.group("request"))
    parts = request.split(" ")
    if len(parts) >= 3:
        method, uri, proto = parts[0], " ".join(parts[1:-1]), parts[-1]
    elif len(parts) == 2:
        method, uri, proto = parts[0], parts[1], ""
    else:                                   # garbage like "\x16\x03\x01" (TLS on plain port)
        method, uri, proto = "-", request or "/", ""
    path, query = split_uri(uri)
    try:
        ts = datetime.strptime(m.group("time"), TIME_FMT)
    except ValueError:
        ts = datetime.now(timezone.utc)
    size = m.group("size")
    return HttpRequest(
        source_ip=m.group("ip"), timestamp=ts, method=method.upper()[:10], path=path, query=query,
        protocol=proto, status=int(m.group("status")), response_size=0 if size == "-" else int(size),
        referer=_unescape(m.group("referer")), user_agent=_unescape(m.group("ua")), raw=line,
    )


def from_api(item: HttpLogIn) -> HttpRequest:
    path, query = split_uri(item.uri)
    return HttpRequest(
        source_ip=item.source_ip, timestamp=item.timestamp or datetime.now(timezone.utc),
        method=item.method.upper()[:10], path=path, query=query, protocol="HTTP/1.1",
        status=item.status, response_size=item.response_size, referer=item.referer,
        user_agent=item.user_agent, host=item.host, body=item.body,
    )
