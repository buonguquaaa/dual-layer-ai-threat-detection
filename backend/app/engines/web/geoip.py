"""GeoIP enrichment: MaxMind GeoLite2 (.mmdb) when present, deterministic offline fallback otherwise.

The fallback never calls the network. Private / loopback / documentation ranges are
recognised exactly; for public IPs it returns ``country="??"`` plus a stable pseudo-ASN
classification so the feature vector keeps the same shape in every environment.
"""
from __future__ import annotations

import hashlib
import ipaddress
import logging
from dataclasses import dataclass
from pathlib import Path

log = logging.getLogger(__name__)

HIGH_RISK_COUNTRIES = {"KP", "IR", "RU", "CN", "SY"}     # demo policy list, tune per organisation
HOSTING_ASN_KEYWORDS = ("amazon", "google", "microsoft", "digitalocean", "ovh", "hetzner", "linode",
                        "vultr", "alibaba", "tencent", "choopa", "m247", "leaseweb", "contabo")


@dataclass
class GeoInfo:
    country: str = "??"
    country_name: str = "Unknown"
    city: str | None = None
    asn: int | None = None
    asn_org: str | None = None
    is_private: bool = False
    is_hosting: bool = False
    resolved: bool = False
    source: str = "offline"

    def as_dict(self) -> dict:
        return dict(self.__dict__)


class GeoIPResolver:
    def __init__(self, db_path: Path | None = None):
        self.city = self.asn = None
        if db_path:
            p = Path(db_path)
            files = [p] if p.is_file() else sorted(p.glob("*.mmdb")) if p.exists() else []
            try:
                import geoip2.database
                for f in files:
                    if "asn" in f.name.lower():
                        self.asn = geoip2.database.Reader(str(f))
                    else:
                        self.city = geoip2.database.Reader(str(f))
            except Exception as e:  # pragma: no cover - optional dependency/data
                log.warning("GeoIP database unavailable (%s); using offline fallback", e)
        self._cache: dict[str, GeoInfo] = {}

    @property
    def mode(self) -> str:
        return "maxmind" if (self.city or self.asn) else "offline"

    def lookup(self, ip: str) -> GeoInfo:
        if ip in self._cache:
            return self._cache[ip]
        info = self._lookup(ip)
        if len(self._cache) > 50_000:
            self._cache.clear()
        self._cache[ip] = info
        return info

    def _lookup(self, ip: str) -> GeoInfo:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return GeoInfo()
        if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved:
            return GeoInfo(country="LAN", country_name="Private network", is_private=True,
                           resolved=True, source="rfc1918")
        info = GeoInfo()
        if self.city:
            try:
                r = self.city.city(ip)
                info.country = r.country.iso_code or "??"
                info.country_name = r.country.name or "Unknown"
                info.city = r.city.name
                info.resolved, info.source = True, "maxmind"
            except Exception:
                pass
        if self.asn:
            try:
                r = self.asn.asn(ip)
                info.asn, info.asn_org = r.autonomous_system_number, r.autonomous_system_organization
                info.is_hosting = any(k in (info.asn_org or "").lower() for k in HOSTING_ASN_KEYWORDS)
                info.source = "maxmind"
            except Exception:
                pass
        if not info.resolved and not self.city:
            # deterministic pseudo-classification (stable across runs, no network access)
            h = int(hashlib.sha1(ip.encode()).hexdigest()[:8], 16)
            info.is_hosting = (h % 5) == 0
        return info

    @staticmethod
    def risk(info: GeoInfo) -> float:
        if info.is_private:
            return 0.0
        r = 0.2
        if info.country in HIGH_RISK_COUNTRIES:
            r += 0.5
        if info.is_hosting:
            r += 0.3
        return min(r, 1.0)
