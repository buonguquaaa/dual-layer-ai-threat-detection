"""35-feature vector for one HTTP request.

    23 request features   (stateless: path, query, user-agent, response, time)
     7 window features    (60 s per source IP, Redis sorted sets)
     5 IP / GeoIP features
"""
from __future__ import annotations

import math
import re
from collections import Counter
from urllib.parse import parse_qsl, unquote_plus

import numpy as np

from .geoip import GeoInfo, GeoIPResolver
from .log_parser import HttpRequest
from .window import WindowStats

REQUEST_FEATURES = [
    "method_code", "path_length", "path_depth", "path_entropy", "query_length", "query_param_count",
    "query_entropy", "special_char_ratio", "digit_ratio", "uppercase_ratio", "has_encoded_chars",
    "has_double_encoding", "suspicious_extension", "attack_token_count", "ua_length", "ua_entropy",
    "is_known_scanner", "is_known_bot", "status_code", "status_class", "log_response_size",
    "hour_of_day", "day_of_week",
]
WINDOW_FEATURES = [
    "win_request_count", "win_4xx_rate", "win_5xx_rate", "win_unique_paths", "win_unique_path_ratio",
    "win_mean_interarrival", "win_post_ratio",
]
IP_FEATURES = ["is_private_ip", "is_ipv6", "geo_resolved", "geo_is_hosting", "geo_risk_score"]
FEATURE_NAMES = REQUEST_FEATURES + WINDOW_FEATURES + IP_FEATURES
assert len(FEATURE_NAMES) == 35, len(FEATURE_NAMES)

METHODS = {"GET": 0, "POST": 1, "HEAD": 2, "PUT": 3, "DELETE": 4, "OPTIONS": 5, "PATCH": 6}
SPECIAL = set("<>'\"`;(){}[]|&$%*\\^~!@#=+,")
SCANNER_UA = re.compile(
    r"sqlmap|nikto|nmap|masscan|zgrab|nuclei|acunetix|nessus|openvas|w3af|wpscan|dirbuster|gobuster|"
    r"dirb|ffuf|feroxbuster|wfuzz|hydra|burp|zap|arachni|skipfish|jaeles|commix|xsstrike|whatweb|"
    r"httpx|interactsh|fimap|havij|netsparker|qualys", re.I)
BOT_UA = re.compile(r"bot|crawler|spider|slurp|curl|wget|python-requests|aiohttp|go-http-client|"
                    r"java/|libwww|httpclient|okhttp|scrapy|headless|phantomjs", re.I)
SUSPICIOUS_EXT = re.compile(r"\.(env|git|svn|bak|old|orig|swp|sql|ini|log|conf|config|htaccess|htpasswd|"
                            r"ds_store|php\d?|asp|aspx|jsp|cgi|pl|sh|exe|dll|war|zip|tar|gz|7z|pem|key)$", re.I)
ATTACK_TOKENS = re.compile(
    r"union\s+select|select\s.+\sfrom|\bor\s+1\s*=\s*1|'\s*or\s*'|sleep\s*\(|benchmark\s*\(|"
    r"information_schema|<script|javascript:|onerror\s*=|onload\s*=|alert\s*\(|\.\./|\.\.\\|"
    r"/etc/passwd|win\.ini|\$\{jndi:|;\s*(cat|ls|id|whoami|uname)\b|\|\s*(cat|id|nc|bash)\b|"
    r"`[^`]+`|\$\([^)]+\)|<!entity|<!doctype|169\.254\.169\.254|file://|gopher://|%0d%0a|\bexec\b|"
    r"\bdrop\s+table\b|xp_cmdshell|base64_decode|eval\s*\(", re.I)
ENC = re.compile(r"%[0-9a-fA-F]{2}")
DOUBLE_ENC = re.compile(r"%25[0-9a-fA-F]{2}")


def shannon(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def request_features(req: HttpRequest) -> dict[str, float]:
    path, ua = req.path or "/", req.user_agent or ""
    # Parameters live in the query string (GET) or a form body (POST via the ingest API);
    # nginx access logs carry no body, so for them this is just the query string.
    query = "&".join(p for p in (req.query or "", (req.body or "")[:4096]) if p)
    decoded = unquote_plus(unquote_plus(req.uri + (" " + req.body if req.body else "")))
    full = path + query
    n = max(len(full), 1)
    try:
        params = parse_qsl(query, keep_blank_values=True)
    except Exception:
        params = []
    ts = req.timestamp
    return {
        "method_code": float(METHODS.get(req.method, 7)),
        "path_length": float(len(path)),
        "path_depth": float(path.count("/")),
        "path_entropy": shannon(path),
        "query_length": float(len(query)),
        "query_param_count": float(len(params) if params else (query.count("&") + 1 if query else 0)),
        "query_entropy": shannon(query),
        "special_char_ratio": sum(1 for ch in full if ch in SPECIAL) / n,
        "digit_ratio": sum(ch.isdigit() for ch in full) / n,
        "uppercase_ratio": sum(ch.isupper() for ch in full) / n,
        "has_encoded_chars": float(bool(ENC.search(full))),
        "has_double_encoding": float(bool(DOUBLE_ENC.search(full))),
        "suspicious_extension": float(bool(SUSPICIOUS_EXT.search(path.rstrip("/")))),
        "attack_token_count": float(min(len(ATTACK_TOKENS.findall(decoded)), 10)),
        "ua_length": float(len(ua)),
        "ua_entropy": shannon(ua),
        "is_known_scanner": float(bool(SCANNER_UA.search(ua))),
        "is_known_bot": float(bool(BOT_UA.search(ua)) or not ua),
        "status_code": float(req.status),
        "status_class": float(req.status // 100),
        "log_response_size": math.log1p(max(req.response_size, 0)),
        "hour_of_day": float(ts.hour),
        "day_of_week": float(ts.weekday()),
    }


def window_features(w: WindowStats) -> dict[str, float]:
    return {
        "win_request_count": float(w.request_count),
        "win_4xx_rate": w.error_4xx_rate,
        "win_5xx_rate": w.error_5xx_rate,
        "win_unique_paths": float(w.unique_paths),
        "win_unique_path_ratio": w.unique_path_ratio,
        "win_mean_interarrival": float(min(w.mean_interarrival, 60.0)),
        "win_post_ratio": w.post_ratio,
    }


def ip_features(ip: str, geo: GeoInfo) -> dict[str, float]:
    return {
        "is_private_ip": float(geo.is_private),
        "is_ipv6": float(":" in ip),
        "geo_resolved": float(geo.resolved and not geo.is_private),
        "geo_is_hosting": float(geo.is_hosting),
        "geo_risk_score": GeoIPResolver.risk(geo),
    }


def build_vector(req: HttpRequest, w: WindowStats, geo: GeoInfo) -> tuple[np.ndarray, dict[str, float]]:
    d = {**request_features(req), **window_features(w), **ip_features(req.source_ip, geo)}
    return np.array([d[k] for k in FEATURE_NAMES], dtype=np.float32), d
