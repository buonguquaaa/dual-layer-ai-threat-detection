"""Signature + threshold rules for HTTP requests (ModSecurity CRS–style, MITRE-mapped).

Inputs are normalised the way CRS does before matching: URL-decoded twice, ``+`` -> space,
lower-cased, NUL bytes removed, and repeated whitespace collapsed. Each rule targets
specific parts of the request (uri / body / user-agent / referer / headers).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import unquote_plus

from .log_parser import HttpRequest
from .window import WindowStats

SEVERITY_SCORE = {"CRITICAL": 0.95, "HIGH": 0.85, "MEDIUM": 0.65, "LOW": 0.40}


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    description: str
    severity: str
    mitre: tuple[str, ...]
    pattern: re.Pattern | None = None
    targets: tuple[str, ...] = ("uri", "body")
    crs_ref: str = ""

    @property
    def score(self) -> float:
        return SEVERITY_SCORE[self.severity]


def rx(p: str) -> re.Pattern:
    return re.compile(p, re.I | re.S)


SIGNATURE_RULES: list[Rule] = [
    Rule("WEB-001", "LOG4SHELL", "JNDI lookup injection (CVE-2021-44228)", "CRITICAL", ("T1190", "T1203"),
         rx(r"\$\{\s*(jndi|\$\{[^}]*\}j|j\$\{|[^}]*:-j)[^}]*|\$\{(lower|upper|env|sys|::-)[^}]*\}"),
         ("uri", "body", "ua", "referer"), "CRS 944150"),
    Rule("WEB-002", "COMMAND_INJECTION", "OS command injection / shell metacharacters", "CRITICAL", ("T1059", "T1190"),
         rx(r"(;|\|\|?|&&|`|\$\()\s*(cat|ls|id|whoami|uname|wget|curl|nc|ncat|bash|sh|ping|nslookup|python\d?|perl|powershell|cmd(\.exe)?)\b"
            r"|/bin/(ba)?sh\b|\$\{ifs\}"), ("uri", "body"), "CRS 932100-932160"),
    Rule("WEB-003", "SQL_INJECTION", "SQL injection (tautology, UNION, stacked, time-based)", "HIGH", ("T1190",),
         rx(r"union(\s|/\*.*?\*/)+(all\s+)?select|'\s*(or|and)\s+['\d\w]+\s*(=|like)|\b(or|and)\s+\d+\s*=\s*\d+"
            r"|;\s*(drop|delete|insert|update|shutdown)\b|\b(sleep|benchmark|pg_sleep|waitfor\s+delay)\s*\(?"
            r"|information_schema|xp_cmdshell|'\s*--|'\s*#|\bselect\b.{1,80}\bfrom\b|extractvalue\s*\(|updatexml\s*\("),
         ("uri", "body"), "CRS 942100-942440"),
    Rule("WEB-004", "XXE", "XML external entity injection", "HIGH", ("T1190",),
         rx(r"<!doctype[^>]*\[\s*<!entity|<!entity\s+\S+\s+system|system\s+['\"](file|http|ftp|php|expect):"),
         ("uri", "body"), "CRS 941xxx/XXE"),
    Rule("WEB-005", "XSS", "Cross-site scripting payload", "HIGH", ("T1059.007",),
         rx(r"<\s*script\b|javascript\s*:|\bon(error|load|mouseover|focus|click|toggle|begin)\s*=|<\s*(img|svg|iframe|body|details|video)\b[^>]*\bon\w+\s*="
            r"|document\.(cookie|location)|alert\s*\(|prompt\s*\(|<\s*iframe"), ("uri", "body", "referer"), "CRS 941100-941380"),
    Rule("WEB-006", "LFI_RFI", "Local/remote file inclusion", "HIGH", ("T1005", "T1190"),
         rx(r"/etc/(passwd|shadow|hosts|issue)|c:\\windows|win\.ini|boot\.ini|/proc/self/(environ|cmdline)"
            r"|php://(filter|input)|data://|expect://|zip://|phar://|=\s*(https?|ftp)://[^&]+\.(txt|php)\??"),
         ("uri", "body"), "CRS 930120/931100"),
    Rule("WEB-007", "PATH_TRAVERSAL", "Directory traversal sequence", "HIGH", ("T1083",),
         rx(r"(\.\.(/|\\)){2,}|(\.\.(/|\\))+(etc|windows|boot|proc|var)|%2e%2e(%2f|/|%5c)|\.\.%c0%af|\.\.%255c"),
         ("uri",), "CRS 930100-930110"),
    Rule("WEB-008", "SSRF", "Server-side request forgery to internal / metadata targets", "HIGH", ("T1090", "T1190"),
         rx(r"(url|uri|dest|redirect|target|path|next|data|feed|host|site|callback|proxy)=\s*(https?|gopher|dict|ftp|file)://"
            r"(127\.|localhost|0\.0\.0\.0|\[::1?\]|169\.254\.169\.254|metadata\.google|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)"
            r"|gopher://|dict://"), ("uri", "body"), "CRS 934110"),
    Rule("WEB-009", "CRLF_INJECTION", "HTTP response splitting / header injection", "MEDIUM", ("T1190",),
         rx(r"(%0d%0a|%0d|%0a|\r\n)\s*(set-cookie|location|content-(type|length)|x-[\w-]+)\s*:"),
         ("raw_uri",), "CRS 921130-921160"),
    Rule("WEB-010", "OPEN_REDIRECT", "Open redirect to external domain", "MEDIUM", ("T1204.001",),
         rx(r"(redirect|return|returnurl|return_to|next|url|goto|continue|dest)=\s*(https?:)?(//|%2f%2f|\\\\)(?!localhost)[\w.-]+\.\w{2,}"),
         ("uri",), "CRS 934xxx"),
    Rule("WEB-011", "DOUBLE_ENCODING", "Double URL-encoding evasion", "MEDIUM", ("T1027",),
         rx(r"%25(2e|2f|5c|27|22|3c|3e|00|0d|0a)"), ("raw_uri",), "CRS 920230"),
    Rule("WEB-012", "SCANNER_UA", "Known vulnerability scanner user-agent", "MEDIUM", ("T1595.002",),
         rx(r"sqlmap|nikto|nmap|masscan|zgrab|nuclei|acunetix|nessus|openvas|w3af|wpscan|dirbuster|gobuster|"
            r"\bdirb\b|ffuf|feroxbuster|wfuzz|hydra|arachni|skipfish|commix|xsstrike|netsparker|havij|fimap"),
         ("ua",), "CRS 913100"),
    Rule("WEB-013", "SENSITIVE_FILE_PROBE", "Probe for secrets / VCS / backup files", "MEDIUM", ("T1595.003", "T1083"),
         rx(r"/\.(env|git/(config|head)|svn/entries|htpasswd|aws/credentials|ds_store|ssh/id_rsa)\b|/wp-config\.php\.(bak|old|save)"
            r"|/(backup|db|dump|database)\.(sql|zip|tar\.gz)|/server-status|/phpinfo\.php|/actuator/(env|heapdump)"),
         ("uri",), "CRS 930130"),
    Rule("WEB-014", "NULL_BYTE", "NUL byte injection", "MEDIUM", ("T1027",), rx(r"%00|\\x00|\\0"), ("raw_uri",), "CRS 920270"),
]

THRESHOLD_RULES = {
    "RATE_ANOMALY": Rule("WEB-101", "RATE_ANOMALY", "Request rate from one IP above threshold in 60 s window",
                         "MEDIUM", ("T1499",)),
    "HIGH_ERROR_RATE": Rule("WEB-102", "HIGH_ERROR_RATE", "High 4xx/5xx ratio from one IP (forced browsing / fuzzing)",
                            "MEDIUM", ("T1595.003",)),
}


def normalise(s: str) -> str:
    if not s:
        return ""
    t = s
    for _ in range(2):
        t = unquote_plus(t)
    t = t.replace("\x00", "")
    return re.sub(r"\s+", " ", t)


@dataclass
class RuleMatch:
    rule_id: str
    name: str
    severity: str
    score: float
    mitre: tuple[str, ...]
    target: str
    evidence: str
    crs_ref: str = ""

    def as_dict(self) -> dict:
        return {"rule_id": self.rule_id, "name": self.name, "severity": self.severity, "score": self.score,
                "mitre": list(self.mitre), "target": self.target, "evidence": self.evidence, "crs_ref": self.crs_ref}


class RuleEngine:
    def __init__(self, rate_threshold: int = 120, error_rate_threshold: float = 0.5, error_min_requests: int = 15):
        self.rules = SIGNATURE_RULES
        self.rate_threshold = rate_threshold
        self.error_rate_threshold = error_rate_threshold
        self.error_min_requests = error_min_requests

    def catalogue(self) -> list[dict]:
        rows = [{"id": r.id, "name": r.name, "description": r.description, "severity": r.severity,
                 "mitre": list(r.mitre), "targets": list(r.targets), "crs_ref": r.crs_ref, "kind": "signature"}
                for r in self.rules]
        rows += [{"id": r.id, "name": r.name, "description": r.description, "severity": r.severity,
                  "mitre": list(r.mitre), "targets": ["window"], "crs_ref": "", "kind": "threshold"}
                 for r in THRESHOLD_RULES.values()]
        return rows

    def evaluate(self, req: HttpRequest, window: WindowStats | None = None) -> list[RuleMatch]:
        parts = {
            "uri": normalise(req.uri), "raw_uri": req.uri, "body": normalise(req.body),
            "ua": req.user_agent or "", "referer": normalise(req.referer),
        }
        matches: list[RuleMatch] = []
        for rule in self.rules:
            for tgt in rule.targets:
                text = parts.get(tgt) or ""
                if not text:
                    continue
                m = rule.pattern.search(text) if rule.pattern else None
                if m:
                    lo = max(m.start() - 20, 0)
                    matches.append(RuleMatch(rule.id, rule.name, rule.severity, rule.score, rule.mitre, tgt,
                                             text[lo:m.end() + 20][:160], rule.crs_ref))
                    break
        if window is not None:
            if window.request_count >= self.rate_threshold:
                r = THRESHOLD_RULES["RATE_ANOMALY"]
                matches.append(RuleMatch(r.id, r.name, r.severity, r.score, r.mitre, "window",
                                         f"{window.request_count} req / 60s"))
            err = window.error_4xx_rate + window.error_5xx_rate
            if window.request_count >= self.error_min_requests and err >= self.error_rate_threshold:
                r = THRESHOLD_RULES["HIGH_ERROR_RATE"]
                matches.append(RuleMatch(r.id, r.name, r.severity, r.score, r.mitre, "window",
                                         f"{err:.0%} errors over {window.request_count} req"))
        return matches


def rule_score(matches: list[RuleMatch]) -> float:
    """Strongest rule + small bonus for independent corroborating rules (capped at 1.0)."""
    if not matches:
        return 0.0
    s = sorted((m.score for m in matches), reverse=True)
    return min(1.0, s[0] + 0.03 * (len(s) - 1))
