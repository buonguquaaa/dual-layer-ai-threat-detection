"""Shared score -> severity scale and MITRE ATT&CK catalogue used by both sensors."""
from __future__ import annotations

from dataclasses import dataclass

# One severity scale for the whole platform (web spec: HIGH >= 0.70, MEDIUM 0.50-0.69, LOW < 0.50;
# CRITICAL >= 0.90 is reserved for corroborated detections).
CRITICAL_T, HIGH_T, MEDIUM_T = 0.90, 0.70, 0.50


def severity_from_score(score: float) -> str:
    if score >= CRITICAL_T:
        return "CRITICAL"
    if score >= HIGH_T:
        return "HIGH"
    if score >= MEDIUM_T:
        return "MEDIUM"
    return "LOW"


def clamp01(x: float) -> float:
    return float(min(1.0, max(0.0, x)))


@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    tactic: str

    def as_dict(self) -> dict:
        return {"id": self.id, "name": self.name, "tactic": self.tactic,
                "url": f"https://attack.mitre.org/techniques/{self.id.replace('.', '/')}/"}


MITRE: dict[str, Technique] = {t.id: t for t in [
    Technique("T1046", "Network Service Discovery", "Discovery"),
    Technique("T1595", "Active Scanning", "Reconnaissance"),
    Technique("T1595.002", "Active Scanning: Vulnerability Scanning", "Reconnaissance"),
    Technique("T1595.003", "Active Scanning: Wordlist Scanning", "Reconnaissance"),
    Technique("T1498", "Network Denial of Service", "Impact"),
    Technique("T1499", "Endpoint Denial of Service", "Impact"),
    Technique("T1110", "Brute Force", "Credential Access"),
    Technique("T1110.001", "Brute Force: Password Guessing", "Credential Access"),
    Technique("T1068", "Exploitation for Privilege Escalation", "Privilege Escalation"),
    Technique("T1190", "Exploit Public-Facing Application", "Initial Access"),
    Technique("T1189", "Drive-by Compromise", "Initial Access"),
    Technique("T1059", "Command and Scripting Interpreter", "Execution"),
    Technique("T1059.007", "Command and Scripting Interpreter: JavaScript", "Execution"),
    Technique("T1203", "Exploitation for Client Execution", "Execution"),
    Technique("T1083", "File and Directory Discovery", "Discovery"),
    Technique("T1005", "Data from Local System", "Collection"),
    Technique("T1090", "Proxy", "Command and Control"),
    Technique("T1071", "Application Layer Protocol", "Command and Control"),
    Technique("T1071.001", "Application Layer Protocol: Web Protocols", "Command and Control"),
    Technique("T1027", "Obfuscated Files or Information", "Defense Evasion"),
    Technique("T1204.001", "User Execution: Malicious Link", "Execution"),
    Technique("T1105", "Ingress Tool Transfer", "Command and Control"),
    Technique("T1571", "Non-Standard Port", "Command and Control"),
]}


def mitre_list(*ids: str) -> list[dict]:
    seen, out = set(), []
    for i in ids:
        if i and i in MITRE and i not in seen:
            seen.add(i)
            out.append(MITRE[i].as_dict())
    return out
