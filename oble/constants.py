"""Severity model, categories and the finding() factory."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from .ui import C, color


SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]


_SEV_PENALTY: Dict[str, int] = {
    "critical": 40, "high": 20, "medium": 9, "low": 3, "info": 0, "pass": 0,
}


_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE, "pass": C.GREEN,
}


_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]", "pass": "[✔]",
}


_SARIF_LEVEL: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning",
    "low": "note", "info": "note", "pass": "none",
}


CATEGORIES: Dict[str, Tuple[str, int]] = {
    "adapter":   ("Local Adapter / Stack",   25),
    "exposure":  ("Discoverability",          15),
    "pairing":   ("Pairing / MITM",           20),
    "privacy":   ("Address Privacy",          12),
    "vuln":      ("Known Vulnerabilities",    18),
    "sensitive": ("Sensitive Device Types",   10),
}


def finding(category: str, check: str, severity: str, title: str,
            detail: str = "", fix: str = "", evidence: str = "",
            target: str = "local", mitre: Optional[List[str]] = None,
            refs: Optional[List[str]] = None) -> Dict[str, Any]:
    if severity not in _SEV_PENALTY:
        severity = "info"
    return {
        "category": category, "check": check, "severity": severity,
        "title": title, "detail": detail, "fix": fix, "evidence": evidence,
        "target": target, "mitre": list(mitre or []), "refs": list(refs or []),
    }


def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))


def sev_rank(sev: str) -> int:
    """Higher = more severe. pass=0 … critical=5."""
    try:
        return len(SEVERITIES) - 1 - SEVERITIES.index(sev)
    except ValueError:
        return 0


def filter_severity(findings: List[Dict[str, Any]], minimum: str) -> List[Dict[str, Any]]:
    m = sev_rank(minimum)
    keep_pass = minimum in ("info", "pass")
    return [f for f in findings if sev_rank(f["severity"]) >= m
            or (keep_pass and f["severity"] == "pass")]


MITRE: Dict[str, str] = {
    "T1011.001": "Exfiltration Over Other Network Medium: Exfiltration Over Bluetooth",
    "T1120":     "Peripheral Device Discovery",
    "T1200":     "Hardware Additions",
    "T1210":     "Exploitation of Remote Services",
    "T1557":     "Adversary-in-the-Middle",
    "T1056.001": "Input Capture: Keylogging",
    "T1430":     "Location Tracking (Mobile)",
    "T1040":     "Network Sniffing",
    "T1499":     "Endpoint Denial of Service",
    "T1068":     "Exploitation for Privilege Escalation",
    "T1078":     "Valid Accounts (pre-paired / trusted peers)",
    "T1595":     "Active Scanning",
}


def mitre_str(tags: List[str]) -> str:
    return ", ".join(f"{t} ({MITRE.get(t, '?')})" for t in tags)
