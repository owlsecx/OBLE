from __future__ import annotations

import re
from typing import Any, Callable, Dict, List

from .assess import compute_grade

# ═══════════════════════════════════════════════════════════════
# ONE FORM OF THE FINDINGS FOR THE PAGE, THE COMPARISON AND THE ACCEPTED LIST
# ═══════════════════════════════════════════════════════════════


def _plain(f: Dict[str, Any]) -> Dict[str, Any]:
    return {"rule": f["check"], "severity": f["severity"], "title": f["title"], "file": "", "line": 0,
            "target": str(f.get("target") or ""), "evidence": str(f.get("evidence") or ""),
            "same": re.sub(r"(?i)rssi\S* ?-?\d*|-?\d+ dBm", "", str(f.get("evidence") or "")),
            "detail": str(f.get("detail") or ""), "fix": str(f.get("fix") or ""), "refs": " / ".join(f.get("mitre") or [])}


def findings_of(rep: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [_plain(f) for f in rep["findings"] if f["severity"] != "pass"]


def with_findings(rep: Dict[str, Any], keep: Callable[[Dict[str, Any]], bool]) -> Dict[str, Any]:
    """The report with only the findings that `keep` wants, scored again."""
    kept = [f for f in rep["findings"] if f["severity"] == "pass" or keep(_plain(f))]
    return dict(rep, findings=kept, grade=compute_grade(kept))


def head_of(rep: Dict[str, Any]) -> Dict[str, Any]:
    return {"generated": rep["timestamp"], "root": "", "score": rep["grade"]["score"], "grade": rep["grade"]["grade"],
            "targets": [[d.get("name") or "-", d["address"], d.get("vendor") or "-"] for d in rep["devices"]],
            "notes": rep.get("notes") or []}
