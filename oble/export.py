"""TXT / Markdown / JSON / CSV / SARIF exporters."""

from __future__ import annotations

from .accepted import accepted_text
from .html_report import report_to_html
import re
import json
import csv
import io
import textwrap
from typing import Any, Dict, List

from .identity import __version__, __website__
from .constants import CATEGORIES, SEVERITIES, _SARIF_LEVEL, filter_severity, mitre_str
from .devices import display_name
from .knowledge import cod_summary
from .report import _KIND_LABEL


def _jsonable(report: Dict[str, Any]) -> Dict[str, Any]:
    return json.loads(json.dumps(report, default=str))


def report_to_json(report: Dict[str, Any]) -> str:
    return json.dumps(_jsonable(report), indent=2, ensure_ascii=False)


def report_to_txt(report: Dict[str, Any], minimum: str = "info") -> str:
    buf = io.StringIO()
    w = buf.write
    g = report["grade"]
    w(f"OBLE {__version__} — Bluetooth / BLE Security Audit\n")
    w(f"Generated : {report['timestamp']} (local) / {report['timestamp_utc']} UTC\n")
    w(f"Source    : {report['source']}\nHost      : {report['host']}\n")
    w(f"Grade     : {g['grade']}  ({g['score']}/100){'  — ' + g['cap'] if g.get('cap') else ''}\n")
    w("=" * 72 + "\n\n")
    env = report.get("env") or {}
    if env.get("adapters"):
        w("LOCAL ADAPTERS\n" + "-" * 72 + "\n")
        for a in env["adapters"]:
            w(f"  {a.get('name') or 'controller'} {a.get('address')}  {a.get('vendor') or a.get('manufacturer') or ''}\n")
            w(f"    powered={a.get('powered')} discoverable={a.get('discoverable') if a.get('discoverable') is not None else a.get('iscan')} "
              f"pairable={a.get('pairable')} lmp={a.get('lmp_str') or '?'}\n")
        w("\n")
    w(f"DEVICES ({len(report['devices'])})\n" + "-" * 72 + "\n")
    for d in report["devices"]:
        w(f"  {d['address']}  {display_name(d):<24} {_KIND_LABEL.get(d['kind'], d['kind']):<7} "
          f"{d['addr_type']:<10} {(d.get('vendor') or '-')[:22]:<22} risk={d.get('risk', '-')}\n")
        if (d.get("cod") or {}).get("valid"):
            w(f"      class {d['cod']['raw']}: {cod_summary(d['cod'])}"
              f"{' [' + ', '.join(d['cod']['services']) + ']' if d['cod']['services'] else ''}\n")
    w("\nFINDINGS\n" + "-" * 72 + "\n")
    for f in filter_severity(report["findings"], minimum):
        w(f"[{f['severity'].upper():<8}] {f['title']}\n")
        w(f"    target  : {f['target']}\n")
        if f["detail"]:
            w(textwrap.fill(f["detail"], 72, initial_indent="    detail  : ",
                            subsequent_indent="              ") + "\n")
        if f["evidence"]:
            w(f"    evidence: {f['evidence']}\n")
        if f["fix"]:
            w(f"    fix     : {f['fix']}\n")
        if f["mitre"]:
            w(f"    mitre   : {mitre_str(f['mitre'])}\n")
    w("\nSUBSCORES\n" + "-" * 72 + "\n")
    for cat, (label, wt) in CATEGORIES.items():
        w(f"  {label:<26} {g['subscores'][cat]:>3}/100 (weight {wt})\n")
    for n in report.get("notes", []):
        w(f"\nnote: {n}")
    w(f"\n\nOBLE is read-only: no device was paired, connected or attacked. — {__website__}\n")
    return buf.getvalue() + accepted_text(report)


def _md_esc(s: Any) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def report_to_md(report: Dict[str, Any], minimum: str = "info") -> str:
    g = report["grade"]
    L: List[str] = [f"# OBLE Bluetooth / BLE Security Audit", "",
                    f"- **Generated:** {report['timestamp']} (UTC {report['timestamp_utc']})",
                    f"- **Source:** {_md_esc(report['source'])}",
                    f"- **Grade:** **{g['grade']}** ({g['score']}/100)"
                    + (f" — _{g['cap']}_" if g.get("cap") else ""), "",
                    "## Severity summary", "",
                    "| " + " | ".join(SEVERITIES) + " |",
                    "|" + "---|" * len(SEVERITIES),
                    "| " + " | ".join(str(g["counts"][s]) for s in SEVERITIES) + " |", ""]
    env = report.get("env") or {}
    if env.get("adapters"):
        L += ["## Local adapters", "", "| Name | Address | Vendor | Powered | Discoverable | LMP |",
              "|---|---|---|---|---|---|"]
        for a in env["adapters"]:
            L.append(f"| {_md_esc(a.get('name') or '-')} | {a.get('address')} | "
                     f"{_md_esc(a.get('vendor') or a.get('manufacturer') or '-')} | {a.get('powered')} | "
                     f"{a.get('discoverable') if a.get('discoverable') is not None else a.get('iscan')} | "
                     f"{a.get('lmp_str') or '?'} |")
        L.append("")
    L += [f"## Devices ({len(report['devices'])})", "",
          "| Address | Name | Type | Address type | Vendor | Class | RSSI | Risk |",
          "|---|---|---|---|---|---|---|---|"]
    for d in report["devices"]:
        L.append(f"| `{d['address']}` | {_md_esc(display_name(d))} | {_KIND_LABEL.get(d['kind'])} | "
                 f"{_md_esc(d['addr_type'] + (' / ' + d['addr_subtype'] if d.get('addr_subtype') else ''))} | "
                 f"{_md_esc(d.get('vendor') or '-')} | {_md_esc(cod_summary(d.get('cod') or {}) or '-')} | "
                 f"{d['rssi'] if d['rssi'] is not None else '-'} | **{d.get('risk', '-')}** |")
    L += ["", "## Findings", ""]
    for f in filter_severity(report["findings"], minimum):
        L.append(f"### [{f['severity'].upper()}] {_md_esc(f['title'])}")
        L.append(f"- **Target:** `{_md_esc(f['target'])}`")
        L.append(f"- **Category:** {CATEGORIES.get(f['category'], (f['category'],))[0]}")
        if f["detail"]:
            L.append(f"- **Detail:** {_md_esc(f['detail'])}")
        if f["evidence"]:
            L.append(f"- **Evidence:** `{_md_esc(f['evidence'])}`")
        if f["fix"]:
            L.append(f"- **Remediation:** {_md_esc(f['fix'])}")
        if f["mitre"]:
            L.append(f"- **MITRE ATT&CK:** {_md_esc(mitre_str(f['mitre']))}")
        for r in f["refs"]:
            L.append(f"- Ref: <{r}>")
        L.append("")
    L.append(f"_Generated by OBLE {__version__} ({__website__}) — read-only audit, no devices attacked._")
    return "\n".join(L) + "\n" + accepted_text(report, "md")


def report_to_csv(report: Dict[str, Any], minimum: str = "info") -> str:
    buf = io.StringIO()
    wr = csv.writer(buf)
    wr.writerow(["severity", "category", "check", "target", "title", "evidence",
                 "fix", "mitre", "refs"])
    for f in filter_severity(report["findings"], minimum):
        wr.writerow([f["severity"], f["category"], f["check"], f["target"], f["title"],
                     f["evidence"], f["fix"], ";".join(f["mitre"]), ";".join(f["refs"])])
    return buf.getvalue()


def report_to_sarif(report: Dict[str, Any], minimum: str = "info") -> str:
    ff = [f for f in filter_severity(report["findings"], minimum) if f["severity"] != "pass"]
    rules: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []
    for f in ff:
        rid = f"OBLE.{f['category']}.{f['check']}"
        if rid not in rules:
            rules[rid] = {
                "id": rid, "name": re.sub(r"[^A-Za-z0-9]", "", f["check"].title()),
                "shortDescription": {"text": f["title"][:200]},
                "fullDescription": {"text": (f["detail"] or f["title"])[:1000]},
                "help": {"text": f["fix"] or "Review the finding."},
                "properties": {"category": f["category"], "tags": ["bluetooth", "ble"] + f["mitre"],
                               "security-severity": {"critical": "9.5", "high": "7.5", "medium": "5.0",
                                                     "low": "3.0", "info": "1.0"}.get(f["severity"], "0")},
            }
            if f["refs"]:
                rules[rid]["helpUri"] = f["refs"][0]
        results.append({
            "ruleId": rid, "level": _SARIF_LEVEL.get(f["severity"], "note"),
            "message": {"text": f"{f['title']} — {f['evidence']}".strip(" —")},
            "locations": [{"logicalLocations": [{"name": f["target"], "kind": "resource",
                                                 "fullyQualifiedName": f"bluetooth://{f['target'].split()[0]}"}]}],
            "properties": {"severity": f["severity"], "mitre": f["mitre"]},
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "OBLE", "version": __version__,
                                "informationUri": f"https://{__website__}",
                                "rules": list(rules.values())}},
            "invocations": [{"executionSuccessful": True, "endTimeUtc":
                             report["timestamp_utc"].replace(" ", "T") + "Z"}],
            "results": results,
            "properties": {"grade": report["grade"]["grade"], "score": report["grade"]["score"],
                           "devices": len(report["devices"])},
        }],
    }
    return json.dumps(sarif, indent=2)


_EXPORTERS = {"txt": (report_to_txt, ".txt"), "md": (report_to_md, ".md"),
              "json": (lambda r, m="info": report_to_json(r), ".json"),
              "csv": (report_to_csv, ".csv"), "sarif": (report_to_sarif, ".sarif"),
    "html": (report_to_html, ".html"),
}


def export_report(report: Dict[str, Any], fmt: str, minimum: str = "info") -> str:
    fn, _ = _EXPORTERS.get(fmt, _EXPORTERS["txt"])
    return fn(report, minimum)
