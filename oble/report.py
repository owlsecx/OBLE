"""Terminal rendering of adapters, devices, findings and the grade."""

from __future__ import annotations

from .accepted import accepted_text
import textwrap
from typing import Any, Dict, List

from .assess import grade_color
from .constants import CATEGORIES, SEVERITIES, _SEV_COLOR, filter_severity, mitre_str, sev_label, sev_rank
from .devices import display_name
from .knowledge import cod_summary, company_name, lmp_capabilities, uuid_name
from .ui import C, color, hint, print_header, section, table


def score_bar(score: float, width: int = 20) -> str:
    filled = int(width * max(0, min(100, score)) / 100)
    clr = C.GREEN if score >= 75 else C.YELLOW if score >= 50 else C.RED
    return color("█" * filled, clr) + color("░" * (width - filled), C.DIM)


def _yn_s(v: Any) -> str:
    if v is None:
        return color("?", C.DIM)
    return color("yes", C.GREEN) if v else color("no", C.DIM)


def render_adapters(env: Dict[str, Any]) -> None:
    section("Local Bluetooth Adapters")
    ads = env.get("adapters", [])
    if not ads:
        print(f"  │ {color('No Bluetooth adapter available on this host.', C.ORANGE)}")
    for a in ads:
        print(f"  │ {color(a.get('name') or 'controller', C.BOLD + C.CYAN)}  "
              f"{color(a.get('address') or '??', C.WHITE)}  "
              f"{color(a.get('vendor') or a.get('manufacturer') or '', C.DIM)}")
        rows = [
            ["Bus / type", f"{a.get('bus') or '-'} / {a.get('type') or '-'}"],
            ["Local name", a.get("local_name") or a.get("alias") or "-"],
            ["Class", cod_summary(a.get("cod") or {}) or "-"],
            ["Powered / UP", f"{_yn_s(a.get('powered'))} / {_yn_s(a.get('up'))}"],
            ["Discoverable", f"{_yn_s(a.get('discoverable') if a.get('discoverable') is not None else a.get('iscan'))}"
                             f"  timeout={a.get('discoverable_timeout') if a.get('discoverable_timeout') is not None else '?'}"],
            ["Pairable", _yn_s(a.get("pairable"))],
            ["Connectable", _yn_s(a.get("pscan"))],
            ["HCI / LMP", f"{a.get('hci_version') if a.get('hci_version') is not None else '?'} / "
                          f"{a.get('lmp_str') or '?'}"],
            ["Manufacturer", a.get("manufacturer") or "-"],
            ["rfkill soft/hard", f"{_yn_s(a.get('rfkill_soft'))} / {_yn_s(a.get('rfkill_hard'))}"],
            ["Sources", ", ".join(a.get("sources", [])) or "-"],
        ]
        for k, v in rows:
            print(f"  │   {color(f'{k:<17}', C.DIM)} {v}")
        if a.get("lmp_version") is not None:
            for cap in lmp_capabilities(a["lmp_version"]):
                print(f"  │   {color('✔', C.GREEN)} {color(cap, C.DIM)}")
    ver = env.get("versions", {})
    if ver:
        print(f"  │ {color('Stack', C.DIM)}: {ver.get('os', '?')} kernel {ver.get('kernel', '?')}"
              f"  BlueZ {ver.get('bluez') or 'n/a'}")
    tools = env.get("tools", {})
    if tools:
        have = [t for t, p in tools.items() if p]
        miss = [t for t, p in tools.items() if not p]
        print(f"  │ {color('Tools present', C.DIM)}: {', '.join(have) or 'none'}")
        if miss:
            print(f"  │ {color('Tools missing', C.DIM)}: {color(', '.join(miss), C.DIM)}")
    for n in env.get("notes", []):
        print(f"  │ {color('note:', C.ORANGE)} {color(n, C.DIM)}")
    print("  └" + "─" * 40)


def addr_short(d: Dict[str, Any]) -> str:
    st = d.get("addr_subtype", "")
    if "static" in st:
        return "random-static"
    if "resolvable" in st and "non" not in st:
        return "random-RPA"
    if "non-resolvable" in st:
        return "random-NRPA"
    return d.get("addr_type") or "unknown"


_KIND_LABEL = {"classic": "BR/EDR", "ble": "BLE", "dual": "Dual", "unknown": "?"}


def render_devices(devices: List[Dict[str, Any]]) -> None:
    section(f"Discovered Devices ({len(devices)})")
    if not devices:
        print(f"  │ {color('No devices.', C.DIM)}")
        return
    rows = []
    for d in sorted(devices, key=lambda x: (-sev_rank(x.get("risk", "pass")),
                                            -(x["rssi"] if x["rssi"] is not None else -999))):
        risk = d.get("risk", "pass")
        rows.append([
            color(d["address"], C.WHITE),
            display_name(d)[:26],
            _KIND_LABEL.get(d["kind"], d["kind"]),
            addr_short(d),
            (d.get("vendor") or "-")[:22],
            (cod_summary(d.get("cod") or {}) or "-")[:30],
            str(d["rssi"]) if d["rssi"] is not None else "-",
            color(risk.upper(), _SEV_COLOR.get(risk, C.WHITE)),
        ])
    table(["Address", "Name", "Type", "Addr", "Vendor", "Class", "RSSI", "Risk"], rows, max_col=32)


def render_device_detail(d: Dict[str, Any]) -> None:
    section(f"{d['address']}  {display_name(d)}")
    cod = d.get("cod") or {}
    lines = [
        ("Transport", _KIND_LABEL.get(d["kind"], d["kind"])),
        ("Address type", f"{d['addr_type']} {('(' + d['addr_subtype'] + ')') if d.get('addr_subtype') else ''}"),
        ("Trackable", d.get("trackable", "?") + (f" — {d['addr_note']}" if d.get("addr_note") else "")),
        ("OUI vendor", d.get("vendor") or "-"),
        ("Class of Device", f"{cod.get('raw', '-')}  {cod_summary(cod)}"),
        ("CoD services", ", ".join(cod.get("services", [])) or "-"),
        ("RSSI / TX", f"{d['rssi'] if d['rssi'] is not None else '-'} dBm / "
                      f"{d['tx_power'] if d['tx_power'] is not None else '-'} dBm"),
        ("Paired/Trusted", f"{_yn_s(d.get('paired'))} / {_yn_s(d.get('trusted'))}"),
        ("Legacy pairing", _yn_s(d.get("legacy_pairing"))),
        ("Company IDs", ", ".join(f"0x{c:04X} {company_name(c)}" for c in d.get("manufacturer_ids", [])) or "-"),
        ("Modalias", d.get("modalias") or "-"),
        ("Seen via", ", ".join(d.get("sources", []))),
    ]
    for k, v in lines:
        print(f"  │ {color(f'{k:<16}', C.DIM)} {v}")
    for u in d.get("uuids", []):
        print(f"  │ {color('UUID', C.DIM):<16} {u}  {color(uuid_name(u), C.CYAN)}")


def render_findings(report: Dict[str, Any], minimum: str = "info",
                    show_pass: bool = True) -> None:
    ff = filter_severity(report["findings"], minimum)
    if not show_pass:
        ff = [f for f in ff if f["severity"] != "pass"]
    section(f"Findings ({len(ff)})")
    if not ff:
        print(f"  │ {color('No findings at or above ' + minimum, C.GREEN)}")
    for f in ff:
        print(f"  │ {sev_label(f['severity'])} {color(f['title'], C.WHITE)}")
        print(f"  │      {color('target:', C.DIM)} {color(f['target'], C.CYAN)}"
              f"   {color('[' + CATEGORIES.get(f['category'], (f['category'], 0))[0] + ']', C.DIM)}")
        if f["severity"] not in ("pass",):
            if f["detail"]:
                for ln in textwrap.wrap(f["detail"], 88):
                    print(f"  │      {color(ln, C.DIM)}")
            if f["evidence"]:
                print(f"  │      {color('evidence:', C.DIM)} {f['evidence']}")
            if f["fix"]:
                print(f"  │      {color('fix:', C.GREEN)} {f['fix']}")
            if f["mitre"]:
                print(f"  │      {color('MITRE:', C.MAGENTA)} {', '.join(f['mitre'])}")
    print("  └" + "─" * 40)


def render_grade(report: Dict[str, Any]) -> None:
    g = report["grade"]
    section("Risk Grade")
    print(f"  │ Overall: {color(g['grade'], C.BOLD)} → {grade_color(g['grade'])}   "
          f"score {g['score']}/100  {score_bar(g['score'])}")
    if g.get("cap"):
        print(f"  │ {color('cap: ' + g['cap'], C.ORANGE)}")
    for cat, (label, w) in CATEGORIES.items():
        s = g["subscores"][cat]
        print(f"  │   {label:<24} {score_bar(s, 16)} {s:>3}  {color(f'w{w}', C.DIM)}")
    c = g["counts"]
    print("  │ " + "  ".join(color(f"{k}:{c[k]}", _SEV_COLOR[k]) for k in SEVERITIES))
    print("  └" + "─" * 40)


def top_actions(report: Dict[str, Any], n: int = 5) -> List[Dict[str, Any]]:
    seen, out = set(), []
    for f in report["findings"]:
        if f["severity"] in ("pass", "info") or not f["fix"]:
            continue
        key = (f["check"], f["fix"])
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
        if len(out) >= n:
            break
    return out


def render_report(report: Dict[str, Any], minimum: str = "info", show_pass: bool = True) -> None:
    print_header(f"OBLE Report — {report['source']}  ({report['timestamp']})")
    if report.get("env") and (report["env"].get("adapters") or report["env"].get("notes")):
        render_adapters(report["env"])
    render_devices(report["devices"])
    render_findings(report, minimum, show_pass)
    render_grade(report)
    top = top_actions(report)
    if top:
        section("Top Priority Remediation")
        for i, f in enumerate(top, 1):
            print(f"  │ {i}. {sev_label(f['severity'])} {f['fix']}")
        print("  └" + "─" * 40)
    for n in report.get("notes", []):
        hint(n)
    print(accepted_text(report), end="")


def render_vuln(v: Dict[str, Any]) -> None:
    section(f"{v['name']}  ({v['year']})  {sev_label(v['severity'])}")
    print(f"  │ {color('Transport:', C.DIM)} {v['transport']}")
    if v["cves"]:
        print(f"  │ {color('CVEs:', C.DIM)} {', '.join(v['cves'])}")
    for label, key in (("What", "description"), ("Affected", "affected"), ("Mitigation", "mitigation")):
        print(f"  │ {color(label + ':', C.YELLOW)}")
        for ln in textwrap.wrap(v[key], 84):
            print(f"  │    {ln}")
    print(f"  │ {color('MITRE:', C.MAGENTA)} {mitre_str(v['mitre'])}")
    for r in v["refs"]:
        print(f"  │ {color('ref:', C.DIM)} {color(r, C.BLUE)}")
    print("  └" + "─" * 40)
