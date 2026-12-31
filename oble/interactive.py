"""Menu actions (one function per interactive module)."""

from __future__ import annotations

from .compare import DIFF_FORMATS, compare_reports, read_report, render_diff
from .accepted import accepted_text
from .accepted import load_accepted
from .accepted import apply_accepted
from . import ui
import sys
import time
import concurrent.futures as cf
from pathlib import Path
from typing import Any, Dict, List

from .identity import __author__, __version__, __website__
from .assess import build_report
from .config import CONFIG, _CONFIG_FILE, save_config
from .constants import SEVERITIES
from .demo import run_demo, self_test
from .devices import classify_address, detect_format, display_name, live_discovery, parse_capture
from .knowledge import CLASSIC_SERVICES, COMPANY_IDS, GATT_CHARACTERISTICS, GATT_SERVICES, LMP_VERSIONS, SWEYNTOOTH_VENDORS, VULNS, is_locally_administered, lmp_capabilities, normalize_mac, oui_lookup, parse_cod, uuid_name
from .local import enumerate_adapters
from .report import render_adapters, render_device_detail, render_findings, render_grade, render_report, render_vuln
from .save import _ts, offer_export, offer_save
from .ui import C, ask, color, confirm, err, hint, info, menu_choice, ok, print_header, section, table, warn


_LAST: Dict[str, Any] = {"report": None, "raw": ""}


def _with_spinner(fn: Any, *a: Any, label: str = "working", **kw: Any) -> Any:
    t0 = time.time()
    with cf.ThreadPoolExecutor(max_workers=1) as ex:
        fut = ex.submit(fn, *a, **kw)
        frames = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
        i = 0
        while not fut.done():
            if not ui._NO_COLOR:
                sys.stdout.write(f"\r  {color(frames[i % len(frames)], C.CYAN)} "
                                 f"{color(f'{label}… {time.time()-t0:4.1f}s', C.DIM)}")
                sys.stdout.flush()
            i += 1
            time.sleep(0.1)
        if not ui._NO_COLOR:
            sys.stdout.write("\r" + " " * 60 + "\r")
        return fut.result()


def _without_accepted(rep: Dict[str, Any]) -> Dict[str, Any]:
    """Leave out what the list of the settings accepts."""
    if CONFIG.get("accept_file"):
        try:
            rep = apply_accepted(rep, load_accepted(CONFIG["accept_file"]))
        except (OSError, ValueError) as e:
            err("Accepted list not used: " + str(e))
    return dict(rep, min_severity=CONFIG.get("min_severity", "info"))


def module_adapters() -> None:
    print_header("Local Adapters & Stack (read-only)")
    env = _with_spinner(enumerate_adapters, label="querying adapters")
    rep = _without_accepted(build_report(env, None, "local adapters"))
    render_adapters(env)
    render_findings(rep, CONFIG["min_severity"], CONFIG["show_pass"])
    render_grade(rep)
    print(accepted_text(rep), end="")
    _LAST["report"] = rep
    offer_export(rep, "adapters")


def module_live_scan() -> None:
    print_header("Live Discovery (local adapter)")
    info("OBLE only lists devices the controller reports — it never pairs or connects.")
    secs = ask("Scan seconds", str(CONFIG["scan_seconds"]))
    try:
        secs_i = max(3, min(120, int(secs)))
    except ValueError:
        secs_i = int(CONFIG["scan_seconds"])
    env = _with_spinner(enumerate_adapters, label="querying adapters")
    if not env["adapters"]:
        warn("No Bluetooth adapter available — live scan is not possible on this host.")
        for n in env["notes"]:
            hint(n)
        hint("Use option [3] to paste/load captured output, or [9] for the demo.")
        return
    ds, notes, raw = _with_spinner(live_discovery, secs_i, label=f"discovering ({secs_i}s)")
    rep = _without_accepted(build_report(env, ds, f"live discovery {secs_i}s", notes))
    _LAST["report"], _LAST["raw"] = rep, raw
    render_report(rep, CONFIG["min_severity"], CONFIG["show_pass"])
    if raw and confirm("Save raw capture for later offline review?"):
        offer_save(raw, f"oble-capture-{_ts()}.txt", ask_first=False)
    offer_export(rep, "live")


def _read_multiline() -> str:
    info("Paste captured output. Finish with a line containing only 'EOF' (or Ctrl-D).")
    lines: List[str] = []
    while True:
        try:
            ln = input()
        except EOFError:
            break
        if ln.strip() == "EOF":
            break
        lines.append(ln)
    return "\n".join(lines)


def load_text(path: str) -> str:
    p = Path(path.strip().strip("'\"")).expanduser()
    if not p.is_file():
        raise FileNotFoundError(f"file not found: {p}")
    if p.stat().st_size > 20 * 1024 * 1024:
        raise ValueError("file larger than 20 MB — refusing")
    return p.read_text(encoding="utf-8", errors="replace")


def module_parse() -> None:
    print_header("Analyze Captured Scan Output (offline)")
    ch = menu_choice({"1": "Load from file", "2": "Paste into terminal"}, "Source")
    if not ch:
        return
    try:
        text = load_text(ask("Path to capture file")) if ch == "1" else _read_multiline()
    except (OSError, ValueError) as e:
        err(str(e)); return
    if not text.strip():
        err("No input."); return
    info(f"Detected format: {detect_format(text)} (mixed blocks are auto-detected)")
    ds = parse_capture(text)
    if not ds:
        warn("No Bluetooth addresses recognised in the input.")
        return
    env = None
    if confirm("Include local adapter/stack checks too?", False):
        env = _with_spinner(enumerate_adapters, label="querying adapters")
    rep = _without_accepted(build_report(env, ds, "captured output"))
    _LAST["report"] = rep
    render_report(rep, CONFIG["min_severity"], CONFIG["show_pass"])
    offer_export(rep, "capture")


def module_device_detail() -> None:
    print_header("Device Detail")
    rep = _LAST.get("report")
    if not rep or not rep["devices"]:
        warn("No devices in the last report — run a scan, parse, or the demo first.")
        return
    for i, d in enumerate(rep["devices"], 1):
        print(f"  {color(f'[{i}]', C.GREEN)} {d['address']}  {display_name(d)}")
    sel = ask("Device number or address")
    dev = None
    if sel.isdigit() and 1 <= int(sel) <= len(rep["devices"]):
        dev = rep["devices"][int(sel) - 1]
    else:
        m = normalize_mac(sel)
        dev = next((d for d in rep["devices"] if d["address"] == m), None)
    if not dev:
        err("No such device."); return
    render_device_detail(dev)
    sub = {"findings": [f for f in rep["findings"] if f["target"].startswith(dev["address"])]}
    render_findings(sub, "info", True)


def module_oui() -> None:
    print_header("OUI / Address Lookup")
    raw = ask("MAC address (or first 3 octets)")
    m = normalize_mac(raw) or normalize_mac((raw + ":00:00:00")[:17]) if raw else None
    if not m:
        err("Not a valid MAC / OUI."); return
    print_oui(m)


def print_oui(m: str) -> None:
    v = oui_lookup(m)
    print(f"  {color('Address', C.DIM)}      {m}")
    print(f"  {color('OUI', C.DIM)}          {m[:8]} → {color(v or 'not in built-in table', C.CYAN if v else C.ORANGE)}")
    print(f"  {color('Locally admin', C.DIM)} {is_locally_administered(m)}")
    for t in ("public", "random"):
        ca = classify_address(m, t)
        print(f"  {color(f'If {t}:', C.DIM):<14} {ca['subtype'] or ca['type']}  "
              f"trackable={ca['trackable']}  {color(ca['note'], C.DIM)}")
    if any(x.split()[0].lower() in (v or "").lower() for x in SWEYNTOOTH_VENDORS):
        warn("Vendor named in the SweynTooth disclosure — verify firmware.")


def module_cod() -> None:
    print_header("Class-of-Device Decoder")
    raw = ask("CoD value (hex, e.g. 0x5a020c)")
    c = parse_cod(raw)
    if not c["valid"]:
        err("Not a valid CoD."); return
    for k in ("raw", "major", "minor"):
        print(f"  {color(k, C.DIM):<14} {c[k]}")
    print(f"  {color('services', C.DIM):<14} {', '.join(c['services']) or '-'}")
    if c.get("format_warning"):
        warn(c["format_warning"])


def module_kb() -> None:
    print_header("Knowledge Base (reference)")
    ch = menu_choice({"1": "Vulnerability classes", "2": "GATT services",
                      "3": "GATT characteristics", "4": "Classic (SDP) services",
                      "5": "Company identifiers", "6": "LMP versions", "7": "Search UUID"}, "Topic")
    if ch == "1":
        for v in VULNS:
            render_vuln(v)
    elif ch in ("2", "3", "4"):
        src = {"2": GATT_SERVICES, "3": GATT_CHARACTERISTICS, "4": CLASSIC_SERVICES}[ch]
        table(["UUID", "Name"], [[f"0x{k:04X}", v] for k, v in sorted(src.items())])
    elif ch == "5":
        table(["ID", "Company"], [[f"0x{k:04X}", v] for k, v in sorted(COMPANY_IDS.items())])
    elif ch == "6":
        table(["LMP", "Version", "Security capabilities"],
              [[str(k), v, "; ".join(lmp_capabilities(k))[:60]] for k, v in LMP_VERSIONS.items()],
              max_col=64)
    elif ch == "7":
        u = ask("UUID (16-bit or 128-bit)")
        print(f"  {u} → {color(uuid_name(u), C.CYAN)}")


def module_demo() -> None:
    print_header("Demo — synthetic captured BLE / classic output")
    rep = run_demo()
    _LAST["report"] = rep
    render_report(rep, CONFIG["min_severity"], CONFIG["show_pass"])
    section("Self-test")
    for name, passed in self_test():
        (ok if passed else err)(name)
    offer_export(rep, "demo")


def module_export_last() -> None:
    print_header("Export Last Report")
    if not _LAST.get("report"):
        warn("Nothing to export yet."); return
    offer_export(_LAST["report"], "last")


def module_compare() -> None:
    print_header("Compare two reports")
    info("Two JSON reports of OBLE; a line that only moved is no difference.")
    old = ask("Older report")
    new = ask("Newer report") if old else ""
    if not new:
        err("No path entered.")
        return
    try:
        diff = compare_reports(read_report(old), read_report(new))
    except (OSError, ValueError) as e:
        err(str(e))
        return
    render_diff(diff)
    offer_save(DIFF_FORMATS["html"](diff), "oble-comparison.html")


def module_settings() -> None:
    print_header("Settings")
    info(f"Config file: {_CONFIG_FILE}")
    for k, v in CONFIG.items():
        print(f"  {color(f'{k:<17}', C.DIM)} {v}")
    print()
    key = ask("Key to change (blank = back)")
    if not key:
        return
    if key not in CONFIG:
        err("Unknown key."); return
    val = ask(f"New value for {key}", str(CONFIG[key]))
    cur = CONFIG[key]
    try:
        if isinstance(cur, bool):
            nv: Any = val.lower() in ("1", "true", "yes", "y", "on")
        elif isinstance(cur, int):
            nv = int(val)
        elif isinstance(cur, float):
            nv = float(val)
        else:
            nv = val
    except ValueError:
        err("Invalid value."); return
    if key == "min_severity" and nv not in SEVERITIES:
        err(f"Must be one of {', '.join(SEVERITIES)}"); return
    CONFIG[key] = nv
    if save_config(CONFIG):
        ok(f"{key} = {nv} (saved)")


def module_about() -> None:
    print_header("About OBLE")
    for ln in [
        f"OBLE {__version__}   (GPL-3.0 License)",
        f"Author: {__author__}   Website: {__website__}",
        "",
        "Read-only Bluetooth / BLE security auditor. OBLE enumerates local adapters,",
        "parses passive discovery output, decodes Class-of-Device, resolves OUI vendors,",
        "analyses BLE address privacy and grades the exposure of devices and the local",
        "stack against a built-in knowledge base of Bluetooth vulnerability classes.",
        "",
        "ETHICS: OBLE never pairs, connects, injects, fuzzes or attacks devices and",
        "performs no internet/network calls. Audit only equipment you own or are",
        "explicitly authorised to assess.",
    ]:
        print("  " + color(ln, C.WHITE if ln else C.DIM))
