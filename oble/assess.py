"""Adapter / stack / device assessment and risk grading."""

from __future__ import annotations

import re
import platform
from typing import Any, Dict, List, Optional, Tuple

from .identity import __version__
from .config import CONFIG
from .constants import CATEGORIES, SEVERITIES, _SEV_PENALTY, finding, sev_rank
from .devices import DeviceSet, display_name
from .knowledge import CLASSIC_SERVICES, GATT_CHARACTERISTICS, GATT_SERVICES, LMP_VERSIONS, SENSITIVE_CHARACTERISTICS, SENSITIVE_KEYWORDS, SWEYNTOOTH_VENDORS, VULN_BY_ID, VULN_NAME_PATTERNS, cod_summary, lmp_capabilities, uuid16
from .ui import C, color, stamp


def assess_adapter(a: Dict[str, Any], env: Dict[str, Any]) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    tgt = f"{a.get('name') or 'adapter'} {a.get('address') or ''}".strip()
    ver = env.get("versions", {})
    conf = env.get("bluez_conf", {})
    main = conf.get("main.conf", {}).get("General", {})
    inp = conf.get("input.conf", {}).get("General", {})

    discoverable = a.get("discoverable") or a.get("iscan")
    if discoverable:
        to = a.get("discoverable_timeout")
        if to == 0:
            ff.append(finding("exposure", "adapter-discoverable-always", "high",
                              "Adapter is discoverable with no timeout (always-on)",
                              "Any device in range can enumerate the adapter's address, name "
                              "and class at any time, enabling tracking and targeting.",
                              "bluetoothctl discoverable off; set DiscoverableTimeout = 180 in "
                              "/etc/bluetooth/main.conf.", f"discoverable=yes timeout={to}",
                              tgt, ["T1120", "T1430"]))
        else:
            ff.append(finding("exposure", "adapter-discoverable", "medium",
                              "Adapter is currently discoverable",
                              f"Inquiry scan is enabled (timeout {to if to is not None else 'unknown'}s).",
                              "Only enable discoverability while pairing.",
                              "discoverable=yes / ISCAN", tgt, ["T1120"]))
    elif a.get("discoverable") is False or a.get("iscan") is False:
        ff.append(finding("exposure", "adapter-not-discoverable", "pass",
                          "Adapter is not discoverable", target=tgt))
    if a.get("pairable") and a.get("pairable_timeout") == 0 and discoverable:
        ff.append(finding("pairing", "adapter-pairable-open", "medium",
                          "Adapter is pairable indefinitely while discoverable",
                          "Unsolicited pairing requests can be received at any time.",
                          "Set PairableTimeout in main.conf and disable pairable mode when idle.",
                          "pairable=yes timeout=0", tgt, ["T1557"]))
    if a.get("pscan") and not discoverable:
        ff.append(finding("exposure", "adapter-connectable", "info",
                          "Adapter is connectable (page scan) but hidden",
                          "Bonded peers can reconnect; address is still reachable by anyone "
                          "who already knows it (BlueBorne-class attacks need only this).",
                          "Turn Bluetooth off when not needed.", "PSCAN", tgt))
    if a.get("lmp_version") is not None:
        lv = a["lmp_version"]
        lstr = LMP_VERSIONS.get(lv, str(lv))
        if lv < 4:
            ff.append(finding("pairing", "adapter-no-ssp", "high",
                              f"Controller is Bluetooth {lstr} — no Secure Simple Pairing",
                              "Pre-2.1 controllers only support PIN legacy pairing, which is "
                              "crackable offline from a sniffed pairing.",
                              "Replace the adapter with a Bluetooth 5.x controller.",
                              f"LMP {lstr}", tgt, ["T1557", "T1040"]))
        elif lv < 8:
            ff.append(finding("pairing", "adapter-no-lesc", "medium",
                              f"Controller is Bluetooth {lstr} — no LE Secure Connections",
                              "LE links fall back to LE Legacy pairing (crackable with crackle).",
                              "Prefer a ≥ 4.2 (ideally 5.x) controller.", f"LMP {lstr}", tgt,
                              ["T1557"], [VULN_BY_ID["MITM-JUSTWORKS"]["refs"][0]]))
        if lv < 10:
            ff.append(finding("vuln", "adapter-knob-exposure", "low",
                              f"Controller predates Core 5.1 — verify KNOB (CVE-2019-9506) firmware fix",
                              VULN_BY_ID["KNOB"]["description"], VULN_BY_ID["KNOB"]["mitigation"],
                              f"LMP {lstr}", tgt, VULN_BY_ID["KNOB"]["mitre"],
                              VULN_BY_ID["KNOB"]["refs"]))
        if lv >= 8:
            ff.append(finding("pairing", "adapter-modern", "pass",
                              f"Controller supports Bluetooth {lstr} security features",
                              "; ".join(lmp_capabilities(lv)), target=tgt))
    lm = (a.get("link_mode") or "").upper()
    if lm:
        if "AUTH" not in lm and "ENCRYPT" not in lm:
            ff.append(finding("pairing", "adapter-linkmode", "low",
                              "HCI link mode does not require AUTH/ENCRYPT",
                              "Security is left to the host (BlueZ security manager); legacy "
                              "devices may establish unauthenticated links.",
                              "Ensure BlueZ enforces security (default with SSP); avoid "
                              "'hciconfig noauth'.", f"Link mode: {a['link_mode']}", tgt))
    name = a.get("local_name") or a.get("alias") or ""
    if name and re.search(r"(laptop|desktop|pc|-pc$|s-|'s |macbook|thinkpad|\b[a-z]+\.[a-z]+\b)", name, re.I):
        ff.append(finding("privacy", "adapter-name-leak", "low",
                          "Adapter name may disclose owner / host identity",
                          f"Advertised name '{name}' is visible to every scanner while discoverable.",
                          "Set a neutral Name in /etc/bluetooth/main.conf.", f"Name: {name}", tgt,
                          ["T1430"]))
    if a.get("rfkill_hard"):
        ff.append(finding("adapter", "rfkill-hard", "pass",
                          "Bluetooth radio is hard-blocked (rfkill)", target=tgt))
    elif a.get("rfkill_soft"):
        ff.append(finding("adapter", "rfkill-soft", "pass",
                          "Bluetooth radio is soft-blocked (rfkill)", target=tgt))
    elif a.get("powered") or a.get("up"):
        ff.append(finding("adapter", "radio-on", "info",
                          "Bluetooth radio is powered on",
                          "Attack surface exists while the radio is on.",
                          "Power off Bluetooth when not in use (rfkill block bluetooth).",
                          "powered=yes", tgt))
    return ff


def assess_stack(env: Dict[str, Any]) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    ver = env.get("versions", {})
    kt, bt = ver.get("kernel_t") or (), ver.get("bluez_t") or ()
    has_adapter = bool(env.get("adapters"))
    if not has_adapter:
        ff.append(finding("adapter", "no-adapter", "pass",
                          "No local Bluetooth adapter — no local radio attack surface",
                          target="local stack"))
    if ver.get("os") == "Linux" and kt:
        if kt < (4, 14):
            v = VULN_BY_ID["BLUEBORNE"]
            ff.append(finding("vuln", "kernel-blueborne", "critical" if has_adapter else "medium",
                              f"Kernel {ver['kernel']} predates BlueBorne fixes",
                              v["description"], v["mitigation"], f"kernel {ver['kernel']}",
                              "local stack", v["mitre"], v["refs"]))
        if kt < (5, 9):
            v = VULN_BY_ID["BLEEDINGTOOTH"]
            ff.append(finding("vuln", "kernel-bleedingtooth", "high" if has_adapter else "low",
                              f"Kernel {ver['kernel']} < 5.9 — verify BleedingTooth backports",
                              v["description"], v["mitigation"], f"kernel {ver['kernel']}",
                              "local stack", v["mitre"], v["refs"]))
        else:
            ff.append(finding("vuln", "kernel-bleedingtooth", "pass",
                              f"Kernel {ver['kernel']} includes BleedingTooth fixes",
                              target="local stack"))
    if bt:
        if bt < (5, 51):
            v = VULN_BY_ID["KNOB"]
            ff.append(finding("vuln", "bluez-knob", "medium",
                              f"BlueZ {ver['bluez']} < 5.51 — minimum encryption key size not enforced",
                              v["description"], v["mitigation"], f"bluez {ver['bluez']}",
                              "local stack", v["mitre"], v["refs"]))
        if bt < (5, 71):
            v = VULN_BY_ID["HID-INJECT"]
            ff.append(finding("vuln", "bluez-hid-inject", "high" if has_adapter else "medium",
                              f"BlueZ {ver['bluez']} < 5.71 — unauthenticated HID injection (CVE-2023-45866)",
                              v["description"], v["mitigation"], f"bluez {ver['bluez']}",
                              "local stack", v["mitre"], v["refs"]))
        else:
            ff.append(finding("vuln", "bluez-version", "pass",
                              f"BlueZ {ver['bluez']} is current enough for known HID/KNOB fixes",
                              target="local stack"))
    conf = env.get("bluez_conf", {})
    if conf.get("present"):
        g = conf.get("main.conf", {}).get("General", {})
        pol = conf.get("main.conf", {}).get("Policy", {})
        i = conf.get("input.conf", {}).get("General", {})
        dto = g.get("DiscoverableTimeout")
        if dto is not None and dto.strip() == "0":
            ff.append(finding("exposure", "conf-discoverable-timeout", "medium",
                              "main.conf: DiscoverableTimeout = 0 (never expires)",
                              "Once made discoverable the adapter stays discoverable forever.",
                              "Set DiscoverableTimeout = 180.", "DiscoverableTimeout = 0",
                              "/etc/bluetooth/main.conf", ["T1120"]))
        if g.get("AlwaysPairable", "").lower() == "true":
            ff.append(finding("pairing", "conf-always-pairable", "medium",
                              "main.conf: AlwaysPairable = true",
                              "Pairing is accepted without an agent explicitly enabling it.",
                              "Set AlwaysPairable = false.", "AlwaysPairable = true",
                              "/etc/bluetooth/main.conf", ["T1557"]))
        if g.get("JustWorksRepairing", "").lower() in ("always", "confirm"):
            sev = "high" if g["JustWorksRepairing"].lower() == "always" else "low"
            ff.append(finding("pairing", "conf-justworks-repair", sev,
                              f"main.conf: JustWorksRepairing = {g['JustWorksRepairing']}",
                              "Re-pairing of an existing bond via Just Works allows a spoofed "
                              "peer to replace the stored key (BIAS-style impersonation).",
                              "Set JustWorksRepairing = never.",
                              f"JustWorksRepairing = {g['JustWorksRepairing']}",
                              "/etc/bluetooth/main.conf", ["T1557", "T1078"]))
        priv = g.get("Privacy", "").lower()
        if priv in ("", "off", "false"):
            ff.append(finding("privacy", "conf-privacy-off", "low",
                              "main.conf: LE Privacy is off (default)",
                              "The adapter advertises with its static public address, which "
                              "makes the host trackable over BLE.",
                              "Set Privacy = device (or network) to use RPAs.",
                              f"Privacy = {priv or '(unset)'}", "/etc/bluetooth/main.conf",
                              ["T1430"]))
        else:
            ff.append(finding("privacy", "conf-privacy-on", "pass",
                              f"main.conf: LE Privacy = {priv}", target="/etc/bluetooth/main.conf"))
        sc = g.get("SecureConnections", "").lower()
        if sc == "off":
            ff.append(finding("pairing", "conf-sc-off", "high",
                              "main.conf: SecureConnections = off",
                              "Disables P-256 Secure Connections; links use legacy crypto.",
                              "Set SecureConnections = on (or only).", "SecureConnections = off",
                              "/etc/bluetooth/main.conf", ["T1557"]))
        elif sc == "only":
            ff.append(finding("pairing", "conf-sc-only", "pass",
                              "main.conf: SecureConnections = only (BIAS/KNOB hardening)",
                              target="/etc/bluetooth/main.conf"))
        if pol.get("AutoEnable", "").lower() == "true":
            ff.append(finding("adapter", "conf-autoenable", "low",
                              "main.conf: AutoEnable = true (radio powered at boot)",
                              "Bluetooth comes up automatically, even when not needed.",
                              "Set AutoEnable = false on servers / hardened hosts.",
                              "AutoEnable = true", "/etc/bluetooth/main.conf"))
        cbo = i.get("ClassicBondedOnly", "")
        if cbo.lower() == "false":
            v = VULN_BY_ID["HID-INJECT"]
            ff.append(finding("vuln", "conf-classic-bonded-only", "high",
                              "input.conf: ClassicBondedOnly = false",
                              "Unbonded HID devices may connect and inject keystrokes.",
                              "Set ClassicBondedOnly = true.", "ClassicBondedOnly = false",
                              "/etc/bluetooth/input.conf", v["mitre"], v["refs"]))
        elif cbo.lower() == "true":
            ff.append(finding("vuln", "conf-classic-bonded-only", "pass",
                              "input.conf: ClassicBondedOnly = true",
                              target="/etc/bluetooth/input.conf"))
    return ff


def _sensitive_match(d: Dict[str, Any]) -> List[Tuple[str, str]]:
    hits: List[Tuple[str, str]] = []
    name = display_name(d)
    for rx, cat, sev in SENSITIVE_KEYWORDS:
        if re.search(rx, name, re.I):
            hits.append((cat, sev))
    cod = d.get("cod") or {}
    if cod.get("major_id") == 0x09:
        hits.append((f"health device ({cod.get('minor')})", "high"))
    if cod.get("major_id") == 0x05 and "Keyboard" in (cod.get("minor") or ""):
        hits.append(("keyboard (CoD peripheral)", "medium"))
    for u in d.get("uuids", []):
        v = uuid16(u)
        if v in (0x1808, 0x1810, 0x1822, 0x181F, 0x183A, 0x1809, 0x1854):
            hits.append((f"medical GATT service ({GATT_SERVICES.get(v)})", "high"))
        elif v in (0x1812, 0x1124):
            hits.append(("HID input device (keystrokes)", "medium"))
        elif v == 0x112D:
            hits.append(("SIM Access profile (cellular credentials)", "high"))
        elif v in (0x112F, 0x1130, 0x1132, 0x1134):
            hits.append(("phonebook / message access (PII)", "medium"))
    seen: Dict[str, str] = {}
    for cat, sev in hits:
        if cat not in seen or sev_rank(sev) > sev_rank(seen[cat]):
            seen[cat] = sev
    return list(seen.items())


def assess_device(d: Dict[str, Any]) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    tgt = f"{d['address']} ({display_name(d)})"
    cod = d.get("cod") or {}
    near = d.get("rssi") is not None and d["rssi"] >= int(CONFIG.get("rssi_near", -60))
    classic = d["kind"] in ("classic", "dual")
    ble = d["kind"] in ("ble", "dual")
    sens = _sensitive_match(d)

    # — discoverability —
    if classic and (cod.get("valid") or "hcitool" in d["sources"]):
        sev = "medium" if sens else "low"
        ff.append(finding("exposure", "dev-discoverable", sev,
                          "Classic device answered inquiry (discoverable + connectable)",
                          "The device responds to inquiry scans, revealing its permanent "
                          "BD_ADDR, name and Class of Device to any nearby scanner.",
                          "Disable discoverable mode except while pairing; check vendor "
                          "settings for 'visible to all nearby devices'.",
                          f"CoD {cod.get('raw', 'n/a')} via {','.join(d['sources'])}",
                          tgt, ["T1120"]))
    if cod.get("limited_discoverable"):
        ff.append(finding("exposure", "dev-limited-disc", "info",
                          "Device is in Limited Discoverable mode (temporary)", target=tgt))

    # — pairing —
    if d.get("legacy_pairing"):
        v = VULN_BY_ID["MITM-JUSTWORKS"]
        ff.append(finding("pairing", "dev-legacy-pairing", "high",
                          "Device uses legacy (pre-SSP) PIN pairing",
                          "Legacy PIN pairing derives the link key from a short PIN and can "
                          "be cracked offline from a sniffed pairing exchange.",
                          "Replace or update the device to support Secure Simple Pairing / "
                          "Secure Connections; change default PINs.",
                          "LegacyPairing: yes", tgt, v["mitre"], v["refs"]))
    noio = cod.get("major_id") in (0x04, 0x07, 0x08) or \
        any(k in (d.get("icon") or "") for k in ("audio", "headset", "headphone")) or \
        re.search(r"(tag|beacon|sensor|bulb|light|plug|tracker)", display_name(d), re.I)
    if noio and (d.get("paired") or d.get("bonded")):
        ff.append(finding("pairing", "dev-justworks", "low",
                          "Bonded device likely paired via Just Works (no I/O capability)",
                          "Devices without display/keyboard cannot perform numeric comparison "
                          "or passkey entry, so the bond offers no MITM protection.",
                          "Pair only in a controlled RF environment; prefer OOB/NFC pairing "
                          "if the vendor supports it.", "no-IO device class", tgt, ["T1557"]))
    if d.get("trusted") and not d.get("paired") and not d.get("bonded"):
        ff.append(finding("pairing", "dev-trusted-unpaired", "medium",
                          "Device is trusted but not paired/bonded",
                          "BlueZ will accept connections from this address without "
                          "authorisation prompts, yet no link key authenticates it — an "
                          "attacker spoofing the address may be auto-accepted.",
                          f"bluetoothctl untrust {d['address']}", "Trusted: yes, Paired: no",
                          tgt, ["T1078", "T1557"]))
    if d.get("paired") and d.get("connected") is False and d.get("trusted") and classic:
        v = VULN_BY_ID["BIAS"]
        ff.append(finding("vuln", "dev-bias-bond", "info",
                          "Stored BR/EDR bond — BIAS impersonation applies to unpatched peers",
                          v["description"], v["mitigation"], "Paired+Trusted (BR/EDR)", tgt,
                          v["mitre"], v["refs"]))
    if d.get("blocked"):
        ff.append(finding("pairing", "dev-blocked", "pass",
                          "Device is blocked by the local host", target=tgt))

    # — address privacy —
    if ble and d["addr_type"].startswith("random") and "static" in d.get("addr_subtype", ""):
        ff.append(finding("privacy", "dev-static-random", "low" if not sens else "medium",
                          "BLE device uses a random STATIC address (trackable)",
                          "Static random addresses persist across sessions, so the device "
                          "(and its owner) can be tracked over time and location.",
                          "Enable LE Privacy (RPA) in device firmware if available.",
                          f"{d['address']} top bits 0b11", tgt, ["T1430"]))
    elif ble and d["addr_type"] == "public":
        ff.append(finding("privacy", "dev-public-ble", "low" if not sens else "medium",
                          "BLE device advertises with its PUBLIC address (trackable)",
                          "The globally unique IEEE address is broadcast in every "
                          "advertisement, making long-term tracking trivial.",
                          "Use firmware with LE Privacy / resolvable private addresses.",
                          f"{d['address']} ({d.get('vendor') or 'unknown vendor'})", tgt, ["T1430"]))
    elif ble and "resolvable" in d.get("addr_subtype", ""):
        ff.append(finding("privacy", "dev-rpa", "pass",
                          "BLE device uses resolvable private addresses (privacy on)", target=tgt))
    if CONFIG.get("track_name_flag", True) and d.get("trackable") == "yes" and \
       d.get("name") and re.search(r"(['’]s\b|iphone|ipad|galaxy|pixel|of\s+\w+)", d["name"], re.I):
        ff.append(finding("privacy", "dev-owner-name", "low",
                          "Device name discloses owner / model",
                          f"Name '{d['name']}' combined with a stable address links the "
                          "device to a person.",
                          "Rename the device to something non-identifying.",
                          f"Name: {d['name']}", tgt, ["T1430"]))

    # — sensitive device types —
    for cat, sev in sens:
        ff.append(finding("sensitive", "dev-sensitive", sev,
                          f"Sensitive device type exposed: {cat}",
                          "This class of device processes safety-critical, financial, health "
                          "or keystroke data; any wireless exposure deserves extra scrutiny"
                          + (" — device is very close (strong RSSI)." if near else "."),
                          "Inventory the device, confirm firmware is current, require "
                          "authenticated pairing, and disable discoverability.",
                          f"name='{display_name(d)}' CoD={cod_summary(cod) or 'n/a'}", tgt,
                          ["T1200", "T1056.001"] if "key" in cat or "HID" in cat else ["T1210"]))
    for u in d.get("uuids", []):
        v = uuid16(u)
        if v in SENSITIVE_CHARACTERISTICS:
            ff.append(finding("sensitive", "dev-sensitive-char", "low",
                              f"Exposes {GATT_CHARACTERISTICS.get(v, hex(v))}",
                              f"Characteristic reveals {SENSITIVE_CHARACTERISTICS[v]}.",
                              "Require encryption/authentication permissions on the attribute.",
                              f"UUID 0x{v:04X}", tgt, ["T1430"]))
        if v in (0x1101, 0x1105, 0x1106):
            ff.append(finding("exposure", "dev-obex-spp", "medium" if v == 0x1101 else "low",
                              f"Offers {CLASSIC_SERVICES[v]}",
                              "Serial/OBEX services are historically abused (bluesnarfing, "
                              "unauthenticated serial bridges).",
                              "Disable the profile if unused; require authentication.",
                              f"UUID 0x{v:04X}", tgt, ["T1011.001"]))

    # — known-vulnerable names / vendors —
    for rx, desc, sev in VULN_NAME_PATTERNS:
        if re.search(rx, display_name(d), re.I):
            ff.append(finding("vuln", "dev-known-name", sev,
                              "Name matches known-weak device family",
                              desc, "Change default PIN / credentials, update firmware or replace.",
                              f"name='{display_name(d)}'", tgt, ["T1210"]))
    vend = d.get("vendor") or ""
    if ble and any(v.split()[0].lower() in vend.lower() for v in SWEYNTOOTH_VENDORS):
        v = VULN_BY_ID["SWEYNTOOTH"]
        ff.append(finding("vuln", "dev-sweyntooth", "medium" if sens else "low",
                          f"BLE SoC vendor ({vend}) named in SweynTooth disclosure",
                          v["description"], v["mitigation"], f"OUI {d['address'][:8]} → {vend}",
                          tgt, v["mitre"], v["refs"]))
    if classic and "espressif" in vend.lower():
        v = VULN_BY_ID["BRAKTOOTH"]
        ff.append(finding("vuln", "dev-braktooth", "medium",
                          "Espressif BR/EDR device — BrakTooth (CVE-2021-28139) RCE class",
                          v["description"], v["mitigation"], f"OUI {d['address'][:8]}",
                          tgt, v["mitre"], v["refs"]))
    if d.get("lmp_version") is not None and d["lmp_version"] < 4 and classic:
        ff.append(finding("pairing", "dev-old-lmp", "high",
                          f"Peer reports Bluetooth {LMP_VERSIONS.get(d['lmp_version'])}",
                          "No Secure Simple Pairing support.", "Replace the device.",
                          f"LMP {d['lmp_version']}", tgt, ["T1557"]))
    if d.get("tx_power") is not None and d["tx_power"] >= 10:
        ff.append(finding("exposure", "dev-high-tx", "info",
                          f"High advertised TX power ({d['tx_power']} dBm) — long range exposure",
                          target=tgt))
    if not any(f["severity"] not in ("pass", "info") for f in ff):
        ff.append(finding("exposure", "dev-no-issues", "pass",
                          "No notable weaknesses identified from passive data", target=tgt))
    return ff


def _letter(score: float) -> str:
    if score >= 95: return "A+"
    if score >= 85: return "A"
    if score >= 75: return "B"
    if score >= 62: return "C"
    if score >= 50: return "D"
    return "F"


_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "F": C.RED + C.BOLD}


def grade_color(g: str) -> str:
    return color(g, _GRADE_COLOR.get(g, C.WHITE))


def compute_grade(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Per-category subscore (100 − penalties, diminishing), weighted overall, caps."""
    subs: Dict[str, int] = {}
    for cat in CATEGORIES:
        pens = sorted((_SEV_PENALTY[f["severity"]] for f in findings if f["category"] == cat),
                      reverse=True)
        total = 0.0
        for i, p in enumerate(pens):
            total += p * (0.75 ** i)       # diminishing — many low issues ≠ one critical
        subs[cat] = max(0, int(round(100 - total)))
    wsum = sum(w for _, w in CATEGORIES.values())
    score = sum(subs[c] * CATEGORIES[c][1] for c in CATEGORIES) / wsum
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}
    cap_reason = ""
    if counts["critical"]:
        score = min(score, 49.0); cap_reason = "critical finding present (capped at F)"
    elif counts["high"] >= 3:
        score = min(score, 61.0); cap_reason = "3+ high findings (capped at D)"
    elif counts["high"]:
        score = min(score, 74.0); cap_reason = "high finding present (capped at C)"
    g = _letter(score)
    return {"score": round(score, 1), "grade": g, "subscores": subs, "counts": counts,
            "cap": cap_reason}


def device_risk(ff: List[Dict[str, Any]]) -> str:
    worst = max((sev_rank(f["severity"]) for f in ff), default=0)
    return SEVERITIES[len(SEVERITIES) - 1 - worst]


def build_report(env: Optional[Dict[str, Any]], ds: Optional[DeviceSet],
                 source: str, notes: Optional[List[str]] = None) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    devices = ds.values() if ds else []
    if env:
        for a in env.get("adapters", []):
            findings += assess_adapter(a, env)
        findings += assess_stack(env)
    for d in devices:
        dff = assess_device(d)
        d["risk"] = device_risk(dff)
        findings += dff
    findings.sort(key=lambda f: (-sev_rank(f["severity"]), f["category"], f["target"]))
    return {"tool": "OBLE", "version": __version__, "timestamp": stamp(),
            "timestamp_utc": stamp(utc=True), "source": source,
            "host": platform.node(), "env": env or {}, "devices": devices,
            "findings": findings, "grade": compute_grade(findings),
            "notes": list(notes or []) + list((env or {}).get("notes", []))}
