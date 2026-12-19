"""Device model and tolerant parsers for captured scan output."""

from __future__ import annotations

import sys
import re
from typing import Any, Dict, List, Optional, Tuple

from .knowledge import CLASSIC_SERVICES, COMPANY_IDS, GATT_SERVICES, company_name, is_locally_administered, normalize_mac, oui_lookup, parse_cod, uuid16
from .local import _yn, run_local, strip_terminal, which
from . import ui
from .ui import progress_bar


def new_device(mac: str) -> Dict[str, Any]:
    return {"address": mac, "name": "", "alias": "", "addr_type": "", "addr_subtype": "",
            "kind": "unknown", "cod": {}, "rssi": None, "rssi_samples": [],
            "tx_power": None, "uuids": [], "manufacturer_ids": [], "service_data": [],
            "paired": None, "bonded": None, "trusted": None, "blocked": None,
            "connected": None, "legacy_pairing": None, "icon": "", "modalias": "",
            "appearance": None, "vendor": "", "flags": None, "sources": [],
            "seen": 0, "clock_offset": "", "lmp_version": None}


class DeviceSet:
    """Ordered collection of devices merged from many parser sources."""

    def __init__(self) -> None:
        self.devices: Dict[str, Dict[str, Any]] = {}

    def get(self, mac: str, source: str) -> Optional[Dict[str, Any]]:
        m = normalize_mac(mac)
        if not m:
            return None
        d = self.devices.get(m)
        if d is None:
            d = new_device(m)
            self.devices[m] = d
        if source and source not in d["sources"]:
            d["sources"].append(source)
        d["seen"] += 1
        return d

    def merge(self, other: "DeviceSet") -> None:
        for mac, od in other.devices.items():
            d = self.devices.get(mac)
            if d is None:
                self.devices[mac] = od
                continue
            for k, v in od.items():
                if k in ("uuids", "manufacturer_ids", "service_data", "sources", "rssi_samples"):
                    d[k] = list(dict.fromkeys(d[k] + v))
                elif k == "seen":
                    d[k] += v
                elif d.get(k) in (None, "", [], {}, "unknown") and v not in (None, "", [], {}):
                    d[k] = v

    def __len__(self) -> int:
        return len(self.devices)

    def values(self) -> List[Dict[str, Any]]:
        return list(self.devices.values())


def _set_rssi(d: Dict[str, Any], v: str) -> None:
    m = re.search(r"-?\d+", v)
    if m:
        n = int(m.group(0))
        if -127 <= n <= 20:
            d["rssi_samples"].append(n)
            d["rssi"] = max(d["rssi_samples"])


def _add_uuid(d: Dict[str, Any], v: str) -> None:
    m = re.search(r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})", v)
    u = m.group(1).lower() if m else ""
    if not u:
        m = re.search(r"\b(0x)?([0-9a-fA-F]{4})\b", v)
        u = m.group(2).lower() if m else ""
    if u and u not in d["uuids"]:
        d["uuids"].append(u)


def _addr_type_word(s: str) -> str:
    s = (s or "").lower()
    if "random" in s:
        return "random"
    if "public" in s:
        return "public"
    return ""


_MAC = r"([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})"


def _parse_btctl_kv(d: Dict[str, Any], key: str, val: str) -> None:
    lk = key.strip().lower().replace(" ", "")
    val = val.strip()
    if lk == "name":
        d["name"] = val
    elif lk == "alias":
        d["alias"] = val
    elif lk == "class":
        d["cod"] = parse_cod(val.split()[0])
    elif lk == "icon":
        d["icon"] = val
    elif lk == "paired":
        d["paired"] = _yn(val)
    elif lk == "bonded":
        d["bonded"] = _yn(val)
    elif lk == "trusted":
        d["trusted"] = _yn(val)
    elif lk == "blocked":
        d["blocked"] = _yn(val)
    elif lk == "connected":
        d["connected"] = _yn(val)
    elif lk == "legacypairing":
        d["legacy_pairing"] = _yn(val)
    elif lk == "uuid" or lk == "uuids":
        _add_uuid(d, val)
    elif lk == "modalias":
        d["modalias"] = val
    elif lk == "rssi":
        _set_rssi(d, val)
    elif lk == "txpower":
        m = re.search(r"-?\d+", val)
        if m:
            d["tx_power"] = int(m.group(0))
    elif lk == "appearance":
        m = re.search(r"0x[0-9a-fA-F]+|\d+", val)
        if m:
            d["appearance"] = int(m.group(0), 0)
    elif lk in ("manufacturerdatakey", "manufacturerdata"):
        m = re.search(r"0x([0-9a-fA-F]{1,4})", val)
        if m:
            cid = int(m.group(1), 16)
            if cid not in d["manufacturer_ids"]:
                d["manufacturer_ids"].append(cid)
    elif lk in ("servicedatakey", "servicedata"):
        _add_uuid(d, val)
        if val not in d["service_data"]:
            d["service_data"].append(val)
    elif lk == "addresstype":
        d["addr_type"] = _addr_type_word(val) or d["addr_type"]


def parse_bluetoothctl(text: str, ds: Optional[DeviceSet] = None) -> DeviceSet:
    """Handles `bluetoothctl devices`, `scan on` live log and `info <MAC>` blocks."""
    ds = ds if ds is not None else DeviceSet()
    cur: Optional[Dict[str, Any]] = None
    for raw in strip_terminal(text).splitlines():
        line = raw.rstrip()
        if not line.strip():
            continue
        # [NEW]/[CHG]/[DEL] Device MAC ...
        m = re.match(r"^\s*(?:\[[^\]]*\]\s*)*\[(NEW|CHG|DEL)\]\s+Device\s+" + _MAC + r"\s*(.*)$", line)
        if m:
            action, mac, rest = m.group(1), m.group(2), m.group(3)
            if action == "DEL":
                cur = None
                continue
            d = ds.get(mac, "bluetoothctl-scan")
            if d is None:
                continue
            if action == "NEW":
                rest = rest.strip()
                if rest and normalize_mac(rest.replace("-", ":")) != d["address"]:
                    d["name"] = d["name"] or rest
            else:
                key, sep, val = rest.partition(":")
                if sep:
                    _parse_btctl_kv(d, key, val)
            cur = None
            continue
        # Device MAC (public|random)   – header of `info`
        m = re.match(r"^\s*Device\s+" + _MAC + r"\s*(\((public|random)\))?\s*(.*)$", line)
        if m:
            d = ds.get(m.group(1), "bluetoothctl")
            if d is None:
                continue
            if m.group(3):
                d["addr_type"] = m.group(3)
                cur = d          # info block follows
            else:
                rest = (m.group(4) or "").strip()
                if rest and not rest.lower().startswith("not available"):
                    if normalize_mac(rest.replace("-", ":")) != d["address"]:
                        d["name"] = d["name"] or rest
                cur = None
            continue
        if cur is not None and re.match(r"^\s+\S", line) and ":" in line:
            key, _, val = line.strip().partition(":")
            _parse_btctl_kv(cur, key, val)
            continue
        if re.match(r"^\s*\S", line):
            cur = None
    return ds


def parse_hcitool(text: str, ds: Optional[DeviceSet] = None) -> DeviceSet:
    """Handles `hcitool scan`, `hcitool lescan` and `hcitool inq`."""
    ds = ds if ds is not None else DeviceSet()
    mode = ""
    for raw in strip_terminal(text).splitlines():
        line = raw.rstrip()
        low = line.lower()
        if low.startswith("le scan"):
            mode = "le"
            continue
        if low.startswith("scanning") or low.startswith("inquiring"):
            mode = mode or "classic"
            continue
        m = re.match(r"^\s*" + _MAC + r"\s*(.*)$", line)
        if not m:
            continue
        mac, rest = m.group(1), m.group(2).strip()
        src = "hcitool-lescan" if mode == "le" else "hcitool"
        d = ds.get(mac, src)
        if d is None:
            continue
        mc = re.search(r"class:\s*(0x[0-9a-fA-F]+)", rest)
        mo = re.search(r"clock offset:\s*(0x[0-9a-fA-F]+)", rest)
        if mc:
            d["cod"] = parse_cod(mc.group(1))
            d["kind"] = "classic" if d["kind"] in ("unknown", "classic") else "dual"
        if mo:
            d["clock_offset"] = mo.group(1)
        if mc or mo:
            continue
        if mode == "le":
            d["kind"] = "ble" if d["kind"] in ("unknown", "ble") else "dual"
        elif mode == "classic":
            d["kind"] = "classic" if d["kind"] in ("unknown", "classic") else "dual"
        if rest and rest.lower() not in ("(unknown)", "n/a", "unknown"):
            d["name"] = d["name"] or rest
    return ds


def parse_btmgmt(text: str, ds: Optional[DeviceSet] = None) -> DeviceSet:
    """Handles `btmgmt find` output (hci0 dev_found: MAC type LE Random rssi -71 ...)."""
    ds = ds if ds is not None else DeviceSet()
    cur: Optional[Dict[str, Any]] = None
    for raw in strip_terminal(text).splitlines():
        line = raw.strip()
        m = re.search(r"dev_found:\s*" + _MAC + r"\s+type\s+(.+?)\s+rssi\s+(-?\d+)(.*)$", line)
        if m:
            cur = ds.get(m.group(1), "btmgmt")
            if cur is None:
                continue
            t = m.group(2).lower()
            if "br/edr" in t:
                cur["kind"] = "classic" if cur["kind"] in ("unknown", "classic") else "dual"
            if "le" in t.split():
                cur["kind"] = "ble" if cur["kind"] in ("unknown", "ble") else "dual"
                cur["addr_type"] = _addr_type_word(t) or cur["addr_type"]
            _set_rssi(cur, m.group(3))
            mf = re.search(r"flags\s+(0x[0-9a-fA-F]+)", m.group(4))
            if mf:
                cur["flags"] = int(mf.group(1), 16)
            continue
        if cur is None:
            continue
        m = re.match(r"^name\s+(.+)$", line)
        if m:
            cur["name"] = cur["name"] or m.group(1).strip()
            continue
        m = re.match(r"^(?:class|dev_class)\s+(0x[0-9a-fA-F]+)", line)
        if m:
            cur["cod"] = parse_cod(m.group(1))
            continue
        m = re.match(r"^eir\s+(.*)$", line)
        if m:
            continue
    return ds


def parse_generic(text: str, ds: Optional[DeviceSet] = None) -> DeviceSet:
    """Last-resort parser: any line containing a MAC (CSV, notes, other tools)."""
    ds = ds if ds is not None else DeviceSet()
    for raw in strip_terminal(text).splitlines():
        for m in re.finditer(_MAC, raw):
            d = ds.get(m.group(1), "generic")
            if d is None:
                continue
            tail = raw[m.end():].strip(" ,;\t|")
            if "random" in raw.lower():
                d["addr_type"] = "random"
            elif "public" in raw.lower():
                d["addr_type"] = d["addr_type"] or "public"
            mr = re.search(r"rssi[=:\s]+(-?\d+)", raw, re.I)
            if mr:
                _set_rssi(d, mr.group(1))
            mc = re.search(r"(?:class|cod)[=:\s]+(0x[0-9a-fA-F]{6})", raw, re.I)
            if mc:
                d["cod"] = parse_cod(mc.group(1))
            if re.search(r"\b(ble|le)\b", raw, re.I):
                d["kind"] = "ble" if d["kind"] in ("unknown", "ble") else "dual"
            nm = re.sub(r"(rssi|class|cod)[=:\s]+\S+|\((public|random)\)|\b(ble|le|classic)\b",
                        "", tail, flags=re.I).strip(" ,;\t|-")
            if nm and not d["name"] and len(nm) < 64 and not re.fullmatch(r"[-\d\s]+", nm):
                d["name"] = nm
    return ds


def detect_format(text: str) -> str:
    t = strip_terminal(text)
    if re.search(r"dev_found:", t):
        return "btmgmt"
    if re.search(r"\[(NEW|CHG|DEL)\]\s+Device", t) or re.search(r"^\s*Device\s+" + _MAC, t, re.M):
        return "bluetoothctl"
    if re.search(r"^\s*(LE Scan|Scanning|Inquiring)", t, re.M) or \
       re.search(r"^\s+" + _MAC + r"\s+clock offset", t, re.M):
        return "hcitool"
    return "generic"


def parse_capture(text: str, fmt: str = "auto") -> DeviceSet:
    """Parse captured discovery output. Mixed sections are supported: the text is
    split on blank-line separated blocks and each block is auto-detected."""
    ds = DeviceSet()
    if fmt != "auto":
        fn = {"bluetoothctl": parse_bluetoothctl, "hcitool": parse_hcitool,
              "btmgmt": parse_btmgmt}.get(fmt, parse_generic)
        fn(text, ds)
    else:
        blocks = re.split(r"\n\s*\n|\n(?=#{2,}|\$ |-{3,}|={3,})", text)
        for blk in blocks:
            if not blk.strip():
                continue
            f = detect_format(blk)
            {"bluetoothctl": parse_bluetoothctl, "hcitool": parse_hcitool,
             "btmgmt": parse_btmgmt}.get(f, parse_generic)(blk, ds)
    enrich_devices(ds)
    return ds


def classify_address(mac: str, addr_type: str, kind: str = "") -> Dict[str, str]:
    """Bluetooth Core Vol 6 Part B §1.3: random address sub-types from the top 2 bits."""
    m = normalize_mac(mac) or ""
    out = {"type": addr_type or "unknown", "subtype": "", "trackable": "unknown", "note": ""}
    if not m:
        return out
    msb = int(m[:2], 16)
    top = msb >> 6
    if addr_type == "random" or (addr_type in ("", "unknown") and not oui_lookup(m)
                                 and (is_locally_administered(m) or kind == "ble")
                                 and top in (0b11, 0b01)):
        if addr_type != "random":
            out["type"] = "random (inferred)"
        if top == 0b11:
            out.update(subtype="static", trackable="yes",
                       note="random static — constant until power-cycle/factory reset")
        elif top == 0b01:
            out.update(subtype="resolvable private (RPA)", trackable="no",
                       note="rotates periodically — privacy enabled")
        elif top == 0b00:
            out.update(subtype="non-resolvable private", trackable="no",
                       note="ephemeral — typical for beacons/advertisers")
        else:
            out.update(subtype="reserved", trackable="unknown", note="reserved bit pattern 0b10")
    elif addr_type == "public" or oui_lookup(m):
        out.update(type="public", subtype="IEEE public", trackable="yes",
                   note="globally unique, never changes")
    return out


def enrich_devices(ds: DeviceSet) -> None:
    for d in ds.values():
        d["vendor"] = d["vendor"] or oui_lookup(d["address"])
        if d["kind"] == "unknown":
            if d["cod"].get("valid") or d["legacy_pairing"] or d["clock_offset"]:
                d["kind"] = "classic"
            if d["addr_type"] == "random" or d["manufacturer_ids"] or d["service_data"] \
               or d["appearance"] is not None or d["tx_power"] is not None:
                d["kind"] = "dual" if d["kind"] == "classic" else "ble"
            elif any(uuid16(u) in GATT_SERVICES for u in d["uuids"]):
                d["kind"] = "dual" if d["kind"] == "classic" else "ble"
            elif any(uuid16(u) in CLASSIC_SERVICES for u in d["uuids"]):
                d["kind"] = "classic"
            elif d["uuids"] and all(uuid16(u) is None for u in d["uuids"]):
                d["kind"] = "ble"      # only vendor 128-bit UUIDs → GATT peripheral
        if d["cod"].get("valid") and d["kind"] == "ble":
            d["kind"] = "dual"
        ca = classify_address(d["address"], d["addr_type"], d["kind"])
        if not d["addr_type"]:
            d["addr_type"] = ca["type"] if ca["type"] != "unknown" else (
                "public" if d["kind"] == "classic" else "unknown")
        d["addr_subtype"] = ca["subtype"] or ("IEEE public" if d["addr_type"] == "public" else "")
        d["trackable"] = ca["trackable"] if ca["trackable"] != "unknown" else (
            "yes" if d["addr_type"] == "public" else "unknown")
        d["addr_note"] = ca["note"]
        if not d["vendor"] and d["manufacturer_ids"] and d["manufacturer_ids"][0] in COMPANY_IDS:
            d["vendor"] = company_name(d["manufacturer_ids"][0]) + " (adv. ID)"
        mm = re.search(r"v([0-9A-Fa-f]{4})p([0-9A-Fa-f]{4})d([0-9A-Fa-f]{4})", d["modalias"] or "")
        if mm:
            d["modalias_vendor"] = company_name(int(mm.group(1), 16)) \
                if (d["modalias"] or "").startswith("bluetooth:") else f"USB 0x{mm.group(1)}"
        if not d["name"] and d["alias"] and normalize_mac(d["alias"].replace("-", ":")) != d["address"]:
            d["name"] = d["alias"]


def display_name(d: Dict[str, Any]) -> str:
    return d.get("name") or d.get("alias") or "(unnamed)"


def live_discovery(seconds: int = 10, progress: bool = False) -> Tuple[DeviceSet, List[str], str]:
    """Run local discovery via bluetoothctl (preferred) and/or hcitool.
    OBLE never pairs/connects; it only lists what the controller reports."""
    notes: List[str] = []
    raw_parts: List[str] = []
    ds = DeviceSet()
    seconds = max(3, min(int(seconds), 120))
    if which("bluetoothctl"):
        r = run_local(["bluetoothctl", "--timeout", str(seconds), "scan", "on"],
                      timeout=seconds + 6)
        if r["out"].strip():
            raw_parts.append("## bluetoothctl scan\n" + r["out"])
            parse_bluetoothctl(r["out"], ds)
        if r["err"] and not r["timed_out"]:
            notes.append(f"bluetoothctl scan: {r['err'][:160]}")
        r = run_local(["bluetoothctl", "devices"], timeout=6)
        if r["out"].strip():
            raw_parts.append("## bluetoothctl devices\n" + r["out"])
            parse_bluetoothctl(r["out"], ds)
        macs = list(ds.devices.keys())[:64]
        for i, mac in enumerate(macs, 1):
            if progress and not ui._NO_COLOR:
                sys.stdout.write("\r" + progress_bar(i, len(macs), label=f"info {mac}"))
                sys.stdout.flush()
            r = run_local(["bluetoothctl", "info", mac], timeout=5)
            if r["out"].strip():
                raw_parts.append(f"## bluetoothctl info {mac}\n" + r["out"])
                parse_bluetoothctl(r["out"], ds)
        if progress and macs and not ui._NO_COLOR:
            sys.stdout.write("\r" + " " * 70 + "\r")
    else:
        notes.append("bluetoothctl not installed — skipping BlueZ D-Bus discovery.")
    if which("hcitool") and not ds.devices:
        r = run_local(["hcitool", "scan"], timeout=seconds + 15)
        if r["out"].strip():
            raw_parts.append("## hcitool scan\n" + r["out"])
            parse_hcitool(r["out"], ds)
        elif r["err"]:
            notes.append(f"hcitool scan: {r['err'][:160]}")
    if not ds.devices:
        notes.append("No devices discovered (no adapter, adapter powered off, rfkill "
                     "block, insufficient permissions, or nothing in range).")
    enrich_devices(ds)
    return ds, notes, "\n\n".join(raw_parts)
