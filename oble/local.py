"""Read-only local adapter / stack enumeration (BlueZ, sysfs, rfkill)."""

from __future__ import annotations

import os
import re
import platform
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .config import CONFIG
from .knowledge import LMP_VERSIONS, normalize_mac, oui_lookup, parse_cod
from .ui import stamp


_ALLOWED_CMDS: Dict[str, List[List[str]]] = {
    "hciconfig":   [["-a"], []],
    "bluetoothctl": [["show"], ["list"], ["devices"], ["--version"], ["info"],
                     ["--timeout"], ["paired-devices"], ["devices", "Paired"]],
    "hcitool":     [["dev"], ["scan"], ["lescan"], ["inq"]],
    "btmgmt":      [["info"], ["find"]],
    "rfkill":      [["list", "bluetooth"]],
}


_ANSI_ANY_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x01|\x02|\r")


def strip_terminal(s: str) -> str:
    """Remove ANSI / readline control sequences that bluetoothctl emits."""
    return _ANSI_ANY_RE.sub("", s or "")


def which(tool: str) -> Optional[str]:
    return shutil.which(tool)


def run_local(cmd: List[str], timeout: Optional[float] = None,
              stdin_text: Optional[str] = None) -> Dict[str, Any]:
    """Run a local read-only command. Returns dict(ok, rc, out, err, missing, timed_out)."""
    res: Dict[str, Any] = {"cmd": " ".join(cmd), "ok": False, "rc": None, "out": "",
                           "err": "", "missing": False, "timed_out": False}
    if not cmd or cmd[0] not in _ALLOWED_CMDS:
        res["err"] = "command not in OBLE read-only allow-list"
        return res
    if not which(cmd[0]):
        res["missing"] = True
        res["err"] = f"{cmd[0]} not installed"
        return res
    full = list(cmd)
    if CONFIG.get("use_sudo") and cmd[0] in ("hcitool", "btmgmt") and os.geteuid() != 0 and which("sudo"):
        full = ["sudo", "-n"] + full
    t = timeout if timeout is not None else float(CONFIG.get("timeout", 8.0))
    try:
        p = subprocess.run(full, input=(stdin_text.encode() if stdin_text else None),
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           stdin=(None if stdin_text else subprocess.DEVNULL), timeout=t)
        res["rc"] = p.returncode
        res["out"] = strip_terminal(p.stdout.decode("utf-8", "replace"))
        res["err"] = strip_terminal(p.stderr.decode("utf-8", "replace")).strip()
        res["ok"] = p.returncode == 0
    except subprocess.TimeoutExpired as e:
        res["timed_out"] = True
        out = e.stdout or b""
        res["out"] = strip_terminal(out.decode("utf-8", "replace") if isinstance(out, bytes) else str(out))
        res["err"] = f"timed out after {t:.0f}s"
        res["ok"] = bool(res["out"].strip())   # partial scan output is still useful
    except PermissionError as e:
        res["err"] = f"permission denied: {e}"
    except OSError as e:
        res["err"] = f"OS error: {e}"
    return res


def tool_inventory() -> Dict[str, Optional[str]]:
    return {t: which(t) for t in ("bluetoothctl", "hciconfig", "hcitool", "btmgmt",
                                  "rfkill", "btmon", "sdptool", "gatttool")}


def read_small(path: Path, limit: int = 4096) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read(limit).strip()
    except (OSError, ValueError):
        return ""


def _new_adapter(name: str) -> Dict[str, Any]:
    return {"name": name, "address": "", "addr_type": "", "bus": "", "type": "",
            "up": None, "running": None, "pscan": None, "iscan": None,
            "powered": None, "discoverable": None, "pairable": None,
            "discoverable_timeout": None, "pairable_timeout": None,
            "alias": "", "local_name": "", "cod": {}, "hci_version": None,
            "lmp_version": None, "lmp_str": "", "manufacturer": "", "uuids": [],
            "modalias": "", "roles": [], "rfkill_soft": None, "rfkill_hard": None,
            "sources": [], "vendor": "", "link_mode": "", "link_policy": "",
            "features": "", "ssp_mode": None, "secure_conn": None}


def parse_hciconfig(text: str) -> List[Dict[str, Any]]:
    """Parse `hciconfig -a` output (one or more adapters)."""
    adapters: List[Dict[str, Any]] = []
    cur: Optional[Dict[str, Any]] = None
    for raw in strip_terminal(text).splitlines():
        line = raw.rstrip()
        m = re.match(r"^(hci\d+):\s*(.*)$", line)
        if m:
            cur = _new_adapter(m.group(1))
            cur["sources"].append("hciconfig")
            rest = m.group(2)
            mt = re.search(r"Type:\s*(\S+)", rest)
            mb = re.search(r"Bus:\s*(\S+)", rest)
            cur["type"] = mt.group(1) if mt else ""
            cur["bus"] = mb.group(1) if mb else ""
            adapters.append(cur)
            continue
        if cur is None:
            continue
        s = line.strip()
        m = re.search(r"BD Address:\s*([0-9A-Fa-f:]{17})", s)
        if m:
            cur["address"] = normalize_mac(m.group(1)) or m.group(1)
            continue
        if re.fullmatch(r"(UP|DOWN|RUNNING|PSCAN|ISCAN|INQUIRY|AUTH|ENCRYPT|RAW|"
                        r"SECMGR|INIT)(\s+(UP|DOWN|RUNNING|PSCAN|ISCAN|INQUIRY|AUTH|"
                        r"ENCRYPT|RAW|SECMGR|INIT))*", s):
            flags = s.split()
            cur["up"] = "UP" in flags
            cur["running"] = "RUNNING" in flags
            cur["pscan"] = "PSCAN" in flags
            cur["iscan"] = "ISCAN" in flags
            cur["flags"] = flags
            continue
        m = re.match(r"Class:\s*(0x[0-9a-fA-F]+)", s)
        if m:
            cur["cod"] = parse_cod(m.group(1))
            continue
        m = re.match(r"Name:\s*'(.*)'", s)
        if m:
            cur["local_name"] = m.group(1)
            continue
        m = re.match(r"HCI Version:\s*([\d.]+\S*)\s*\((0x[0-9a-fA-F]+)\)", s)
        if m:
            cur["hci_version"] = int(m.group(2), 16)
            continue
        m = re.match(r"LMP Version:\s*([\d.]+\S*)\s*\((0x[0-9a-fA-F]+)\)", s)
        if m:
            cur["lmp_version"] = int(m.group(2), 16)
            cur["lmp_str"] = LMP_VERSIONS.get(cur["lmp_version"], m.group(1))
            continue
        m = re.match(r"Manufacturer:\s*(.+)$", s)
        if m:
            cur["manufacturer"] = m.group(1).strip()
            continue
        m = re.match(r"Link mode:\s*(.+)$", s)
        if m:
            cur["link_mode"] = m.group(1).strip()
            continue
        m = re.match(r"Link policy:\s*(.+)$", s)
        if m:
            cur["link_policy"] = m.group(1).strip()
            continue
        m = re.match(r"Features:\s*(.+)$", s)
        if m and not cur["features"]:
            cur["features"] = m.group(1).strip()
    for a in adapters:
        a["vendor"] = oui_lookup(a["address"])
    return adapters


def _yn(v: str) -> Optional[bool]:
    v = (v or "").strip().lower()
    if v in ("yes", "on", "true", "1"):
        return True
    if v in ("no", "off", "false", "0"):
        return False
    return None


def parse_bluetoothctl_show(text: str) -> List[Dict[str, Any]]:
    """Parse `bluetoothctl show` (may contain several Controller blocks)."""
    adapters: List[Dict[str, Any]] = []
    cur: Optional[Dict[str, Any]] = None
    for raw in strip_terminal(text).splitlines():
        line = raw.rstrip()
        m = re.match(r"^\s*Controller\s+([0-9A-Fa-f:]{17})\s*(?:\((\w+)\))?", line)
        if m:
            cur = _new_adapter("")
            cur["address"] = normalize_mac(m.group(1)) or m.group(1)
            cur["addr_type"] = (m.group(2) or "").lower()
            cur["sources"].append("bluetoothctl")
            adapters.append(cur)
            continue
        if cur is None or ":" not in line:
            continue
        key, _, val = line.strip().partition(":")
        key, val = key.strip(), val.strip()
        lk = key.lower()
        if lk == "name":
            cur["local_name"] = val
        elif lk == "alias":
            cur["alias"] = val
        elif lk == "class":
            cur["cod"] = parse_cod(val.split()[0])
        elif lk == "powered":
            cur["powered"] = _yn(val)
        elif lk == "discoverable":
            cur["discoverable"] = _yn(val)
        elif lk == "pairable":
            cur["pairable"] = _yn(val)
        elif lk in ("discoverabletimeout", "pairabletimeout"):
            mv = re.search(r"0x([0-9a-fA-F]+)|(\d+)", val)
            if mv:
                n = int(mv.group(1), 16) if mv.group(1) else int(mv.group(2))
                cur["discoverable_timeout" if lk.startswith("disc") else "pairable_timeout"] = n
        elif lk == "uuid":
            cur["uuids"].append(val)
        elif lk == "modalias":
            cur["modalias"] = val
        elif lk == "roles":
            cur["roles"].append(val)
        elif lk == "discovering":
            cur["discovering"] = _yn(val)
    for a in adapters:
        a["vendor"] = oui_lookup(a["address"])
    return adapters


def read_sysfs_adapters(root: Path = Path("/sys/class/bluetooth")) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    try:
        if not root.is_dir():
            return out
        for d in sorted(root.iterdir()):
            if not re.fullmatch(r"hci\d+", d.name):
                continue
            a = _new_adapter(d.name)
            a["sources"].append("sysfs")
            for attr in ("address", "name", "type", "bus"):
                val = read_small(d / attr, 256)
                if val:
                    if attr == "address":
                        a["address"] = normalize_mac(val) or val
                    elif attr == "name":
                        a["local_name"] = val
                    else:
                        a[attr] = val
            dev = d / "device"
            try:
                if dev.exists():
                    a["sysfs_device"] = str(dev.resolve())
                    drv = dev / "driver"
                    if drv.exists():
                        a["driver"] = drv.resolve().name
            except OSError:
                pass
            out.append(a)
    except OSError:
        pass
    return out


def read_rfkill(root: Path = Path("/sys/class/rfkill")) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    try:
        if not root.is_dir():
            return out
        for d in sorted(root.iterdir()):
            if read_small(d / "type", 64) != "bluetooth":
                continue
            out.append({"id": d.name, "name": read_small(d / "name", 128),
                        "soft": read_small(d / "soft", 8) == "1",
                        "hard": read_small(d / "hard", 8) == "1"})
    except OSError:
        pass
    return out


def parse_ini_like(text: str) -> Dict[str, Dict[str, str]]:
    """Tolerant INI parser (BlueZ conf files contain commented defaults)."""
    data: Dict[str, Dict[str, str]] = {}
    sect = "General"
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        m = re.match(r"^\[(.+)\]$", line)
        if m:
            sect = m.group(1).strip()
            continue
        if "=" in line:
            k, _, v = line.partition("=")
            data.setdefault(sect, {})[k.strip()] = v.split("#", 1)[0].strip()
    return data


def read_bluez_conf(etc: Path = Path("/etc/bluetooth")) -> Dict[str, Any]:
    out: Dict[str, Any] = {"present": False}
    for fname in ("main.conf", "input.conf"):
        p = etc / fname
        txt = read_small(p, 65536)
        if txt:
            out["present"] = True
            out[fname] = parse_ini_like(txt)
    return out


def _ver_tuple(s: str) -> Tuple[int, ...]:
    nums = re.findall(r"\d+", s or "")
    return tuple(int(n) for n in nums[:3]) if nums else ()


def stack_versions() -> Dict[str, Any]:
    info_: Dict[str, Any] = {"os": platform.system(), "kernel": platform.release(),
                             "kernel_t": (), "bluez": "", "bluez_t": ()}
    if info_["os"] == "Linux":
        info_["kernel_t"] = _ver_tuple(info_["kernel"])
    r = run_local(["bluetoothctl", "--version"], timeout=4)
    if r["ok"]:
        m = re.search(r"(\d+\.\d+)", r["out"])
        if m:
            info_["bluez"] = m.group(1)
            info_["bluez_t"] = _ver_tuple(m.group(1))
    return info_


def merge_adapters(*lists: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Merge adapter records from several sources, keyed by address then name."""
    merged: List[Dict[str, Any]] = []
    for lst in lists:
        for a in lst:
            tgt = None
            for m in merged:
                if (a["address"] and m["address"] == a["address"]) or \
                   (a["name"] and m["name"] == a["name"]):
                    tgt = m
                    break
            if tgt is None:
                merged.append(dict(a))
                continue
            for k, v in a.items():
                if k == "sources":
                    tgt["sources"] = sorted(set(tgt["sources"]) | set(v))
                elif k == "uuids":
                    tgt["uuids"] = list(dict.fromkeys(tgt["uuids"] + v))
                elif tgt.get(k) in (None, "", [], {}) and v not in (None, "", [], {}):
                    tgt[k] = v
    return merged


def enumerate_adapters() -> Dict[str, Any]:
    """Collect all read-only adapter info. Never raises."""
    result: Dict[str, Any] = {"adapters": [], "notes": [], "tools": tool_inventory(),
                              "rfkill": [], "bluez_conf": {}, "versions": {},
                              "timestamp": stamp()}
    if platform.system() != "Linux":
        result["notes"].append(f"Host OS is {platform.system()} — BlueZ tools are Linux-only; "
                               "use --parse with captured output instead.")
    hc = run_local(["hciconfig", "-a"])
    hc_list = parse_hciconfig(hc["out"]) if hc["out"] else []
    if hc["missing"]:
        result["notes"].append("hciconfig not available (bluez-deprecated tools not installed).")
    elif not hc_list:
        result["notes"].append(f"hciconfig returned no adapters ({hc['err'] or 'empty output'}).")
    bc = run_local(["bluetoothctl", "show"])
    bc_list = parse_bluetoothctl_show(bc["out"]) if bc["out"] else []
    if bc["missing"]:
        result["notes"].append("bluetoothctl not available (bluez package not installed).")
    elif not bc_list:
        msg = bc["err"] or (bc["out"].strip().splitlines()[0] if bc["out"].strip() else "")
        result["notes"].append(f"bluetoothctl show: no controller ({msg or 'bluetoothd not running?'}).")
    sy = read_sysfs_adapters()
    if not sy:
        result["notes"].append("/sys/class/bluetooth absent or empty — no kernel HCI device.")
    merged = merge_adapters(sy, hc_list, bc_list)
    rf = read_rfkill()
    result["rfkill"] = rf
    for a in merged:
        if rf:
            a["rfkill_soft"] = any(x["soft"] for x in rf)
            a["rfkill_hard"] = any(x["hard"] for x in rf)
    result["adapters"] = merged
    result["bluez_conf"] = read_bluez_conf()
    result["versions"] = stack_versions()
    return result
