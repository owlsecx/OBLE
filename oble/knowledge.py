"""OUI table, Class-of-Device, GATT, company IDs and the vuln catalogue."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple


OUI: Dict[str, str] = {
    "00:03:93": "Apple", "00:0A:27": "Apple",
    "00:0A:95": "Apple", "00:0D:93": "Apple",
    "00:11:24": "Apple", "00:14:51": "Apple",
    "00:16:CB": "Apple", "00:17:F2": "Apple",
    "00:19:E3": "Apple", "00:1B:63": "Apple",
    "00:1C:B3": "Apple", "00:1D:4F": "Apple",
    "00:1E:52": "Apple", "00:1E:C2": "Apple",
    "00:1F:5B": "Apple", "00:1F:F3": "Apple",
    "00:21:E9": "Apple", "00:22:41": "Apple",
    "00:23:12": "Apple", "00:23:32": "Apple",
    "00:23:6C": "Apple", "00:23:DF": "Apple",
    "00:24:36": "Apple", "00:25:00": "Apple",
    "00:25:4B": "Apple", "00:25:BC": "Apple",
    "00:26:08": "Apple", "00:26:4A": "Apple",
    "00:26:B0": "Apple", "00:26:BB": "Apple",
    "04:0C:CE": "Apple", "04:15:52": "Apple",
    "04:1E:64": "Apple", "04:26:65": "Apple",
    "08:66:98": "Apple", "0C:74:C2": "Apple",
    "10:40:F3": "Apple", "14:99:E2": "Apple",
    "28:CF:E9": "Apple", "3C:07:54": "Apple",
    "40:A6:D9": "Apple", "60:FB:42": "Apple",
    "70:56:81": "Apple", "7C:6D:62": "Apple",
    "88:66:A5": "Apple", "8C:85:90": "Apple",
    "98:01:A7": "Apple", "A4:5E:60": "Apple",
    "AC:BC:32": "Apple", "B8:E8:56": "Apple",
    "D0:23:DB": "Apple", "DC:A9:04": "Apple",
    "F0:DB:F8": "Apple", "F4:F1:5A": "Apple",
    "00:00:F0": "Samsung Electronics", "00:07:AB": "Samsung Electronics",
    "00:12:47": "Samsung Electronics", "00:12:FB": "Samsung Electronics",
    "00:13:77": "Samsung Electronics", "00:15:99": "Samsung Electronics",
    "00:16:32": "Samsung Electronics", "00:16:6B": "Samsung Electronics",
    "00:16:DB": "Samsung Electronics", "00:17:C9": "Samsung Electronics",
    "00:18:AF": "Samsung Electronics", "00:1A:8A": "Samsung Electronics",
    "00:1B:98": "Samsung Electronics", "00:1C:43": "Samsung Electronics",
    "00:1D:25": "Samsung Electronics", "00:1E:7D": "Samsung Electronics",
    "00:1F:CC": "Samsung Electronics", "00:21:19": "Samsung Electronics",
    "00:21:D1": "Samsung Electronics", "00:23:39": "Samsung Electronics",
    "00:24:54": "Samsung Electronics", "00:26:37": "Samsung Electronics",
    "08:D4:2B": "Samsung Electronics", "34:23:BA": "Samsung Electronics",
    "5C:0A:5B": "Samsung Electronics", "78:47:1D": "Samsung Electronics",
    "84:25:DB": "Samsung Electronics", "8C:77:12": "Samsung Electronics",
    "A0:0B:BA": "Samsung Electronics", "BC:20:A4": "Samsung Electronics",
    "CC:07:AB": "Samsung Electronics", "E4:12:1D": "Samsung Electronics",
    "F4:7B:5E": "Samsung Electronics", "08:3A:F2": "Espressif",
    "10:52:1C": "Espressif", "24:0A:C4": "Espressif",
    "24:6F:28": "Espressif", "30:AE:A4": "Espressif",
    "34:85:18": "Espressif", "3C:71:BF": "Espressif",
    "58:BF:25": "Espressif", "7C:9E:BD": "Espressif",
    "84:CC:A8": "Espressif", "8C:AA:B5": "Espressif",
    "94:B9:7E": "Espressif", "98:F4:AB": "Espressif",
    "A4:CF:12": "Espressif", "AC:67:B2": "Espressif",
    "B4:E6:2D": "Espressif", "BC:DD:C2": "Espressif",
    "C4:4F:33": "Espressif", "CC:50:E3": "Espressif",
    "E8:DB:84": "Espressif", "00:12:4B": "Texas Instruments",
    "00:17:E9": "Texas Instruments", "00:18:31": "Texas Instruments",
    "00:1A:B6": "Texas Instruments", "04:A3:16": "Texas Instruments",
    "24:71:89": "Texas Instruments", "34:B1:F7": "Texas Instruments",
    "54:6C:0E": "Texas Instruments", "68:C9:0B": "Texas Instruments",
    "78:A5:04": "Texas Instruments", "7C:EC:79": "Texas Instruments",
    "88:4A:EA": "Texas Instruments", "90:59:AF": "Texas Instruments",
    "98:7B:F3": "Texas Instruments", "A0:E6:F8": "Texas Instruments",
    "B0:B4:48": "Texas Instruments", "BC:6A:29": "Texas Instruments",
    "C8:FD:19": "Texas Instruments", "D0:39:72": "Texas Instruments",
    "D4:F5:13": "Texas Instruments", "F4:5E:AB": "Texas Instruments",
    "28:CD:C1": "Raspberry Pi", "2C:CF:67": "Raspberry Pi",
    "B8:27:EB": "Raspberry Pi", "D8:3A:DD": "Raspberry Pi",
    "DC:A6:32": "Raspberry Pi", "E4:5F:01": "Raspberry Pi",
    "00:02:B3": "Intel", "00:13:E8": "Intel",
    "00:1E:64": "Intel", "00:21:6A": "Intel",
    "00:24:D7": "Intel", "3C:A9:F4": "Intel",
    "48:51:B7": "Intel", "4C:79:6E": "Intel",
    "5C:E0:C5": "Intel", "68:17:29": "Intel",
    "7C:5C:F8": "Intel", "80:86:F2": "Intel",
    "8C:70:5A": "Intel", "9C:B6:D0": "Intel",
    "A0:88:B4": "Intel", "AC:7B:A1": "Intel",
    "B4:6B:FC": "Intel", "DC:53:60": "Intel",
    "F8:16:54": "Intel", "F8:63:3F": "Intel",
    "00:0A:F7": "Broadcom", "00:10:18": "Broadcom",
    "00:1B:E9": "Broadcom", "18:C0:86": "Broadcom",
    "D4:01:29": "Broadcom", "00:02:5B": "Cambridge Silicon Radio (CSR)",
    "00:02:72": "Cambridge Silicon Radio (CSR)", "00:03:7F": "Qualcomm / Atheros",
    "00:A0:C6": "Qualcomm / Atheros", "00:0E:6D": "Qualcomm / Atheros",
    "00:50:F2": "Microsoft", "00:15:5D": "Microsoft",
    "28:18:78": "Microsoft", "7C:1E:52": "Microsoft",
    "98:5F:D3": "Microsoft", "00:01:4A": "Sony",
    "00:13:15": "Sony", "00:1D:BA": "Sony",
    "00:24:BE": "Sony", "04:5D:4B": "Sony",
    "30:17:C8": "Sony", "54:42:49": "Sony",
    "78:84:3C": "Sony", "AC:9B:0A": "Sony",
    "FC:0F:E6": "Sony", "04:52:C7": "Bose",
    "08:DF:1F": "Bose", "2C:41:A1": "Bose",
    "4C:87:5D": "Bose", "60:AB:D2": "Bose",
    "78:2B:64": "Bose", "88:C9:E8": "Bose",
    "C8:7B:23": "Bose", "04:CF:8C": "Xiaomi",
    "28:6C:07": "Xiaomi", "34:CE:00": "Xiaomi",
    "50:8F:4C": "Xiaomi", "58:44:98": "Xiaomi",
    "64:09:80": "Xiaomi", "74:23:44": "Xiaomi",
    "78:11:DC": "Xiaomi", "7C:1D:D9": "Xiaomi",
    "8C:BE:BE": "Xiaomi", "9C:99:A0": "Xiaomi",
    "A0:86:C6": "Xiaomi", "C4:0B:CB": "Xiaomi",
    "F0:B4:29": "Xiaomi", "F8:A4:5F": "Xiaomi",
    "00:18:82": "Huawei", "00:1E:10": "Huawei",
    "00:25:9E": "Huawei", "04:C0:6F": "Huawei",
    "08:19:A6": "Huawei", "20:F3:A3": "Huawei",
    "28:31:52": "Huawei", "48:46:FB": "Huawei",
    "70:72:3C": "Huawei", "80:B6:86": "Huawei",
    "AC:E2:15": "Huawei", "E0:24:7F": "Huawei",
    "F4:C7:14": "Huawei", "3C:5A:B4": "Google",
    "54:60:09": "Google", "94:EB:2C": "Google",
    "A4:77:33": "Google", "F4:F5:D8": "Google",
    "F4:F5:E8": "Google", "0C:47:C9": "Amazon",
    "34:D2:70": "Amazon", "44:65:0D": "Amazon",
    "50:DC:E7": "Amazon", "68:37:E9": "Amazon",
    "74:C2:46": "Amazon", "84:D6:D0": "Amazon",
    "A0:02:DC": "Amazon", "F0:27:2D": "Amazon",
    "FC:65:DE": "Amazon", "00:1C:62": "LG Electronics",
    "00:1E:75": "LG Electronics", "00:1F:6B": "LG Electronics",
    "10:68:3F": "LG Electronics", "34:FC:EF": "LG Electronics",
    "58:A2:B5": "LG Electronics", "64:99:5D": "LG Electronics",
    "88:C9:D0": "LG Electronics", "A8:16:B0": "LG Electronics",
    "C4:43:8F": "LG Electronics", "00:02:EE": "Nokia",
    "00:0E:ED": "Nokia", "00:12:62": "Nokia",
    "00:15:A0": "Nokia", "00:17:4B": "Nokia",
    "00:19:2D": "Nokia", "00:1A:16": "Nokia",
    "00:1C:35": "Nokia", "00:1D:6E": "Nokia",
    "00:1E:3A": "Nokia", "00:21:08": "Nokia",
    "00:22:66": "Nokia", "00:24:7C": "Nokia",
    "00:25:47": "Nokia", "00:26:68": "Nokia",
    "00:09:2D": "HTC", "00:23:76": "HTC",
    "18:87:96": "HTC", "38:E7:D8": "HTC",
    "64:A7:69": "HTC", "7C:61:93": "HTC",
    "90:21:55": "HTC", "00:07:61": "Logitech",
    "00:1F:20": "Logitech", "34:88:5D": "Logitech",
    "00:09:BF": "Nintendo", "00:16:56": "Nintendo",
    "00:17:AB": "Nintendo", "00:19:1D": "Nintendo",
    "00:1A:E9": "Nintendo", "00:1B:7A": "Nintendo",
    "00:1C:BE": "Nintendo", "00:1E:35": "Nintendo",
    "00:1F:32": "Nintendo", "00:21:47": "Nintendo",
    "00:22:4C": "Nintendo", "00:23:CC": "Nintendo",
    "00:24:1E": "Nintendo", "00:24:F3": "Nintendo",
    "00:25:A0": "Nintendo", "00:26:59": "Nintendo",
    "04:03:D6": "Nintendo", "98:B6:E9": "Nintendo",
    "00:0A:28": "Motorola", "00:0C:E5": "Motorola",
    "00:0E:C7": "Motorola", "00:11:1A": "Motorola",
    "00:13:71": "Motorola", "00:14:9A": "Motorola",
    "F4:CE:36": "Nordic Semiconductor", "00:0B:57": "Silicon Labs",
    "58:8E:81": "Silicon Labs", "84:2E:14": "Silicon Labs",
    "90:FD:9F": "Silicon Labs", "00:04:A3": "Microchip",
    "00:1E:C0": "Microchip", "D8:80:39": "Microchip",
    "00:04:9F": "NXP Semiconductors", "00:60:37": "NXP Semiconductors",
    "00:A0:50": "Cypress / Infineon", "80:EA:CA": "Dialog Semiconductor",
    "00:80:E1": "STMicroelectronics", "A4:C1:38": "Telink Semiconductor",
    "00:E0:4C": "Realtek", "00:0C:E7": "MediaTek",
    "00:0C:43": "MediaTek", "00:05:4F": "Garmin",
    "C4:D9:87": "Fitbit", "00:19:7F": "Plantronics",
    "50:C2:ED": "GN Netcom (Jabra)", "00:17:88": "Philips",
    "EC:B5:FA": "Philips", "00:21:D7": "Medtronic",
    "94:65:2D": "OnePlus", "C0:EE:FB": "OnePlus",
    "2C:5B:B8": "Oppo", "A4:3D:78": "Oppo",
    "3C:A3:48": "Vivo", "00:59:07": "Lenovo",
    "60:D9:A0": "Lenovo", "98:FA:9B": "Lenovo",
    "00:14:22": "Dell", "18:03:73": "Dell",
    "F8:BC:12": "Dell", "00:1E:0B": "HP",
    "3C:D9:2B": "HP", "00:1A:92": "ASUSTek",
    "04:D9:F5": "ASUSTek", "2C:56:DC": "ASUSTek",
    "00:01:6C": "Hon Hai / Foxconn", "00:22:68": "Hon Hai / Foxconn",
    "1C:3E:84": "Hon Hai / Foxconn", "00:22:5F": "Liteon",
    "74:DE:2B": "Liteon", "00:25:D3": "AzureWave",
    "74:C6:3B": "AzureWave",
}


SWEYNTOOTH_VENDORS: List[str] = [
    "Texas Instruments", "NXP Semiconductors", "Cypress / Infineon",
    "Dialog Semiconductor", "Microchip", "STMicroelectronics",
    "Telink Semiconductor",
]


def normalize_mac(raw: str) -> Optional[str]:
    """Return AA:BB:CC:DD:EE:FF or None."""
    if not raw:
        return None
    s = re.sub(r"[^0-9A-Fa-f]", "", raw)
    if len(s) != 12:
        return None
    s = s.upper()
    return ":".join(s[i:i + 2] for i in range(0, 12, 2))


def oui_lookup(mac: str) -> str:
    m = normalize_mac(mac)
    if not m:
        return ""
    return OUI.get(m[:8], "")


def is_locally_administered(mac: str) -> bool:
    m = normalize_mac(mac)
    return bool(m) and bool(int(m[:2], 16) & 0x02)


COD_SERVICE_BITS: Dict[int, str] = {
    13: "Limited Discoverable Mode",
    14: "LE Audio",
    15: "Reserved",
    16: "Positioning",
    17: "Networking",
    18: "Rendering",
    19: "Capturing",
    20: "Object Transfer",
    21: "Audio",
    22: "Telephony",
    23: "Information",
}


COD_MAJOR: Dict[int, str] = {
    0x00: "Miscellaneous",
    0x01: "Computer",
    0x02: "Phone",
    0x03: "LAN / Network Access Point",
    0x04: "Audio / Video",
    0x05: "Peripheral",
    0x06: "Imaging",
    0x07: "Wearable",
    0x08: "Toy",
    0x09: "Health",
    0x1F: "Uncategorized",
}


COD_MINOR_COMPUTER: Dict[int, str] = {
    0x00: "Uncategorized", 0x01: "Desktop workstation", 0x02: "Server-class computer",
    0x03: "Laptop", 0x04: "Handheld PC/PDA", 0x05: "Palm-size PC/PDA",
    0x06: "Wearable computer", 0x07: "Tablet",
}


COD_MINOR_PHONE: Dict[int, str] = {
    0x00: "Uncategorized", 0x01: "Cellular", 0x02: "Cordless", 0x03: "Smartphone",
    0x04: "Wired modem / voice gateway", 0x05: "Common ISDN access",
}


COD_MINOR_LAN: Dict[int, str] = {
    0: "Fully available", 1: "1–17% utilized", 2: "17–33% utilized",
    3: "33–50% utilized", 4: "50–67% utilized", 5: "67–83% utilized",
    6: "83–99% utilized", 7: "No service available",
}


COD_MINOR_AV: Dict[int, str] = {
    0x00: "Uncategorized", 0x01: "Wearable headset", 0x02: "Hands-free device",
    0x04: "Microphone", 0x05: "Loudspeaker", 0x06: "Headphones",
    0x07: "Portable audio", 0x08: "Car audio", 0x09: "Set-top box",
    0x0A: "HiFi audio device", 0x0B: "VCR", 0x0C: "Video camera",
    0x0D: "Camcorder", 0x0E: "Video monitor", 0x0F: "Video display and loudspeaker",
    0x10: "Video conferencing", 0x12: "Gaming / toy",
}


COD_MINOR_PERIPH_TYPE: Dict[int, str] = {
    0: "", 1: "Keyboard", 2: "Pointing device", 3: "Combo keyboard/pointing",
}


COD_MINOR_PERIPH_SUB: Dict[int, str] = {
    0x0: "Uncategorized", 0x1: "Joystick", 0x2: "Gamepad", 0x3: "Remote control",
    0x4: "Sensing device", 0x5: "Digitizer tablet", 0x6: "Card reader",
    0x7: "Digital pen", 0x8: "Handheld scanner", 0x9: "Handheld gestural input",
}


COD_MINOR_IMAGING_BITS: Dict[int, str] = {
    4: "Display", 5: "Camera", 6: "Scanner", 7: "Printer",
}


COD_MINOR_WEARABLE: Dict[int, str] = {
    0x01: "Wristwatch", 0x02: "Pager", 0x03: "Jacket", 0x04: "Helmet", 0x05: "Glasses",
    0x06: "Pin",
}


COD_MINOR_TOY: Dict[int, str] = {
    0x01: "Robot", 0x02: "Vehicle", 0x03: "Doll / action figure",
    0x04: "Controller", 0x05: "Game",
}


COD_MINOR_HEALTH: Dict[int, str] = {
    0x00: "Undefined", 0x01: "Blood pressure monitor", 0x02: "Thermometer",
    0x03: "Weighing scale", 0x04: "Glucose meter", 0x05: "Pulse oximeter",
    0x06: "Heart/pulse rate monitor", 0x07: "Health data display",
    0x08: "Step counter", 0x09: "Body composition analyzer", 0x0A: "Peak flow monitor",
    0x0B: "Medication monitor", 0x0C: "Knee prosthesis", 0x0D: "Ankle prosthesis",
    0x0E: "Generic health manager", 0x0F: "Personal mobility device",
}


def parse_cod(value: Any) -> Dict[str, Any]:
    """Decode a 24-bit Class of Device value."""
    out: Dict[str, Any] = {"raw": "", "valid": False, "major": "", "minor": "",
                           "services": [], "major_id": None, "minor_id": None}
    try:
        if isinstance(value, int):
            v = value
        else:
            v = int(str(value).strip().lower(), 16)   # CoD is always hex
    except (ValueError, TypeError):
        return out
    v &= 0xFFFFFF
    out["raw"] = f"0x{v:06x}"
    out["valid"] = True
    if v & 0x3:
        out["format_warning"] = "format-type bits are not 0b00 (non-standard CoD)"
    major = (v >> 8) & 0x1F
    minor = (v >> 2) & 0x3F
    out["major_id"], out["minor_id"] = major, minor
    out["major"] = COD_MAJOR.get(major, f"Reserved (0x{major:02x})")
    out["services"] = [name for bit, name in sorted(COD_SERVICE_BITS.items())
                       if v & (1 << bit) and name != "Reserved"]
    if major == 0x01:
        out["minor"] = COD_MINOR_COMPUTER.get(minor, f"Reserved (0x{minor:02x})")
    elif major == 0x02:
        out["minor"] = COD_MINOR_PHONE.get(minor, f"Reserved (0x{minor:02x})")
    elif major == 0x03:
        out["minor"] = COD_MINOR_LAN.get(minor >> 3, "Unknown load")
    elif major == 0x04:
        out["minor"] = COD_MINOR_AV.get(minor, f"Reserved (0x{minor:02x})")
    elif major == 0x05:
        t = COD_MINOR_PERIPH_TYPE.get(minor >> 4, "")
        sub = COD_MINOR_PERIPH_SUB.get(minor & 0x0F, f"Reserved (0x{minor & 0xF:x})")
        out["minor"] = " / ".join(x for x in (t, sub if (sub != "Uncategorized" or not t) else "") if x)
    elif major == 0x06:
        parts = [n for b, n in COD_MINOR_IMAGING_BITS.items() if v & (1 << b)]
        out["minor"] = ", ".join(parts) or "Uncategorized"
    elif major == 0x07:
        out["minor"] = COD_MINOR_WEARABLE.get(minor, f"Reserved (0x{minor:02x})")
    elif major == 0x08:
        out["minor"] = COD_MINOR_TOY.get(minor, f"Reserved (0x{minor:02x})")
    elif major == 0x09:
        out["minor"] = COD_MINOR_HEALTH.get(minor, f"Reserved (0x{minor:02x})")
    else:
        out["minor"] = "Uncategorized" if minor == 0 else f"0x{minor:02x}"
    out["limited_discoverable"] = bool(v & (1 << 13))
    return out


def cod_summary(cod: Dict[str, Any]) -> str:
    if not cod or not cod.get("valid"):
        return ""
    s = cod["major"]
    if cod.get("minor") and cod["minor"] != cod["major"]:
        s += f" / {cod['minor']}"
    return s


LMP_VERSIONS: Dict[int, str] = {
    0: "1.0b", 1: "1.1", 2: "1.2", 3: "2.0 + EDR", 4: "2.1 + EDR", 5: "3.0 + HS",
    6: "4.0", 7: "4.1", 8: "4.2", 9: "5.0", 10: "5.1", 11: "5.2", 12: "5.3",
    13: "5.4", 14: "6.0", 15: "6.1",
}


def lmp_capabilities(ver: Optional[int]) -> List[str]:
    """Return security-relevant capabilities implied by a core spec version."""
    if ver is None:
        return []
    caps = []
    if ver >= 4:
        caps.append("Secure Simple Pairing (SSP)")
    if ver >= 6:
        caps.append("Bluetooth Low Energy")
    if ver >= 7:
        caps.append("BR/EDR Secure Connections (P-256, AES-CCM)")
    if ver >= 8:
        caps.append("LE Secure Connections (ECDH P-256)")
        caps.append("LE Privacy 1.2 (controller-based address resolution)")
    if ver >= 11:
        caps.append("Encryption key size control (KNOB mitigation in spec)")
    return caps


GATT_SERVICES: Dict[int, str] = {
    0x1800: "Generic Access", 0x1801: "Generic Attribute", 0x1802: "Immediate Alert",
    0x1803: "Link Loss", 0x1804: "Tx Power", 0x1805: "Current Time",
    0x1806: "Reference Time Update", 0x1807: "Next DST Change", 0x1808: "Glucose",
    0x1809: "Health Thermometer", 0x180A: "Device Information", 0x180D: "Heart Rate",
    0x180E: "Phone Alert Status", 0x180F: "Battery", 0x1810: "Blood Pressure",
    0x1811: "Alert Notification", 0x1812: "Human Interface Device",
    0x1813: "Scan Parameters", 0x1814: "Running Speed and Cadence",
    0x1815: "Automation IO", 0x1816: "Cycling Speed and Cadence",
    0x1818: "Cycling Power", 0x1819: "Location and Navigation",
    0x181A: "Environmental Sensing", 0x181B: "Body Composition", 0x181C: "User Data",
    0x181D: "Weight Scale", 0x181E: "Bond Management", 0x181F: "Continuous Glucose Monitoring",
    0x1820: "Internet Protocol Support", 0x1821: "Indoor Positioning",
    0x1822: "Pulse Oximeter", 0x1823: "HTTP Proxy", 0x1824: "Transport Discovery",
    0x1825: "Object Transfer", 0x1826: "Fitness Machine", 0x1827: "Mesh Provisioning",
    0x1828: "Mesh Proxy", 0x1829: "Reconnection Configuration",
    0x183A: "Insulin Delivery", 0x183B: "Binary Sensor", 0x183C: "Emergency Configuration",
    0x183E: "Physical Activity Monitor", 0x1843: "Audio Input Control",
    0x1844: "Volume Control", 0x1845: "Volume Offset Control",
    0x1846: "Coordinated Set Identification", 0x1848: "Media Control",
    0x1849: "Generic Media Control", 0x184B: "Telephone Bearer",
    0x184C: "Generic Telephone Bearer", 0x184D: "Microphone Control",
    0x184E: "Audio Stream Control", 0x184F: "Broadcast Audio Scan",
    0x1850: "Published Audio Capabilities", 0x1851: "Basic Audio Announcement",
    0x1852: "Broadcast Audio Announcement", 0x1853: "Common Audio",
    0x1854: "Hearing Access", 0x1855: "Telephony and Media Audio",
    0x1856: "Public Broadcast Announcement", 0x1857: "Electronic Shelf Label",
    0xFE2C: "Google Fast Pair", 0xFD6F: "Exposure Notification",
    0xFEAA: "Eddystone (Google)", 0xFE9F: "Google", 0xFEED: "Tile",
    0xFD5A: "Samsung SmartTag", 0xFE07: "Sonos", 0xFE59: "Nordic DFU (Secure)",
    0xFEE7: "Tencent", 0xFE95: "Xiaomi", 0xFD44: "Apple (Find My accessory)",
}


CLASSIC_SERVICES: Dict[int, str] = {
    0x1101: "Serial Port (SPP)", 0x1103: "Dialup Networking", 0x1104: "IrMC Sync",
    0x1105: "OBEX Object Push", 0x1106: "OBEX File Transfer", 0x1108: "Headset",
    0x110A: "Audio Source", 0x110B: "Audio Sink", 0x110C: "A/V Remote Control Target",
    0x110D: "Advanced Audio Distribution", 0x110E: "A/V Remote Control",
    0x110F: "A/V Remote Control Controller", 0x1112: "Headset - Audio Gateway",
    0x1115: "PAN User (PANU)", 0x1116: "Network Access Point (NAP)",
    0x1117: "Group Ad-hoc Network (GN)", 0x111E: "Handsfree",
    0x111F: "Handsfree Audio Gateway", 0x1124: "Human Interface Device (HID)",
    0x112D: "SIM Access", 0x112F: "Phonebook Access - PSE", 0x1130: "Phonebook Access",
    0x1132: "Message Access Server", 0x1133: "Message Notification Server",
    0x1134: "Message Access Profile", 0x1200: "PnP Information",
    0x1203: "Generic Audio", 0x1303: "Video Source", 0x1304: "Video Sink",
    0x1400: "Health Device (HDP)", 0x1401: "HDP Source", 0x1402: "HDP Sink",
}


GATT_CHARACTERISTICS: Dict[int, str] = {
    0x2A00: "Device Name", 0x2A01: "Appearance", 0x2A02: "Peripheral Privacy Flag",
    0x2A03: "Reconnection Address", 0x2A04: "Peripheral Preferred Connection Parameters",
    0x2A05: "Service Changed", 0x2A06: "Alert Level", 0x2A07: "Tx Power Level",
    0x2A08: "Date Time", 0x2A19: "Battery Level", 0x2A23: "System ID",
    0x2A24: "Model Number String", 0x2A25: "Serial Number String",
    0x2A26: "Firmware Revision String", 0x2A27: "Hardware Revision String",
    0x2A28: "Software Revision String", 0x2A29: "Manufacturer Name String",
    0x2A2A: "IEEE 11073-20601 Regulatory Cert", 0x2A35: "Blood Pressure Measurement",
    0x2A37: "Heart Rate Measurement", 0x2A38: "Body Sensor Location",
    0x2A4A: "HID Information", 0x2A4B: "Report Map", 0x2A4C: "HID Control Point",
    0x2A4D: "Report", 0x2A4E: "Protocol Mode", 0x2A50: "PnP ID",
    0x2A18: "Glucose Measurement", 0x2A1C: "Temperature Measurement",
    0x2A5F: "PLX Continuous Measurement", 0x2A6E: "Temperature", 0x2A6F: "Humidity",
    0x2A9D: "Weight Measurement", 0x2AA6: "Central Address Resolution",
    0x2AC9: "Resolvable Private Address Only", 0x2B29: "Client Supported Features",
    0x2B2A: "Database Hash", 0x2B3A: "Server Supported Features",
    0x2A9E: "Weight Scale Feature", 0x2A8A: "First Name", 0x2A90: "Last Name",
    0x2A87: "Email Address", 0x2A85: "Date of Birth",
}


SENSITIVE_CHARACTERISTICS: Dict[int, str] = {
    0x2A25: "device serial number (stable tracking identifier)",
    0x2A23: "System ID (often derived from the MAC)",
    0x2A26: "firmware revision (enables targeted exploitation)",
    0x2A35: "blood-pressure readings (health data)",
    0x2A37: "heart-rate readings (health data)",
    0x2A18: "glucose readings (health data)",
    0x2A5F: "SpO2 readings (health data)",
    0x2A8A: "user first name (PII)", 0x2A90: "user last name (PII)",
    0x2A87: "e-mail address (PII)", 0x2A85: "date of birth (PII)",
    0x2A4D: "HID input reports (keystrokes)",
}


_BASE_UUID_RE = re.compile(r"^0000([0-9a-f]{4})-0000-1000-8000-00805f9b34fb$", re.I)


def uuid16(u: str) -> Optional[int]:
    """Extract a 16-bit SIG UUID from a 16-bit, 32-bit or 128-bit form."""
    s = (u or "").strip().lower().strip("()")
    if s.startswith("0x"):
        s = s[2:]
    if re.fullmatch(r"[0-9a-f]{4}", s):
        return int(s, 16)
    if re.fullmatch(r"[0-9a-f]{8}", s) and s.startswith("0000"):
        return int(s[4:], 16)
    m = _BASE_UUID_RE.match(s)
    if m:
        return int(m.group(1), 16)
    return None


def uuid_name(u: str) -> str:
    v = uuid16(u)
    if v is None:
        return "Vendor-specific (128-bit)"
    return (GATT_SERVICES.get(v) or CLASSIC_SERVICES.get(v) or
            GATT_CHARACTERISTICS.get(v) or f"Unassigned 0x{v:04X}")


COMPANY_IDS: Dict[int, str] = {
    0x0000: "Ericsson", 0x0001: "Nokia Mobile Phones", 0x0002: "Intel Corp.",
    0x0003: "IBM Corp.", 0x0004: "Toshiba Corp.", 0x0005: "3Com",
    0x0006: "Microsoft", 0x0007: "Lucent", 0x0008: "Motorola",
    0x0009: "Infineon Technologies", 0x000A: "Qualcomm Technologies International (CSR)",
    0x000B: "Silicon Wave", 0x000C: "Digianswer", 0x000D: "Texas Instruments",
    0x000F: "Broadcom", 0x0010: "Mitel Semiconductor", 0x0011: "Widcomm",
    0x0012: "Zeevo", 0x0013: "Atmel", 0x0015: "RTX Telecom",
    0x001D: "Qualcomm", 0x0025: "NXP Semiconductors", 0x0030: "STMicroelectronics",
    0x003F: "Bluetooth SIG", 0x0046: "MediaTek", 0x0048: "Marvell",
    0x004C: "Apple, Inc.", 0x0057: "Harman International", 0x0059: "Nordic Semiconductor ASA",
    0x005D: "Realtek Semiconductor", 0x0065: "HP Inc.", 0x0067: "GN Hearing (ReSound)",
    0x0075: "Samsung Electronics", 0x0078: "Nike", 0x0087: "Garmin International",
    0x008A: "Jawbone", 0x009E: "Bose Corporation", 0x00C4: "LG Electronics",
    0x00D2: "Dialog Semiconductor", 0x00E0: "Google", 0x00F0: "Bluegiga",
    0x0131: "Cypress Semiconductor", 0x0157: "Anhui Huami (Zepp)", 0x0171: "Amazon.com Services",
    0x0180: "Gibson Guitars", 0x01A9: "Canon", 0x01DA: "Logitech International",
    0x0211: "Telink Semiconductor", 0x02E5: "Espressif Systems", 0x02FF: "Silicon Labs",
    0x038F: "Xiaomi", 0x027D: "Huawei Technologies",
    0x0399: "Nikon", 0x03DA: "Tile, Inc.", 0x0499: "Ruuvi Innovations",
    0x05A7: "Sonos",
    0x012D: "Sony Corporation", 0x0154: "Pebble Technology",
    0x01D0: "Medtronic", 0x0100: "TomTom International", 0x0110: "Nippon Seiki",
    0x00E8: "ACTS Technologies",
}


def company_name(cid: Any) -> str:
    try:
        n = int(str(cid), 0) if isinstance(cid, str) else int(cid)
    except (ValueError, TypeError):
        return ""
    return COMPANY_IDS.get(n, f"Unknown company 0x{n:04X}")


VULNS: List[Dict[str, Any]] = [
    {
        "id": "BLUEBORNE", "name": "BlueBorne", "year": 2017, "severity": "critical",
        "cves": ["CVE-2017-1000251", "CVE-2017-1000250", "CVE-2017-0781",
                 "CVE-2017-0782", "CVE-2017-0785", "CVE-2017-8628", "CVE-2017-14315"],
        "transport": "BR/EDR",
        "description": ("Set of implementation flaws in the Linux (BlueZ/L2CAP), Android, "
                        "Windows and iOS Bluetooth stacks allowing remote code execution, "
                        "information leaks and MITM without pairing or user interaction."),
        "affected": ("Unpatched stacks from before Sept 2017 with Bluetooth enabled — "
                     "the device does not need to be discoverable, only powered/connectable."),
        "indicators": ["classic", "old-lmp", "linux-kernel<4.14"],
        "mitigation": ("Apply OS vendor patches from Sept 2017 onward; disable Bluetooth "
                       "when unused; retire devices that no longer receive updates."),
        "mitre": ["T1210", "T1068"],
        "refs": ["https://www.armis.com/research/blueborne/", "https://nvd.nist.gov/vuln/detail/CVE-2017-1000251"],
    },
    {
        "id": "KNOB", "name": "KNOB (Key Negotiation of Bluetooth)", "year": 2019,
        "severity": "high", "cves": ["CVE-2019-9506"], "transport": "BR/EDR",
        "description": ("An in-range MITM can force the BR/EDR encryption key entropy "
                        "down to 1 byte during LMP negotiation and then brute-force the "
                        "session key, decrypting or injecting traffic."),
        "affected": ("Any BR/EDR controller/host not enforcing a minimum encryption key "
                     "size of 7+ bytes (spec erratum 11838, Core 5.1+ guidance); "
                     "virtually all chips shipped before Aug 2019."),
        "indicators": ["classic", "lmp<5.1"],
        "mitigation": ("Firmware/OS updates enforcing min. 7-byte (ideally 16) key size; "
                       "BlueZ ≥ 5.51 / kernel ≥ 5.3 enforce it on Linux."),
        "mitre": ["T1557", "T1040"],
        "refs": ["https://knobattack.com/", "https://nvd.nist.gov/vuln/detail/CVE-2019-9506"],
    },
    {
        "id": "BIAS", "name": "BIAS (Bluetooth Impersonation AttackS)", "year": 2020,
        "severity": "high", "cves": ["CVE-2020-10135"], "transport": "BR/EDR",
        "description": ("Flaws in BR/EDR legacy secure-connection authentication and role "
                        "switching let an attacker impersonate a previously bonded device "
                        "without knowing the long-term link key."),
        "affected": ("BR/EDR devices that permit downgrade from Secure Connections to "
                     "legacy authentication or do not mutually authenticate."),
        "indicators": ["classic", "paired"],
        "mitigation": ("Enable 'Secure Connections Only' mode where supported; update "
                       "firmware (Core spec 5.2 erratum); remove stale bonds."),
        "mitre": ["T1557", "T1078"],
        "refs": ["https://francozappa.github.io/about-bias/", "https://nvd.nist.gov/vuln/detail/CVE-2020-10135"],
    },
    {
        "id": "SWEYNTOOTH", "name": "SweynTooth", "year": 2020, "severity": "high",
        "cves": ["CVE-2019-16336", "CVE-2019-17060", "CVE-2019-17061", "CVE-2019-17517",
                 "CVE-2019-17518", "CVE-2019-17519", "CVE-2019-17520", "CVE-2019-19192",
                 "CVE-2019-19193", "CVE-2019-19194", "CVE-2019-19195", "CVE-2019-19196",
                 "CVE-2020-10061", "CVE-2020-10069"],
        "transport": "LE",
        "description": ("A family of BLE link-layer / SMP implementation bugs in SoC SDKs "
                        "causing crashes, deadlocks, memory corruption and security "
                        "bypass (e.g. Zero-LTK key installation)."),
        "affected": ("BLE products built on vulnerable SDKs from Texas Instruments, NXP, "
                     "Cypress, Dialog, Microchip, STMicroelectronics and Telink — "
                     "common in medical devices, locks, wearables and IoT sensors."),
        "indicators": ["ble", "soc-vendor"],
        "mitigation": ("Update device firmware to a release built on a patched SDK; ask "
                       "the vendor for a SweynTooth statement for medical/IoT gear."),
        "mitre": ["T1499", "T1210"],
        "refs": ["https://asset-group.github.io/disclosures/sweyntooth/"],
    },
    {
        "id": "BLEEDINGTOOTH", "name": "BleedingTooth", "year": 2020, "severity": "high",
        "cves": ["CVE-2020-12351", "CVE-2020-12352", "CVE-2020-24490"],
        "transport": "BR/EDR + LE (Linux host)",
        "description": ("Linux kernel BlueZ flaws (A2MP type confusion, stack info leak, "
                        "extended-advertising heap overflow) enabling zero-click RCE from a "
                        "nearby attacker who knows the BD address."),
        "affected": "Linux kernels before 5.9 with Bluetooth enabled (fixes backported by distros).",
        "indicators": ["local-linux", "kernel<5.9"],
        "mitigation": "Upgrade to kernel ≥ 5.9 or a distro kernel with the backported fixes.",
        "mitre": ["T1210", "T1068"],
        "refs": ["https://google.github.io/security-research/pocs/linux/bleedingtooth/writeup.html"],
    },
    {
        "id": "BLURTOOTH", "name": "BLURtooth (CTKD key overwrite)", "year": 2020,
        "severity": "medium", "cves": ["CVE-2020-15802"], "transport": "Dual mode",
        "description": ("Cross-Transport Key Derivation in Bluetooth 4.2–5.0 can overwrite "
                        "a strong key with a weaker one, enabling unauthenticated "
                        "re-pairing and MITM."),
        "affected": "Dual-mode (BR/EDR + LE) devices implementing CTKD on Core 4.2–5.0.",
        "indicators": ["dual", "lmp 4.2-5.0"],
        "mitigation": "Core 5.1+ restrictions on CTKD; vendor updates; avoid pairing in public.",
        "mitre": ["T1557"],
        "refs": ["https://kb.cert.org/vuls/id/589825"],
    },
    {
        "id": "BRAKTOOTH", "name": "BrakTooth", "year": 2021, "severity": "high",
        "cves": ["CVE-2021-28139", "CVE-2021-34143", "CVE-2021-34144", "CVE-2021-34145",
                 "CVE-2021-34146", "CVE-2021-34147", "CVE-2021-34148", "CVE-2021-34149",
                 "CVE-2021-34150", "CVE-2021-31609", "CVE-2021-31610", "CVE-2021-31611",
                 "CVE-2021-31612", "CVE-2021-31613", "CVE-2021-31785", "CVE-2021-31786"],
        "transport": "BR/EDR",
        "description": ("BR/EDR LMP/baseband firmware bugs in commercial SoCs causing "
                        "DoS, firmware deadlock and (Espressif ESP32) arbitrary code "
                        "execution."),
        "affected": ("Classic Bluetooth SoCs from Espressif, Infineon (Cypress), Intel, "
                     "Qualcomm, Bluetrum, Zhuhai Jieli, Actions, Harman, Silabs, TI."),
        "indicators": ["classic", "soc-vendor"],
        "mitigation": "Firmware updates for the controller; ESP-IDF patched releases.",
        "mitre": ["T1499", "T1210"],
        "refs": ["https://asset-group.github.io/disclosures/braktooth/"],
    },
    {
        "id": "BLESA", "name": "BLESA (BLE Spoofing Attacks)", "year": 2020,
        "severity": "medium", "cves": ["CVE-2020-9770"], "transport": "LE",
        "description": ("Reconnection handling in some BLE stacks does not enforce "
                        "authentication, letting a spoofed peripheral feed false data to "
                        "a previously bonded central."),
        "affected": "BlueZ, iOS < 13.4, Fluoride (Android) and some IoT central stacks.",
        "indicators": ["ble", "paired"],
        "mitigation": "Update host stacks; require encrypted/authenticated reads on reconnect.",
        "mitre": ["T1557"],
        "refs": ["https://www.usenix.org/conference/woot20/presentation/wu"],
    },
    {
        "id": "BLUEFRAG", "name": "BlueFrag", "year": 2020, "severity": "critical",
        "cves": ["CVE-2020-0022"], "transport": "BR/EDR",
        "description": ("Android Fluoride L2CAP reassembly bug allowing proximity RCE on "
                        "Android 8/9 when Bluetooth is enabled."),
        "affected": "Android 8.0–9.0 before the Feb 2020 security patch level.",
        "indicators": ["classic", "android"],
        "mitigation": "Install Android security patch level 2020-02-01 or later.",
        "mitre": ["T1210"],
        "refs": ["https://insinuator.net/2020/04/cve-2020-0022-an-android-8-0-9-0-bluetooth-zero-click-rce-bluefrag/"],
    },
    {
        "id": "MITM-JUSTWORKS", "name": "Just Works / Legacy-pairing MITM", "year": 2007,
        "severity": "medium", "cves": [], "transport": "BR/EDR + LE",
        "description": ("Just Works association (and LE Legacy pairing's TK=0) provides no "
                        "MITM protection; LE Legacy pairing keys can be cracked offline "
                        "from a captured pairing (crackle)."),
        "affected": ("Devices without display/keyboard I/O capability, LE Legacy pairing "
                     "devices, and pre-2.1 PIN-code BR/EDR devices."),
        "indicators": ["legacy-pairing", "no-io"],
        "mitigation": ("Prefer LE Secure Connections with Numeric Comparison / Passkey; "
                       "pair only in a controlled location; use OOB where available."),
        "mitre": ["T1557", "T1040"],
        "refs": ["https://www.bluetooth.com/learn-about-bluetooth/key-attributes/bluetooth-security/"],
    },
    {
        "id": "BLUFFS", "name": "BLUFFS (session key reuse)", "year": 2023,
        "severity": "medium", "cves": ["CVE-2023-24023"], "transport": "BR/EDR",
        "description": ("Architectural flaws in BR/EDR session key derivation let an "
                        "attacker force reuse of a weak session key across sessions, "
                        "breaking forward and future secrecy."),
        "affected": "BR/EDR implementations on Core 4.2 through 5.4.",
        "indicators": ["classic"],
        "mitigation": "Vendor patches; enforce Secure Connections Only mode; minimum key size 16.",
        "mitre": ["T1557"],
        "refs": ["https://nvd.nist.gov/vuln/detail/CVE-2023-24023"],
    },
    {
        "id": "HID-INJECT", "name": "Unauthenticated HID keystroke injection", "year": 2023,
        "severity": "high", "cves": ["CVE-2023-45866"], "transport": "BR/EDR",
        "description": ("Several host stacks (Android, Linux/BlueZ, macOS, iOS) accepted an "
                        "unauthenticated HID connection, letting an attacker in range "
                        "inject keystrokes as a fake keyboard."),
        "affected": "BlueZ before 5.71 with ClassicBondedOnly=false; affected Android/Apple builds.",
        "indicators": ["local-linux", "bluez<5.71"],
        "mitigation": "Upgrade BlueZ ≥ 5.71 and set ClassicBondedOnly=true in input.conf.",
        "mitre": ["T1200", "T1056.001"],
        "refs": ["https://nvd.nist.gov/vuln/detail/CVE-2023-45866"],
    },
]


VULN_BY_ID: Dict[str, Dict[str, Any]] = {v["id"]: v for v in VULNS}


SENSITIVE_KEYWORDS: List[Tuple[str, str, str]] = [
    # (regex, category, severity)
    (r"\b(insulin|pump|cgm|dexcom|libre|omnipod|medtronic|glucose|pacemaker|"
     r"oximeter|spo2|bp ?monitor|blood ?pressure|ecg|holter|nebuli[sz]er|hearing ?aid)\b",
     "medical device", "high"),
    (r"\b(lock|deadbolt|august|nuki|yale|kwikset|ultraloq|tapkey|smart ?lock|padlock|"
     r"door|garage|gate|safe)\b", "physical access control", "high"),
    (r"\b(keyboard|keypad|kbd|k\d{3,4}|mx ?keys|magic ?keyboard)\b",
     "keyboard (keystroke data)", "medium"),
    (r"\b(mouse|trackpad|presenter|clicker|remote)\b", "input device", "low"),
    (r"\b(car|obd|elm327|carplay|android ?auto|uconnect|sync|toyota|honda|bmw|"
     r"tesla|ford|vw)\b", "vehicle / OBD", "medium"),
    (r"\b(pos|payment|card ?reader|square|sumup|izettle|zettle|verifone|ingenico)\b",
     "payment terminal", "high"),
    (r"\b(camera|cam|baby ?monitor|doorbell|ring)\b", "camera / monitor", "medium"),
    (r"\b(scale|thermometer|fitbit|garmin|whoop|oura|mi ?band|watch|band)\b",
     "wearable / health tracker", "low"),
    (r"\b(printer|scanner|mfp)\b", "printer / imaging", "low"),
    (r"\b(plc|scada|hmi|beacon|gateway|sensor|thermostat|hub)\b",
     "IoT / OT gateway", "medium"),
]


VULN_NAME_PATTERNS: List[Tuple[str, str, str]] = [
    (r"^(hc-0[5-6]|hc-08|jdy-\d+|bt05|hm-1[0-9]|mlt-bt05|at-09)\b",
     "Serial BLE/SPP module (HC-05/06, JDY, HM-10) — default PIN 1234/0000, no auth on UART bridge",
     "high"),
    (r"^esp32|^esp-?idf|^nodemcu", "ESP32 dev firmware — check for BrakTooth patched ESP-IDF", "medium"),
    (r"^(itag|i-tag|tracker|smart ?tag)\b", "Cheap iTag-style tracker — unauthenticated GATT write", "low"),
    (r"^(ble ?keyboard|bt ?keyboard)\b", "Generic BLE keyboard — often Just Works pairing", "medium"),
    (r"^(obdii|obd2|v-?link|elm ?327)", "ELM327 OBD-II dongle — static PIN, raw CAN access", "high"),
    (r"^(qpaas|lock|smartlock|bt-lock)", "Generic smart lock — verify challenge-response auth", "high"),
    (r"^(android ?bt|bluez|raspberrypi|kali)", "General-purpose OS host advertising default name", "low"),
    (r"^(magicblue|ledble|triones|happy ?lighting|elk-?bledom)",
     "Unauthenticated BLE light controller (writes accepted without pairing)", "low"),
    (r"^(airtag|find ?my|chipolo|tile)\b", "Item tracker — potential stalking vector", "medium"),
    (r"^(galaxy ?buds|airpods|jabra|wh-1000|bose)", "Audio wearable — check firmware for recent CVEs", "info"),
]


DEFAULT_PINS: Dict[str, str] = {
    "HC-05": "1234", "HC-06": "1234", "JDY": "1234", "HM-10": "000000",
    "ELM327": "1234 / 0000", "Car kit": "0000",
}
