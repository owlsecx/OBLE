"""Synthetic environment and the --demo self-test."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from .assess import build_report
from .devices import classify_address, parse_capture
from .knowledge import OUI, company_name, oui_lookup, parse_cod, uuid16
from .local import merge_adapters, parse_bluetoothctl_show, parse_hciconfig, parse_ini_like
from .ui import stamp


DEMO_HCICONFIG = """hci0:	Type: Primary  Bus: USB
	BD Address: 3C:A9:F4:12:34:56  ACL MTU: 1021:4  SCO MTU: 96:6
	UP RUNNING PSCAN ISCAN
	RX bytes:18234 acl:120 sco:0 events:1043 errors:0
	TX bytes:9921 acl:118 sco:0 commands:211 errors:0
	Features: 0xbf 0xfe 0x0f 0xfe 0xdb 0xff 0x7b 0x87
	Packet type: DM1 DM3 DM5 DH1 DH3 DH5 HV1 HV2 HV3
	Link policy: RSWITCH SNIFF
	Link mode: SLAVE ACCEPT
	Name: 'khaled-laptop'
	Class: 0x6c010c
	Service Classes: Rendering, Capturing, Audio, Telephony
	Device Class: Computer, Laptop
	HCI Version: 4.2 (0x8)  Revision: 0x100
	LMP Version: 4.2 (0x8)  Subversion: 0x100
	Manufacturer: Intel Corp. (2)
"""


DEMO_SHOW = """Controller 3C:A9:F4:12:34:56 (public)
	Name: khaled-laptop
	Alias: khaled-laptop
	Class: 0x006c010c
	Powered: yes
	Discoverable: yes
	DiscoverableTimeout: 0x00000000
	Pairable: yes
	PairableTimeout: 0x00000000
	UUID: Generic Attribute Profile (00001801-0000-1000-8000-00805f9b34fb)
	UUID: A/V Remote Control        (0000110e-0000-1000-8000-00805f9b34fb)
	Modalias: usb:v1D6Bp0246d0547
	Discovering: no
	Roles: central
	Roles: peripheral
"""


DEMO_MAIN_CONF = """[General]
DiscoverableTimeout = 0
JustWorksRepairing = always
#Privacy = off
[Policy]
AutoEnable=true
"""


DEMO_INPUT_CONF = """[General]
ClassicBondedOnly=false
"""


DEMO_CAPTURE = """## bluetoothctl scan on
[bluetooth]# scan on
Discovery started
[CHG] Controller 3C:A9:F4:12:34:56 Discovering: yes
[NEW] Device F4:F1:5A:AA:10:01 Khaled's iPhone
[NEW] Device C1:22:33:44:55:66 Dexcom G6 CGM
[NEW] Device 4A:8B:11:22:33:44 4A-8B-11-22-33-44
[NEW] Device D8:80:39:AB:CD:EF Nuki Smart Lock
[NEW] Device 24:0A:C4:9A:00:11 ESP32-Gateway
[CHG] Device C1:22:33:44:55:66 RSSI: -48
[CHG] Device C1:22:33:44:55:66 ManufacturerData Key: 0x00d0
[CHG] Device D8:80:39:AB:CD:EF RSSI: -55
[CHG] Device 4A:8B:11:22:33:44 ManufacturerData Key: 0x004c
[CHG] Device 4A:8B:11:22:33:44 RSSI: -77
[DEL] Device 4A:8B:11:22:33:44 4A-8B-11-22-33-44

## bluetoothctl info
Device C1:22:33:44:55:66 (random)
	Name: Dexcom G6 CGM
	Alias: Dexcom G6 CGM
	Paired: no
	Trusted: no
	Blocked: no
	Connected: no
	LegacyPairing: no
	UUID: Continuous Glucose Monitoring (0000181f-0000-1000-8000-00805f9b34fb)
	UUID: Device Information        (0000180a-0000-1000-8000-00805f9b34fb)
	RSSI: -48
	TxPower: 4

Device 00:1F:20:11:22:33 (public)
	Name: Logitech K810 Keyboard
	Alias: Logitech K810 Keyboard
	Class: 0x00002540
	Icon: input-keyboard
	Paired: yes
	Trusted: yes
	Blocked: no
	Connected: no
	LegacyPairing: yes
	UUID: Human Interface Device... (00001124-0000-1000-8000-00805f9b34fb)
	UUID: PnP Information           (00001200-0000-1000-8000-00805f9b34fb)
	Modalias: usb:v046DpB319d1200

Device 04:52:C7:66:77:88 (public)
	Name: Bose QC35 II
	Class: 0x00240418
	Icon: audio-headphones
	Paired: yes
	Bonded: yes
	Trusted: yes
	Connected: no
	LegacyPairing: no
	UUID: Audio Sink                (0000110b-0000-1000-8000-00805f9b34fb)
	UUID: Handsfree                 (0000111e-0000-1000-8000-00805f9b34fb)

Device D8:80:39:AB:CD:EF (public)
	Name: Nuki Smart Lock
	Paired: no
	Trusted: yes
	Connected: no
	UUID: Vendor specific           (a92ee200-5501-11e4-916c-0800200c9a66)

## hcitool scan
Scanning ...
	00:14:03:05:5C:21	HC-05
	88:C9:E8:01:02:03	Car Multimedia OBD
## hcitool inq
Inquiring ...
	00:14:03:05:5C:21	clock offset: 0x1d2e	class: 0x001f00
	88:C9:E8:01:02:03	clock offset: 0x0a11	class: 0x340408

## hcitool lescan
LE Scan ...
F4:CE:36:01:02:03 Mi Band 6
E1:02:03:04:05:06 (unknown)
6F:12:34:56:78:9A iTAG
F4:CE:36:01:02:03 (unknown)

## btmgmt find
Discovery started
hci0 type 7 discovering on
hci0 dev_found: A4:C1:38:10:20:30 type LE Public rssi -66 flags 0x0000
AD flags 0x06
name ATC_Thermometer
hci0 dev_found: 00:12:4B:00:AA:BB type LE Public rssi -59 flags 0x0004
name OmniPod Insulin Pump
hci0 dev_found: B8:27:EB:CC:DD:EE type BR/EDR rssi -71 flags 0x0000
name raspberrypi
dev_class 0x6c0000
"""


def demo_env() -> Dict[str, Any]:
    ads = merge_adapters(parse_hciconfig(DEMO_HCICONFIG), parse_bluetoothctl_show(DEMO_SHOW))
    return {"adapters": ads, "notes": ["DEMO: synthetic adapter/stack data — not this host."],
            "tools": {}, "rfkill": [], "timestamp": stamp(),
            "bluez_conf": {"present": True, "main.conf": parse_ini_like(DEMO_MAIN_CONF),
                           "input.conf": parse_ini_like(DEMO_INPUT_CONF)},
            "versions": {"os": "Linux", "kernel": "5.4.0-42-generic", "kernel_t": (5, 4, 0),
                         "bluez": "5.53", "bluez_t": (5, 53)}}


def run_demo() -> Dict[str, Any]:
    ds = parse_capture(DEMO_CAPTURE)
    return build_report(demo_env(), ds, "demo (synthetic captured output)")


def self_test() -> List[Tuple[str, bool]]:
    """Internal consistency checks used by --demo."""
    r: List[Tuple[str, bool]] = []
    c = parse_cod("0x240404")
    r.append(("CoD 0x240404 = Audio/Video / Wearable headset",
              c["major"] == "Audio / Video" and c["minor"] == "Wearable headset"
              and "Audio" in c["services"] and "Rendering" in c["services"]))
    c = parse_cod("0x002540")
    r.append(("CoD 0x002540 = Peripheral / Keyboard", c["major"] == "Peripheral" and c["minor"] == "Keyboard"))
    c = parse_cod("0x000918")
    r.append(("CoD 0x000918 = Health / Heart rate monitor", c["minor"] == "Heart/pulse rate monitor"))
    r.append(("OUI B8:27:EB → Raspberry Pi", oui_lookup("b8-27-eb-00-00-01") == "Raspberry Pi"))
    r.append(("Random static detection", classify_address("C1:22:33:44:55:66", "random")["subtype"] == "static"))
    r.append(("RPA detection", "resolvable" in classify_address("4A:8B:11:22:33:44", "random")["subtype"]))
    r.append(("UUID16 from 128-bit", uuid16("0000180d-0000-1000-8000-00805f9b34fb") == 0x180D))
    r.append(("Company 0x004C = Apple", company_name(0x004C).startswith("Apple")))
    r.append(("OUI table ≥ 250 prefixes", len(OUI) >= 250))
    ds = parse_capture(DEMO_CAPTURE)
    r.append(("Demo capture parsed ≥ 12 devices", len(ds) >= 12))
    r.append(("hcitool inq class merged", (ds.devices.get("00:14:03:05:5C:21") or {}).get("cod", {}).get("valid", False)))
    return r
