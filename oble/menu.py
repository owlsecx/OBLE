"""Main menu and dispatch table."""

from __future__ import annotations

from .interactive import module_compare
from . import ui
import sys
import time

from .identity import __website__
from .interactive import module_about, module_adapters, module_cod, module_demo, module_device_detail, module_export_last, module_kb, module_live_scan, module_oui, module_parse, module_settings
from .ui import C, banner, clear, color, err, pause, terminal_width, warn


_MENU_ITEMS = [
    ("1", C.GREEN,   "Local Adapters",   "hciconfig / bluetoothctl / sysfs / BlueZ conf"),
    ("2", C.GREEN,   "Live Discovery",   "passive listing via local adapter"),
    ("3", C.GREEN,   "Analyze Capture",  "paste or load scan output (offline)"),
    ("4", C.CYAN,    "Device Detail",    "inspect a device from the last report"),
    ("5", C.CYAN,    "OUI Lookup",       "vendor + address-type analysis"),
    ("6", C.CYAN,    "CoD Decoder",      "major / minor / service classes"),
    ("7", C.MAGENTA, "Knowledge Base",   "vulns, GATT, company IDs, LMP"),
    ("8", C.MAGENTA, "Export Last",      "TXT / MD / JSON / CSV / SARIF"),
    ("9", C.YELLOW,  "Demo & Self-test", "synthetic captured output"),
    ("C", C.CYAN,    "Compare Reports",  "what is new, what was resolved"),
    ("S", C.BLUE,    "Settings",         ""),
    ("A", C.BLUE,    "About",            ""),
    ("X", C.RED,     "Exit",             ""),
]


_DISPATCH = {
    "1": module_adapters, "2": module_live_scan, "3": module_parse,
    "4": module_device_detail, "5": module_oui, "6": module_cod, "7": module_kb,
    "8": module_export_last, "9": module_demo, "C": module_compare, "S": module_settings, "A": module_about,
}


def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if ui._NO_COLOR else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
