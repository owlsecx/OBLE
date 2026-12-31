"""Non-interactive CLI and the entry point."""

from __future__ import annotations

from .compare import show_diff
from .compare import read_report
from .compare import compare_reports
from .accepted import apply_accepted
from .accepted import load_accepted
from .interrupt import single_interrupt
import argparse
import sys
import json
import traceback
from pathlib import Path
from typing import Any, Dict, List, Optional

from .identity import __version__, __website__
from .assess import build_report
from .config import CONFIG
from .constants import SEVERITIES, sev_rank
from .demo import run_demo, self_test
from .devices import DeviceSet, classify_address, enrich_devices, live_discovery, parse_capture
from .export import _EXPORTERS, export_report
from .interactive import load_text, print_oui
from .knowledge import VULNS, VULN_BY_ID, cod_summary, is_locally_administered, normalize_mac, oui_lookup, parse_cod, uuid_name
from .local import enumerate_adapters
from .menu import main_menu
from .report import render_report, render_vuln
from .ui import C, color, err, ok, section, set_no_color


_EPILOG = """examples:
  OBLE --adapters                          local adapter + stack audit
  OBLE --scan 15                           live discovery (15 s) + audit
  OBLE --parse capture.txt                 audit captured scan output
  cat scan.log | OBLE --parse -            ...from stdin
  OBLE --parse cap.txt --format sarif -o oble.sarif
  OBLE --parse cap.txt --min-severity medium --fail-on high
  OBLE --oui B8:27:EB:12:34:56             vendor + address analysis
  OBLE --cod 0x5a020c                      decode Class of Device
  OBLE --vulns [KNOB]                      vulnerability reference
  OBLE --demo                              self-test with synthetic data

exit codes: 0 ok · 1 error · 2 --fail-on threshold reached
OBLE is read-only: it never pairs, connects or attacks devices."""


def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0


def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OBLE", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OBLE — read-only Bluetooth / BLE security auditor (no attacks, no network)")
    parser.add_argument("--adapters", action="store_true", help="enumerate & audit local adapters/stack")
    parser.add_argument("--scan", nargs="?", type=int, const=-1, metavar="SECONDS",
                        help="live discovery via local adapter (default from config)")
    parser.add_argument("--parse", metavar="FILE", action="append",
                        help="audit captured scan output from FILE ('-' = stdin); repeatable")
    parser.add_argument("--input-format", choices=["auto", "bluetoothctl", "hcitool", "btmgmt", "generic"],
                        default="auto", help="force parser for --parse")
    parser.add_argument("--with-adapters", action="store_true",
                        help="also include local adapter checks with --parse")
    parser.add_argument("--oui", metavar="MAC", help="OUI vendor + address-type lookup")
    parser.add_argument("--cod", metavar="HEX", help="decode a Class-of-Device value")
    parser.add_argument("--uuid", metavar="UUID", help="resolve a GATT/SDP UUID")
    parser.add_argument("--vulns", nargs="?", const="all", metavar="ID",
                        help="vulnerability reference (all or one id: " + ",".join(VULN_BY_ID) + ")")
    parser.add_argument("--demo", action="store_true", help="run on synthetic captured output + self-test")
    parser.add_argument("--min-severity", choices=SEVERITIES, help="hide findings below this level")
    parser.add_argument("--fail-on", choices=SEVERITIES[:-1], metavar="SEV",
                        help="exit 2 if any finding ≥ SEV (critical|high|medium|low|info)")
    parser.add_argument("--format", choices=list(_EXPORTERS), help="output format (txt|md|json|csv|sarif)")
    parser.add_argument("--json", action="store_true", help="shortcut for --format json")
    parser.add_argument("-o", "--output", help="write report to file")
    parser.add_argument("--timeout", type=float, help="per local command timeout (s)")
    parser.add_argument("--accept", metavar="FILE", help="JSON list of accepted findings (see the README)")
    parser.add_argument("--baseline", metavar="OLD.json",
                        help="audit, then show what is new and what was resolved since a saved report")
    parser.add_argument("--compare", nargs=2, metavar=("OLD.json", "NEW.json"), help="compare two saved reports")
    parser.add_argument("-q", "--quiet", action="store_true", help="hide passed checks")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version",
                        version=f"OBLE {__version__} ({__website__})")
    args = parser.parse_args(argv)

    if args.no_color:
        set_no_color(True)
    if args.timeout is not None:
        if not 0.5 <= args.timeout <= 120:
            parser.error("--timeout must be between 0.5 and 120")
        CONFIG["timeout"] = args.timeout
    minimum = args.min_severity or CONFIG.get("min_severity", "info")
    if minimum not in SEVERITIES:
        minimum = "info"
    by_name = Path(args.output).suffix.lower().lstrip(".") if args.output else ""
    fmt = "json" if args.json else (args.format or (by_name if by_name in _EXPORTERS else "txt" if args.output else ""))

    if args.compare:
        try:
            diff = compare_reports(*(read_report(p) for p in args.compare))
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
        return show_diff(diff, fmt or "txt", args.output, args.fail_on or CONFIG.get("fail_on", "none"), _emit)
    if args.oui:
        m = normalize_mac(args.oui) or normalize_mac((args.oui.strip() + ":00:00:00")[:17])
        if not m:
            print("[ERROR] invalid MAC/OUI", file=sys.stderr); return 1
        if fmt == "json":
            return _emit(json.dumps({"address": m, "vendor": oui_lookup(m),
                                     "locally_administered": is_locally_administered(m),
                                     "if_public": classify_address(m, "public"),
                                     "if_random": classify_address(m, "random")}, indent=2), args.output)
        print_oui(m); return 0
    if args.cod:
        c = parse_cod(args.cod)
        if not c["valid"]:
            print("[ERROR] invalid CoD", file=sys.stderr); return 1
        if fmt == "json":
            return _emit(json.dumps(c, indent=2), args.output)
        print(f"{c['raw']}: {cod_summary(c)}  services: {', '.join(c['services']) or '-'}")
        return 0
    if args.uuid:
        print(f"{args.uuid} → {uuid_name(args.uuid)}"); return 0
    if args.vulns:
        sel = VULNS if args.vulns.lower() == "all" else \
            [v for v in VULNS if v["id"].lower() == args.vulns.lower() or args.vulns.lower() in v["name"].lower()]
        if not sel:
            print(f"[ERROR] unknown vulnerability id '{args.vulns}'", file=sys.stderr); return 1
        if fmt == "json":
            return _emit(json.dumps(sel, indent=2, ensure_ascii=False), args.output)
        for v in sel:
            render_vuln(v)
        return 0

    accepted = []
    if args.accept or CONFIG.get("accept_file"):
        try:
            accepted = load_accepted(args.accept or CONFIG["accept_file"])
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
    rep: Optional[Dict[str, Any]] = None
    if args.demo:
        rep = run_demo()
        if not fmt:
            render_report(rep, minimum, not args.quiet)
            section("Self-test")
            res = self_test()
            for name, passed in res:
                (ok if passed else err)(name)
            if not all(p for _, p in res):
                return 1
    elif args.parse:
        ds = DeviceSet()
        for src in args.parse:
            try:
                text = sys.stdin.read() if src == "-" else load_text(src)
            except (OSError, ValueError) as e:
                print(f"[ERROR] {e}", file=sys.stderr); return 1
            ds.merge(parse_capture(text, args.input_format))
        enrich_devices(ds)
        if not ds:
            print("[ERROR] no Bluetooth addresses recognised in input", file=sys.stderr); return 1
        env = enumerate_adapters() if args.with_adapters else None
        rep = build_report(env, ds, "captured: " + ", ".join(args.parse))
    elif args.scan is not None:
        secs = args.scan if args.scan > 0 else int(CONFIG["scan_seconds"])
        env = enumerate_adapters()
        if not env["adapters"]:
            print("[!] No Bluetooth adapter available — cannot run live discovery.", file=sys.stderr)
            for n in env["notes"]:
                print(f"    - {n}", file=sys.stderr)
            rep = build_report(env, DeviceSet(), "live discovery (no adapter)")
        else:
            print(f"[*] discovering for {secs}s (read-only) ...", file=sys.stderr)
            ds, notes, _raw = live_discovery(secs)
            rep = build_report(env, ds, f"live discovery {secs}s", notes)
    elif args.adapters:
        env = enumerate_adapters()
        rep = build_report(env, None, "local adapters")
    else:
        parser.print_help()
        return 0

    if accepted:
        rep = apply_accepted(rep, accepted)
    rep["min_severity"] = minimum
    if args.baseline:
        try:
            diff = compare_reports(read_report(args.baseline), rep)
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
        return show_diff(diff, fmt or "txt", args.output, args.fail_on or CONFIG.get("fail_on", "none"), _emit)
    rc = 0
    if fmt:
        rc = _emit(export_report(rep, fmt, minimum), args.output)
    elif not args.demo:
        render_report(rep, minimum, not args.quiet)
    if args.fail_on:
        hit = [f for f in rep["findings"] if sev_rank(f["severity"]) >= sev_rank(args.fail_on)
               and f["severity"] != "pass"]
        if hit:
            print(f"[FAIL] {len(hit)} finding(s) at or above '{args.fail_on}'", file=sys.stderr)
            return 2
    return rc


def main() -> None:
    single_interrupt()
    if len(sys.argv) > 1:
        try:
            sys.exit(cli_main())
        except KeyboardInterrupt:
            print("\n[!] Interrupted.", file=sys.stderr)
            sys.exit(130)
    else:
        try:
            main_menu()
        except (KeyboardInterrupt, EOFError):
            print(color("\n\n  [!] Interrupted. Goodbye!\n", C.YELLOW))
            sys.exit(0)
        except Exception as e:
            print(color(f"\n  [✘] Fatal error: {e}", C.RED))
            traceback.print_exc()
            sys.exit(1)
