<h1 align="center">🦉 OBLE</h1>

<p align="center"><b>Read-only Bluetooth / BLE Security Auditor &amp; Risk Grader</b><br/>
adapters · passive discovery · Class-of-Device · OUI · GATT · vuln classes · risk grade</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OWireless-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python%203-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OBLE/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Assess only devices you own or are authorised to test. OBLE is read-only and uses no radio to attack. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OBLE is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OBLE audits the Bluetooth / BLE posture of a Linux host and the devices around it,
entirely read-only. It enumerates local adapters and the BlueZ stack, parses scan
output you captured with `bluetoothctl` / `hcitool` / `btmgmt`, decodes
Class-of-Device, OUI vendors, GATT services and company identifiers, analyses BLE
address privacy, flags known vulnerability classes (BlueBorne, KNOB, BIAS,
SweynTooth, BleedingTooth…) and produces a weighted A+…F risk grade with
remediation.

---

---

## 💭 Why I built this

Bluetooth security tooling is almost all offensive — scanners that pair, connect
and poke at devices. On an engagement I often just need to answer "is this host's
Bluetooth stack configured safely, and what do the devices around it reveal about
themselves" without touching anything. OBLE is deliberately the boring, safe half:
it reads the adapter and BlueZ config, takes a scan capture I already made, and
tells me which devices use rotating addresses vs a fixed MAC, which advertise
sensitive GATT services, and where the stack settings are weak — then grades it.
Nothing it does can change or attack a device. That is OBLE.

— Khaled.s.Haddad

---

---

## ✨ Features

- **Local adapter & stack enumeration** — `hciconfig -a`, `bluetoothctl show`,
  `/sys/class/bluetooth`, `rfkill`, BlueZ `main.conf` (read-only, with timeouts)
- **Passive discovery parsing** — `bluetoothctl`, `hcitool` scan/lescan/inq,
  `btmgmt find`; tolerant parsers, or paste/load a capture for offline review
- **Class-of-Device decoder** (major / minor / service bits)
- **Built-in OUI vendor table** (250+ prefixes) and company-ID lookup
- **BLE address-type analysis** — public / static / RPA / NRPA privacy assessment
- **Knowledge base** — SIG GATT services & characteristics, LMP versions, and a
  vulnerability-class catalogue with MITRE ATT&CK tags
- **Assessment** of each device and the local stack, with remediation
- Weighted **A+…F risk grade**
- Export to **HTML / TXT / Markdown / JSON / CSV / SARIF 2.1.0**
- Full CLI with CI gates (`--min-severity`, `--fail-on`) and a `--demo` self-test
- **Accepted findings** — a JSON list with reason and end date keeps known exceptions out of the score
- **Comparison** — what is new and what was resolved since an earlier report

---

---

## ⚙️ Requirements

- **Linux**
- Python 3.8+ (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OBLE` from the
[v2.0.0 release](https://github.com/owlsecx/OBLE/releases/tag/v2.0.0):

```bash
chmod +x OBLE
./OBLE
```

**From source:**

```bash
git clone https://github.com/owlsecx/OBLE.git
cd OBLE
python3 -m oble --help
```

---

## 🚀 Usage

```bash
OBLE                                  # interactive menu
OBLE --demo                           # self-test with synthetic capture
OBLE --adapters                       # enumerate & audit local adapters/stack
OBLE --scan 10                        # live passive discovery (local adapter)
OBLE --parse capture.txt              # audit a captured scan (offline)
OBLE --parse capture.txt --format sarif -o oble.sarif --fail-on high
OBLE --min-severity medium --parse capture.txt
OBLE --parse capture.txt -o report.html            # the file name decides the format
OBLE --parse capture.txt --accept accepted.json    # known exceptions, see below
OBLE --parse capture.txt --baseline old.json       # new and resolved findings
OBLE --compare old.json new.json -o diff.html # two saved reports
```

Exit codes: `0` done, `1` error or a capture without a Bluetooth address, `2` the
`--fail-on` level was reached (with a comparison: by a new finding).

### Accepted findings

```json
[
  {"rule": "adapter-discoverable-always", "where": "*", "reason": "decided by the team", "expires": "2027-06-30"}
]
```

`rule` is the `check` of a finding in the JSON, CSV or HTML report. `where` is compared with the file, `file:line`, the target and the evidence of a finding and may
use `*` and `?`; `expires` is optional. Accepted findings leave the score but stay listed.

Everything is read-only; `--demo` uses synthetic data and touches no hardware.

---

Run `python3 -m oble` with no arguments for the interactive menu where available. `--help` lists every option.

---

## 🗂️ Project layout

```
LICENSE
README.md
pyproject.toml
.gitignore
oble/
oble/__init__.py
oble/__main__.py
oble/assess.py
oble/cli.py
oble/config.py
oble/constants.py
oble/demo.py
oble/devices.py
oble/export.py
oble/interactive.py
oble/knowledge.py
oble/local.py
oble/menu.py
oble/report.py
oble/save.py
oble/accepted.py
oble/compare.py
oble/html_report.py
oble/htmlkit.py
oble/identity.py
oble/interrupt.py
oble/view.py
oble/ui.py
```

---

## 🔍 Transparency

OBLE is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** Verify it
yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OBLE/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
