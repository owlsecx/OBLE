# OBLE — read-only Bluetooth / BLE security auditor & risk grader.
#
# Enumerates local adapters and the BlueZ stack, parses passive discovery
# output you captured yourself, decodes Class-of-Device / OUI / GATT / company
# IDs, flags known vulnerability classes and grades risk. Strictly read-only and
# offline: it never pairs, connects, attacks a device, or touches the network.
#
# Author  : khaled.s.haddad
# Website : owlsec.org
# License : GPL-3.0

from .identity import __author__, __license__, __version__, __website__
