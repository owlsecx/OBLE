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

__version__ = "1.0.1"
__author__ = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
