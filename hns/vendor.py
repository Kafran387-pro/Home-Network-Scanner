"""MAC address to vendor lookup.

A small, curated set of OUIs ships with the tool so lookups work offline.
``hns oui --update`` downloads the full IEEE registry into the user data
directory, which then takes precedence over the built-in table.
"""

from __future__ import annotations

import csv
import urllib.request
from pathlib import Path

from .netinfo import is_locally_administered, normalize_mac

OUI_URL = "https://standards-oui.ieee.org/oui/oui.csv"

# Small offline subset.  Keys are six upper-case hex digits.
BUILTIN_OUI: dict[str, str] = {
    "000393": "Apple, Inc.",
    "000502": "Apple, Inc.",
    "000A27": "Apple, Inc.",
    "000A95": "Apple, Inc.",
    "001B63": "Apple, Inc.",
    "001CB3": "Apple, Inc.",
    "001E52": "Apple, Inc.",
    "001EC2": "Apple, Inc.",
    "002500": "Apple, Inc.",
    "0026B0": "Apple, Inc.",
    "3C22FB": "Apple, Inc.",
    "A483E7": "Apple, Inc.",
    "D89695": "Apple, Inc.",
    "F01898": "Apple, Inc.",
    "001632": "Samsung Electronics",
    "8C7712": "Samsung Electronics",
    "000C29": "VMware, Inc.",
    "005056": "VMware, Inc.",
    "080027": "PCS Systemtechnik GmbH (VirtualBox)",
    "00155D": "Microsoft Corporation (Hyper-V)",
    "00163E": "XenSource / Citrix",
    "0050F2": "Microsoft Corporation",
    "7CED8D": "Microsoft Corporation",
    "B827EB": "Raspberry Pi Foundation",
    "DCA632": "Raspberry Pi Trading Ltd",
    "E45F01": "Raspberry Pi Trading Ltd",
    "D83ADD": "Raspberry Pi Trading Ltd",
    "2CCF67": "Raspberry Pi Trading Ltd",
    "240AC4": "Espressif Inc.",
    "30AEA4": "Espressif Inc.",
    "840D8E": "Espressif Inc.",
    "A4CF12": "Espressif Inc.",
    "ECFABC": "Espressif Inc.",
    "001788": "Philips Lighting (Hue)",
    "001132": "Synology Incorporated",
    "000D93": "Apple, Inc.",
    "000D4B": "Roku, Inc.",
    "001C42": "Parallels, Inc.",
    "000420": "Slim Devices / Logitech",
    "44650D": "Amazon Technologies Inc.",
    "F09FC2": "Ubiquiti Inc.",
    "7483C2": "Ubiquiti Inc.",
    "788A20": "Ubiquiti Inc.",
    "000DB9": "PC Engines GmbH",
    "001CC0": "Intel Corporate",
    "001E67": "Intel Corporate",
    "18B430": "Nest Labs Inc.",
    "641666": "Nest Labs Inc.",
    "F4F5D8": "Google LLC",
    "DAA119": "Google LLC",
    "001A11": "Google LLC",
    "B0BE76": "TP-Link Technologies Co., Ltd.",
    "A42BB0": "TP-Link Technologies Co., Ltd.",
}

_CACHE: dict[str, str] | None = None


def cache_path() -> Path:
    return Path.home() / ".home-network-scanner" / "oui.csv"


def _read_csv(path: Path) -> dict[str, str]:
    vendors: dict[str, str] = {}
    try:
        with path.open(newline="", encoding="utf-8", errors="ignore") as handle:
            reader = csv.reader(handle)
            next(reader, None)
            for row in reader:
                if len(row) < 3:
                    continue
                prefix = row[1].strip().upper()
                organization = row[2].strip()
                if len(prefix) == 6 and organization:
                    vendors[prefix] = organization
    except OSError:
        pass
    return vendors


def load_vendor_db() -> dict[str, str]:
    """Built-in OUIs plus the optional downloaded IEEE registry."""
    global _CACHE
    if _CACHE is None:
        vendors = dict(BUILTIN_OUI)
        vendors.update(_read_csv(cache_path()))
        _CACHE = vendors
    return _CACHE


def lookup_vendor(mac: str, vendors: dict[str, str] | None = None) -> str | None:
    mac = normalize_mac(mac)
    if not mac:
        return None
    vendors = vendors if vendors is not None else load_vendor_db()
    name = vendors.get(mac.replace(":", "").upper()[:6])
    if name:
        return name
    if is_locally_administered(mac):
        return "Randomized MAC"
    return None


def download_oui(destination: Path | None = None, timeout: float = 60.0) -> tuple[Path, int]:
    """Download the full IEEE OUI registry.  Returns (path, entry count)."""
    destination = destination or cache_path()
    destination.parent.mkdir(parents=True, exist_ok=True)
    with urllib.request.urlopen(OUI_URL, timeout=timeout) as response:
        payload = response.read()
    temporary = destination.with_suffix(destination.suffix + ".tmp")
    temporary.write_bytes(payload)
    temporary.replace(destination)

    global _CACHE
    _CACHE = None
    return destination, len(_read_csv(destination))
