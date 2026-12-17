"""IEEE OUI MAC address vendor lookup (local IEEE database + built-in map + cached online fallback) & WAN IP resolver."""

from __future__ import annotations

import ipaddress
import socket
import threading
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

# Comprehensive cross-platform IEEE MA-L OUI vendor prefixes (verified from IEEE Registry)
BUILTIN_OUI_VENDORS: dict[str, str] = {
    # Virtualization & Containers
    "00:0c:29": "VMware Virtual Machine",
    "00:50:56": "VMware Virtual Machine",
    "00:05:69": "VMware Virtual Machine",
    "00:1c:14": "VMware Virtual Machine",
    "08:00:27": "Oracle VirtualBox VM",
    "0a:00:27": "Oracle VirtualBox Host Adapter",
    "52:54:00": "QEMU / KVM Virtual Machine",
    "00:15:5d": "Microsoft Hyper-V VM",
    "02:42:ac": "Docker Container",
    # Apple
    "00:03:93": "Apple", "00:05:02": "Apple", "00:0a:95": "Apple", "00:0d:93": "Apple",
    "00:11:24": "Apple", "00:14:51": "Apple", "00:16:cb": "Apple", "00:17:f2": "Apple",
    "00:19:e3": "Apple", "00:1b:63": "Apple", "00:1c:b3": "Apple", "00:1d:4f": "Apple",
    "00:1e:52": "Apple", "00:1e:c2": "Apple", "00:1f:5b": "Apple", "00:1f:f3": "Apple",
    "00:21:e9": "Apple", "00:22:41": "Apple", "00:23:12": "Apple", "00:23:32": "Apple",
    "00:23:6c": "Apple", "00:23:df": "Apple", "00:24:36": "Apple", "00:25:00": "Apple",
    "00:25:4b": "Apple", "00:25:bc": "Apple", "00:26:08": "Apple", "00:26:4a": "Apple",
    "00:26:b0": "Apple", "00:26:bb": "Apple", "28:cf:e9": "Apple", "3c:22:fb": "Apple",
    "40:6c:8f": "Apple", "5c:96:9d": "Apple", "60:03:08": "Apple", "70:56:81": "Apple",
    "84:38:35": "Apple", "88:66:a5": "Apple", "98:01:a7": "Apple", "a4:83:e7": "Apple",
    "ac:bc:32": "Apple", "b8:e8:56": "Apple", "c8:2a:14": "Apple", "d0:25:98": "Apple",
    "dc:2b:2a": "Apple", "e0:b9:ba": "Apple", "f0:18:98": "Apple", "f4:5c:89": "Apple",
    # Samsung
    "00:00:f0": "Samsung Electronics", "00:12:47": "Samsung Electronics", "00:15:99": "Samsung Electronics",
    "00:16:32": "Samsung Electronics", "00:17:d5": "Samsung Electronics", "00:1a:8a": "Samsung Electronics",
    "00:1b:98": "Samsung Electronics", "00:1d:25": "Samsung Electronics", "00:21:19": "Samsung Electronics",
    "00:23:39": "Samsung Electronics", "00:24:54": "Samsung Electronics", "00:26:37": "Samsung Electronics",
    "18:3a:2d": "Samsung Electronics", "28:ba:b5": "Samsung Electronics", "34:23:ba": "Samsung Electronics",
    "48:ef:1c": "Samsung Electronics", "50:32:75": "Samsung Electronics", "5c:0a:5b": "Samsung Electronics",
    "6c:b7:f4": "Samsung Electronics", "78:47:1d": "Samsung Electronics", "84:25:db": "Samsung Electronics",
    "8c:79:f5": "Samsung Electronics", "a0:82:1f": "Samsung Electronics", "bc:20:a4": "Samsung Electronics",
    "c4:73:1e": "Samsung Electronics", "d0:22:be": "Samsung Electronics", "e4:7c:f9": "Samsung Electronics",
    # Intel
    "00:02:b3": "Intel Corporate", "00:03:47": "Intel Corporate", "00:0e:0c": "Intel Corporate",
    "00:13:02": "Intel Corporate", "00:13:e8": "Intel Corporate", "00:15:17": "Intel Corporate",
    "00:16:6f": "Intel Corporate", "00:16:76": "Intel Corporate", "00:18:de": "Intel Corporate",
    "00:19:d1": "Intel Corporate", "00:19:d2": "Intel Corporate", "00:1b:21": "Intel Corporate",
    "00:1b:77": "Intel Corporate", "00:1c:bf": "Intel Corporate", "00:1e:64": "Intel Corporate",
    "00:1f:3b": "Intel Corporate", "00:21:5c": "Intel Corporate", "00:21:6a": "Intel Corporate",
    "00:22:fb": "Intel Corporate", "00:24:d6": "Intel Corporate", "00:24:d7": "Intel Corporate",
    "00:26:c6": "Intel Corporate", "00:27:10": "Intel Corporate", "04:d3:b0": "Intel Corporate",
    "08:11:96": "Intel Corporate", "10:02:b5": "Intel Corporate", "24:77:03": "Intel Corporate",
    "34:02:86": "Intel Corporate", "44:85:00": "Intel Corporate", "5c:51:4f": "Intel Corporate",
    "68:05:ca": "Intel Corporate", "7c:7a:91": "Intel Corporate", "8c:a9:82": "Intel Corporate",
    "94:65:9c": "Intel Corporate", "a4:4e:31": "Intel Corporate", "b4:b6:76": "Intel Corporate",
    "d8:fc:93": "Intel Corporate", "e8:b1:fc": "Intel Corporate", "f8:16:54": "Intel Corporate",
    # TP-Link
    "00:0a:eb": "TP-Link Router/AP", "00:14:78": "TP-Link Router/AP", "00:1d:0f": "TP-Link Router/AP",
    "00:23:cd": "TP-Link Router/AP", "00:25:86": "TP-Link Router/AP", "00:27:19": "TP-Link Router/AP",
    "10:fe:ed": "TP-Link Router/AP", "14:cc:20": "TP-Link Router/AP", "18:d6:c7": "TP-Link Router/AP",
    "30:b5:c2": "TP-Link Router/AP", "50:c7:bf": "TP-Link Router/AP", "60:e3:27": "TP-Link Router/AP",
    "74:da:88": "TP-Link Router/AP", "84:16:f9": "TP-Link Router/AP", "98:da:c4": "TP-Link Router/AP",
    "a4:2b:b0": "TP-Link Router/AP", "b0:be:76": "TP-Link Router/AP", "c0:25:e9": "TP-Link Router/AP",
    "d8:07:b6": "TP-Link Router/AP", "e8:de:27": "TP-Link Router/AP", "f4:f2:6d": "TP-Link Router/AP",
    # Netgear, Cisco, Asus, D-Link, Ubiquiti, MikroTik
    "00:09:5b": "Netgear", "00:0f:b5": "Netgear", "00:14:6c": "Netgear", "00:1b:2f": "Netgear",
    "00:1e:2a": "Netgear", "00:22:3f": "Netgear", "00:24:b2": "Netgear", "00:26:f2": "Netgear",
    "28:80:88": "Netgear", "74:44:01": "Netgear", "c0:3f:0e": "Netgear", "e0:c2:50": "Netgear",
    "00:00:0c": "Cisco Systems", "00:01:42": "Cisco Systems", "00:1b:17": "Cisco Systems",
    "00:26:cb": "Cisco Systems", "e8:0a:b9": "Cisco Systems", "fc:fb:fb": "Cisco Systems",
    "00:11:d8": "ASUSTek Computer", "00:1a:92": "ASUSTek Computer", "00:22:15": "ASUSTek Computer",
    "1c:87:2c": "ASUSTek Computer", "2c:56:dc": "ASUSTek Computer", "ac:22:0b": "ASUSTek Computer",
    "00:05:5d": "D-Link", "00:17:9a": "D-Link", "00:1b:11": "D-Link", "00:22:b0": "D-Link",
    "1c:7e:e5": "D-Link", "b8:a3:86": "D-Link", "00:15:6d": "Ubiquiti", "24:a4:3c": "Ubiquiti",
    "74:83:c2": "Ubiquiti", "dc:9f:db": "Ubiquiti", "f0:9f:c2": "Ubiquiti",
    "00:0c:42": "MikroTik Router", "4c:5e:0c": "MikroTik Router", "6c:3b:6b": "MikroTik Router",
    "b8:69:f4": "MikroTik Router", "d4:ca:6d": "MikroTik Router",
    # Dell, HP, Lenovo, Microsoft, Google, Raspberry Pi
    "00:06:5b": "Dell Inc.", "00:0b:db": "Dell Inc.", "00:14:22": "Dell Inc.", "00:1e:4f": "Dell Inc.",
    "14:fe:b5": "Dell Inc.", "5c:26:0a": "Dell Inc.", "d4:be:d9": "Dell Inc.",
    "00:0f:20": "Hewlett Packard", "00:11:0a": "Hewlett Packard", "00:1a:4b": "Hewlett Packard",
    "3c:d9:2b": "Hewlett Packard", "78:ac:c0": "Hewlett Packard",
    "00:09:2d": "Lenovo", "00:21:cc": "Lenovo", "28:d2:44": "Lenovo", "54:ee:75": "Lenovo",
    "98:fa:9b": "Lenovo", "c8:5b:76": "Lenovo",
    "00:03:ff": "Microsoft", "00:50:f2": "Microsoft", "28:18:78": "Microsoft", "7c:1e:52": "Microsoft",
    "00:1a:11": "Google", "3c:5a:b4": "Google", "54:60:09": "Google", "f4:f5:d8": "Google",
    "b8:27:eb": "Raspberry Pi", "28:cd:c1": "Raspberry Pi", "2c:cf:67": "Raspberry Pi",
    "d8:3a:dd": "Raspberry Pi", "dc:a6:32": "Raspberry Pi", "e4:5f:01": "Raspberry Pi",
    # Xiaomi, Huawei, Espressif IoT, Realtek, Broadcom
    "28:6c:07": "Xiaomi Communications", "34:80:b3": "Xiaomi Communications",
    "64:09:80": "Xiaomi Communications", "e8:6f:38": "Xiaomi Communications",
    "00:e0:fc": "Huawei Technologies", "28:31:52": "Huawei Technologies",
    "40:4e:36": "Huawei Technologies", "cc:96:7a": "Huawei Technologies",
    "18:fe:34": "Espressif IoT", "24:0a:c4": "Espressif IoT", "30:ae:a4": "Espressif IoT",
    "a4:cf:12": "Espressif IoT", "ec:fa:bc": "Espressif IoT",
    "00:e0:4c": "Realtek Semiconductor", "52:54:99": "Realtek Semiconductor", "80:fa:5b": "Realtek / Clevo",
    "00:10:18": "Broadcom", "00:90:4c": "Broadcom", "00:13:77": "Samsung / Broadcom",
}

_LOCAL_OUI_DB: dict[str, str] | None = None
_OUI_LOCK = threading.Lock()
_ONLINE_OUI_CACHE: dict[str, str] = {}
_PTR_CACHE: dict[str, str] = {}
_PTR_INFLIGHT: set[str] = set()
_PTR_EXECUTOR = ThreadPoolExecutor(max_workers=4, thread_name_prefix="de-ptr")

KNOWN_CLOUD_NETS: list[tuple[ipaddress.IPv4Network, str]] = [
    (ipaddress.IPv4Network("8.8.8.0/24"), "Google Public DNS"),
    (ipaddress.IPv4Network("8.8.4.0/24"), "Google Public DNS"),
    (ipaddress.IPv4Network("142.250.0.0/15"), "Google Cloud / Services"),
    (ipaddress.IPv4Network("172.217.0.0/16"), "Google Services"),
    (ipaddress.IPv4Network("216.58.192.0/19"), "Google Services"),
    (ipaddress.IPv4Network("1.1.1.0/24"), "Cloudflare DNS"),
    (ipaddress.IPv4Network("104.16.0.0/12"), "Cloudflare CDN"),
    (ipaddress.IPv4Network("172.64.0.0/13"), "Cloudflare Edge"),
    (ipaddress.IPv4Network("140.82.112.0/20"), "GitHub Cloud"),
    (ipaddress.IPv4Network("185.199.108.0/22"), "GitHub Pages / CDN"),
    (ipaddress.IPv4Network("20.0.0.0/8"), "Microsoft Azure"),
    (ipaddress.IPv4Network("13.64.0.0/11"), "Microsoft Azure"),
    (ipaddress.IPv4Network("40.64.0.0/10"), "Microsoft Azure"),
    (ipaddress.IPv4Network("52.0.0.0/10"), "Amazon AWS"),
    (ipaddress.IPv4Network("54.64.0.0/11"), "Amazon AWS"),
    (ipaddress.IPv4Network("18.128.0.0/9"), "Amazon AWS"),
    (ipaddress.IPv4Network("151.101.0.0/16"), "Fastly CDN"),
    (ipaddress.IPv4Network("91.189.88.0/21"), "Canonical Ubuntu Servers"),
    (ipaddress.IPv4Network("157.240.0.0/16"), "Meta Platforms"),
]


def _load_system_oui_db() -> dict[str, str]:
    """Load IEEE OUI database from /usr/share/nmap/nmap-mac-prefixes or ieee-data if present."""
    global _LOCAL_OUI_DB
    if _LOCAL_OUI_DB is not None:
        return _LOCAL_OUI_DB
    with _OUI_LOCK:
        if _LOCAL_OUI_DB is not None:
            return _LOCAL_OUI_DB
        mapping: dict[str, str] = dict(BUILTIN_OUI_VENDORS)

        nmap_file = Path("/usr/share/nmap/nmap-mac-prefixes")
        if nmap_file.is_file():
            try:
                for line in nmap_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                    if not line or line.startswith("#") or len(line) < 8:
                        continue
                    hex_pfx = line[:6].lower()
                    vendor = line[7:].strip()
                    if len(hex_pfx) == 6 and vendor:
                        oui = f"{hex_pfx[0:2]}:{hex_pfx[2:4]}:{hex_pfx[4:6]}"
                        mapping.setdefault(oui, vendor)
            except OSError:
                pass

        ieee_csv = Path("/usr/share/ieee-data/oui.csv")
        if ieee_csv.is_file():
            try:
                import csv

                with ieee_csv.open(encoding="utf-8", errors="ignore") as f:
                    reader = csv.reader(f)
                    next(reader, None)
                    for row in reader:
                        if len(row) >= 3 and len(row[1]) >= 6:
                            hx = row[1].strip().lower()
                            oui = f"{hx[0:2]}:{hx[2:4]}:{hx[4:6]}"
                            org = row[2].strip()
                            if org:
                                mapping.setdefault(oui, org)
            except OSError:
                pass

        _LOCAL_OUI_DB = mapping
        return _LOCAL_OUI_DB


def is_randomized_local_mac(mac: str) -> bool:
    """Return True if the IEEE U/L locally administered bit (bit 1 of octet 0) is set."""
    parts = mac.lower().strip().replace("-", ":").split(":")
    if not parts or len(parts[0]) != 2:
        return False
    try:
        first_byte = int(parts[0], 16)
        return bool(first_byte & 0x02) and not (first_byte & 0x01)
    except ValueError:
        return False


def lookup_mac_vendor(mac: str, allow_online: bool = False) -> str:
    """Resolve an exact manufacturer / device vendor string from a MAC address."""
    clean = mac.lower().strip().replace("-", ":")
    parts = clean.split(":")
    if len(parts) < 3 or any(len(p) != 2 for p in parts[:3]):
        return ""
    oui = ":".join(parts[:3])

    db = _load_system_oui_db()
    if oui in db:
        return db[oui]

    if is_randomized_local_mac(clean):
        return "Private MAC Device (Randomized Wi-Fi)"

    if oui in _ONLINE_OUI_CACHE:
        return _ONLINE_OUI_CACHE[oui]

    if allow_online:
        try:
            req = urllib.request.Request(
                f"https://api.macvendors.com/{oui}",
                headers={"User-Agent": "DecentraEYES/0.2.0"},
            )
            with urllib.request.urlopen(req, timeout=0.45) as resp:
                if resp.status == 200:
                    vendor = resp.read().decode("utf-8", errors="ignore").strip()
                    if vendor and "errors" not in vendor.lower():
                        _ONLINE_OUI_CACHE[oui] = vendor
                        return vendor
        except (OSError, urllib.error.URLError, TimeoutError):
            pass
    return ""


def _warm_ptr(ip_str: str) -> None:
    try:
        host, _, _ = socket.gethostbyaddr(ip_str)
        if host and host != ip_str:
            _PTR_CACHE[ip_str] = f"{host} ({ip_str})"
        else:
            _PTR_CACHE[ip_str] = f"Remote Peer ({ip_str})"
    except OSError:
        _PTR_CACHE[ip_str] = f"Remote Peer ({ip_str})"
    finally:
        _PTR_INFLIGHT.discard(ip_str)


def resolve_external_ip_name(ip_str: str) -> str:
    """Return cloud/organization or PTR hostname label for an external WAN IPv4/IPv6 address."""
    clean = str(ip_str or "").strip()
    if not clean:
        return "Unknown Target"
    try:
        addr = ipaddress.ip_address(clean)
        if isinstance(addr, ipaddress.IPv4Address):
            for net, org in KNOWN_CLOUD_NETS:
                if addr in net:
                    return f"{org} ({clean})"
    except ValueError:
        return clean

    if clean in _PTR_CACHE:
        return _PTR_CACHE[clean]

    if clean not in _PTR_INFLIGHT:
        _PTR_INFLIGHT.add(clean)
        _PTR_EXECUTOR.submit(_warm_ptr, clean)
    return f"Remote Peer ({clean})"
