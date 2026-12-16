"""Real local network, Wi-Fi, and VMware/VM discovery without requiring root or external sensors."""

from __future__ import annotations

import ipaddress
import re
import shutil
import socket
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import psutil

VM_MAC_PREFIXES = {
    "00:0c:29": "VMware VM",
    "00:50:56": "VMware VM",
    "00:05:69": "VMware VM",
    "00:1c:14": "VMware VM",
    "08:00:27": "VirtualBox VM",
    "0a:00:27": "VirtualBox Host",
    "52:54:00": "QEMU / KVM VM",
    "00:15:5d": "Hyper-V VM",
    "02:42:ac": "Docker Container",
}


@dataclass(slots=True)
class DiscoveredHost:
    ip_address: str
    mac_address: str
    hostname: str
    interface: str
    device_kind: str
    state: str
    is_gateway: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class NearbyWifiAP:
    ssid: str
    bssid: str
    channel: int
    signal_percent: int
    signal_dbm: int
    encryption: str
    in_use: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def classify_mac_vendor(mac: str, interface: str = "") -> str:
    mac_l = mac.lower().strip()
    if len(mac_l) >= 8 and mac_l[:8] in VM_MAC_PREFIXES:
        return VM_MAC_PREFIXES[mac_l[:8]]
    iface_l = interface.lower()
    if "vmnet" in iface_l:
        return "VMware Network Device"
    if "vbox" in iface_l:
        return "VirtualBox Network Device"
    if "virbr" in iface_l:
        return "QEMU / KVM VM"
    if "docker" in iface_l:
        return "Docker Container"
    return "Network Device"


def _get_default_gateways() -> set[str]:
    gateways: set[str] = set()
    if sys.platform != "win32" and shutil.which("ip"):
        try:
            proc = subprocess.run(
                ["ip", "route", "show", "default"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            for line in proc.stdout.splitlines():
                parts = line.split()
                if "via" in parts:
                    idx = parts.index("via")
                    if idx + 1 < len(parts):
                        gateways.add(parts[idx + 1])
        except OSError:
            pass
    return gateways


def _get_local_ipv4_networks() -> list[tuple[str, ipaddress.IPv4Network, str]]:
    """Return list of (interface_name, ipv4_network, local_ip) for active non-loopback NICs."""
    nets: list[tuple[str, ipaddress.IPv4Network, str]] = []
    stats = psutil.net_if_stats()
    for iface, addrs in psutil.net_if_addrs().items():
        if iface == "lo" or iface.startswith("lo"):
            continue
        st = stats.get(iface)
        if st and not st.isup:
            continue
        for addr in addrs:
            if addr.family == socket.AF_INET and addr.address and not addr.address.startswith("127."):
                netmask = addr.netmask or "255.255.255.0"
                try:
                    net = ipaddress.IPv4Network(f"{addr.address}/{netmask}", strict=False)
                    # Cap scan size to /24 (254 hosts) so discovery finishes in ~1-2s
                    if net.prefixlen < 24:
                        net = ipaddress.IPv4Network(f"{addr.address}/24", strict=False)
                    nets.append((iface, net, addr.address))
                except ValueError:
                    continue
    return nets


def _probe_ip(ip_str: str) -> None:
    """Trigger ARP resolution via fast non-blocking ICMP ping or UDP/TCP touch."""
    if sys.platform != "win32" and shutil.which("ping"):
        try:
            subprocess.run(
                ["ping", "-c", "1", "-W", "1", ip_str],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=1.5,
                check=False,
            )
            return
        except (OSError, subprocess.TimeoutExpired):
            pass
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(0.2)
            s.sendto(b"", (ip_str, 9))
    except OSError:
        pass


def _resolve_hostname(ip_str: str) -> str:
    try:
        old_timeout = socket.getdefaulttimeout()
        socket.setdefaulttimeout(0.15)
        try:
            name, _, _ = socket.gethostbyaddr(ip_str)
            return name
        finally:
            socket.setdefaulttimeout(old_timeout)
    except OSError:
        return ""


def _read_neighbor_table() -> list[tuple[str, str, str, str]]:
    """Return list of (ip, mac, interface, state) from OS ARP/neighbor cache."""
    entries: list[tuple[str, str, str, str]] = []
    seen_ips: set[str] = set()

    if sys.platform != "win32" and shutil.which("ip"):
        try:
            proc = subprocess.run(
                ["ip", "-4", "neigh", "show"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            for line in proc.stdout.splitlines():
                parts = line.split()
                if not parts:
                    continue
                ip_addr = parts[0]
                if "lladdr" not in parts:
                    continue
                mac = parts[parts.index("lladdr") + 1].lower()
                iface = parts[parts.index("dev") + 1] if "dev" in parts else "unknown"
                state = parts[-1] if parts else "REACHABLE"
                if ip_addr not in seen_ips:
                    seen_ips.add(ip_addr)
                    entries.append((ip_addr, mac, iface, state))
        except OSError:
            pass

    arp_proc_path = Path("/proc/net/arp")
    if arp_proc_path.exists():
        try:
            lines = arp_proc_path.read_text(encoding="utf-8").splitlines()[1:]
            for line in lines:
                cols = line.split()
                if len(cols) >= 6:
                    ip_addr, _, flags, mac, _, iface = cols[:6]
                    if mac != "00:00:00:00:00:00" and ip_addr not in seen_ips:
                        seen_ips.add(ip_addr)
                        entries.append((ip_addr, mac.lower(), iface, "ONLINE" if flags != "0x0" else "STALE"))
        except OSError:
            pass

    if sys.platform == "win32":
        try:
            proc = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=4, check=False)
            for line in proc.stdout.splitlines():
                m = re.search(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]{17})\s+(\w+)", line)
                if m:
                    ip_addr = m.group(1)
                    mac = m.group(2).replace("-", ":").lower()
                    if ip_addr not in seen_ips:
                        seen_ips.add(ip_addr)
                        entries.append((ip_addr, mac, "lan", m.group(3).upper()))
        except OSError:
            pass

    return entries


def discover_network_hosts(active_probe: bool = True) -> list[DiscoveredHost]:
    """Discover real devices connected to the local Wi-Fi, LAN, and VMware/VM subnets."""
    gateways = _get_default_gateways()
    local_nets = _get_local_ipv4_networks()
    local_ips = {lip for _, _, lip in local_nets}

    if active_probe and local_nets:
        probe_targets: list[str] = []
        for _, net, local_ip in local_nets:
            for host in net.hosts():
                s = str(host)
                if s != local_ip:
                    probe_targets.append(s)
                if len(probe_targets) >= 260:
                    break
        if probe_targets:
            with ThreadPoolExecutor(max_workers=128) as pool:
                list(pool.map(_probe_ip, probe_targets))

    neighbors = _read_neighbor_table()
    # Resolve hostnames in parallel so 30+ devices finish in <0.2s
    ips_to_resolve = [ip_addr for ip_addr, _, _, _ in neighbors if ip_addr not in local_ips]
    resolved_names: dict[str, str] = {}
    if ips_to_resolve:
        with ThreadPoolExecutor(max_workers=32) as pool:
            for ip_addr, name in zip(ips_to_resolve, pool.map(_resolve_hostname, ips_to_resolve)):
                resolved_names[ip_addr] = name

    hosts: list[DiscoveredHost] = []
    # Include this machine itself first
    my_name = socket.gethostname()
    addrs_map = psutil.net_if_addrs()
    for iface, _, local_ip in local_nets:
        mac = ""
        for a in addrs_map.get(iface, []):
            if getattr(psutil, "AF_LINK", None) == a.family or ":" in (a.address or ""):
                if len(a.address) == 17:
                    mac = a.address.lower()
                    break
        hosts.append(
            DiscoveredHost(
                ip_address=local_ip,
                mac_address=mac or "local-host",
                hostname=f"{my_name} (This Computer)",
                interface=iface,
                device_kind="This Computer",
                state="CONNECTED",
                is_gateway=False,
            )
        )

    for ip_addr, mac, iface, state in neighbors:
        if ip_addr in local_ips:
            continue
        is_gw = ip_addr in gateways
        kind = "Router / Gateway" if is_gw else classify_mac_vendor(mac, iface)
        hostname = resolved_names.get(ip_addr) or ("Default Gateway" if is_gw else "Connected Device")
        hosts.append(
            DiscoveredHost(
                ip_address=ip_addr,
                mac_address=mac,
                hostname=hostname,
                interface=iface,
                device_kind=kind,
                state=state,
                is_gateway=is_gw,
            )
        )
    return hosts


def scan_nearby_wifi() -> list[NearbyWifiAP]:
    """Scan real nearby Wi-Fi networks using nmcli (Linux) or netsh (Windows)."""
    aps: list[NearbyWifiAP] = []
    if sys.platform != "win32" and shutil.which("nmcli"):
        try:
            proc = subprocess.run(
                ["nmcli", "-t", "-f", "IN-USE,BSSID,SSID,CHAN,SIGNAL,SECURITY", "dev", "wifi", "list", "--rescan", "no"],
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
            if proc.returncode != 0 or not proc.stdout.strip():
                proc = subprocess.run(
                    ["nmcli", "-t", "-f", "IN-USE,BSSID,SSID,CHAN,SIGNAL,SECURITY", "dev", "wifi", "list"],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
            if proc.returncode == 0:
                for line in proc.stdout.splitlines():
                    # nmcli -t escapes ':' inside BSSID as '\:'
                    safe = line.replace("\\:", "__COLON__")
                    parts = safe.split(":")
                    if len(parts) < 6:
                        continue
                    in_use = parts[0].strip() == "*"
                    bssid = parts[1].replace("__COLON__", ":").strip().upper()
                    ssid = parts[2].replace("__COLON__", ":").strip() or "(Hidden Network)"
                    chan = int(parts[3]) if parts[3].strip().isdigit() else 1
                    sig_pct = int(parts[4]) if parts[4].strip().isdigit() else 50
                    sec_raw = parts[5].replace("__COLON__", ":").strip()
                    enc = "Open (No Password)" if sec_raw in {"", "--"} else sec_raw
                    # Approximate dBm from nmcli percentage
                    dbm = int(-100 + (sig_pct * 0.65))
                    aps.append(
                        NearbyWifiAP(
                            ssid=ssid,
                            bssid=bssid,
                            channel=chan,
                            signal_percent=sig_pct,
                            signal_dbm=dbm,
                            encryption=enc,
                            in_use=in_use,
                        )
                    )
        except (OSError, subprocess.TimeoutExpired):
            pass
    elif sys.platform == "win32":
        try:
            proc = subprocess.run(
                ["netsh", "wlan", "show", "networks", "mode=bssid"],
                capture_output=True,
                text=True,
                timeout=6,
                check=False,
            )
            cur_ssid = ""
            cur_enc = "WPA2"
            cur_bssid = ""
            cur_sig = 50
            cur_chan = 1
            for raw in proc.stdout.splitlines():
                line = raw.strip()
                if line.startswith("SSID ") and ":" in line:
                    cur_ssid = line.split(":", 1)[1].strip() or "(Hidden)"
                elif line.startswith("Authentication") and ":" in line:
                    cur_enc = line.split(":", 1)[1].strip()
                elif line.startswith("BSSID ") and ":" in line:
                    cur_bssid = line.split(":", 1)[1].strip().upper()
                elif line.startswith("Signal") and ":" in line:
                    s_str = line.split(":", 1)[1].strip().rstrip("%")
                    cur_sig = int(s_str) if s_str.isdigit() else 50
                elif line.startswith("Channel") and ":" in line:
                    c_str = line.split(":", 1)[1].strip()
                    cur_chan = int(c_str) if c_str.isdigit() else 1
                    if cur_bssid:
                        aps.append(
                            NearbyWifiAP(
                                ssid=cur_ssid,
                                bssid=cur_bssid,
                                channel=cur_chan,
                                signal_percent=cur_sig,
                                signal_dbm=int(-100 + cur_sig * 0.65),
                                encryption=cur_enc,
                            )
                        )
                        cur_bssid = ""
        except (OSError, subprocess.TimeoutExpired):
            pass
    return aps


def detect_local_virtualization() -> dict[str, Any]:
    """Detect installed hypervisors and virtual network adapters (VMware, VirtualBox, QEMU, Docker)."""
    hypervisors = {
        "vmware": bool(shutil.which("vmware") or shutil.which("vmrun") or Path("/dev/vmnet0").exists()),
        "virtualbox": bool(shutil.which("VBoxManage")),
        "qemu_kvm": bool(shutil.which("qemu-system-x86_64") or shutil.which("virsh")),
        "docker": bool(shutil.which("docker")),
    }
    vm_ifaces = [
        iface
        for iface in psutil.net_if_addrs()
        if any(p in iface.lower() for p in ("vmnet", "vbox", "virbr", "docker"))
    ]
    running_vm_procs = []
    for p in psutil.process_iter(["pid", "name"]):
        name = (p.info.get("name") or "").lower()
        if any(k in name for k in ("vmware", "vmplayer", "virtualbox", "vbox", "qemu")):
            running_vm_procs.append({"pid": p.info["pid"], "name": p.info.get("name")})
    return {
        "hypervisors_installed": hypervisors,
        "virtual_interfaces": vm_ifaces,
        "running_vm_processes": running_vm_procs,
    }


def inspect_live_network_activity() -> dict[str, Any]:
    """Read real active connections, per-NIC throughput counters, and ARP conflict state."""
    connections: list[dict[str, Any]] = []
    try:
        for c in psutil.net_connections(kind="inet")[:120]:
            laddr = f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else ""
            raddr_ip = c.raddr.ip if c.raddr else ""
            raddr_port = c.raddr.port if c.raddr else None
            connections.append(
                {
                    "pid": c.pid,
                    "status": c.status,
                    "local": laddr,
                    "remote_ip": raddr_ip,
                    "remote_port": raddr_port,
                }
            )
    except (psutil.AccessDenied, OSError):
        pass

    io_stats: dict[str, dict[str, int]] = {}
    try:
        for nic, counters in psutil.net_io_counters(pernic=True).items():
            io_stats[nic] = {
                "bytes_sent": int(counters.bytes_sent),
                "bytes_recv": int(counters.bytes_recv),
                "packets_sent": int(counters.packets_sent),
                "packets_recv": int(counters.packets_recv),
                "errin": int(counters.errin),
                "dropin": int(counters.dropin),
            }
    except OSError:
        pass

    arp_conflicts: list[dict[str, str]] = []
    arp_path = Path("/proc/net/arp")
    if arp_path.exists():
        seen_by_mac: dict[str, set[str]] = {}
        try:
            for line in arp_path.read_text(encoding="utf-8", errors="ignore").splitlines()[1:]:
                cols = line.split()
                if len(cols) >= 4 and cols[3] != "00:00:00:00:00:00":
                    ip_a, mac_a = cols[0], cols[3].lower()
                    seen_by_mac.setdefault(mac_a, set()).add(ip_a)
            for mac_a, ips in seen_by_mac.items():
                if len(ips) > 3:
                    arp_conflicts.append({"mac": mac_a, "ips": ", ".join(sorted(ips)[:6])})
        except OSError:
            pass

    return {
        "connections": connections,
        "interfaces": io_stats,
        "arp_anomalies": arp_conflicts,
    }
