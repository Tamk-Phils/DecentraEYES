"""Network collector using Scapy, TShark, and network device logs."""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import time
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from scapy.all import ARP, IP, TCP, UDP, Packet, rdpcap  # type: ignore[attr-defined]

from decentraeyes.agents.base import BaseAgent
from decentraeyes.common.config import get_settings
from decentraeyes.common.schemas import AgentType, Severity, TelemetryEvent

_SYSLOG_FIREWALL_RE = re.compile(
    r"(?P<action>DENY|DROP|BLOCK|ALLOW)\s+(?P<proto>TCP|UDP|ICMP)\s+"
    r"(?P<src_ip>\d+\.\d+\.\d+\.\d+)(?::(?P<src_port>\d+))?\s*->\s*"
    r"(?P<dst_ip>\d+\.\d+\.\d+\.\d+)(?::(?P<dst_port>\d+))?",
    re.IGNORECASE,
)


@dataclass(slots=True)
class FlowRecord:
    src_ip: str
    dst_ip: str
    bytes_total: int = 0
    packet_count: int = 0
    dst_ports: set[int] = field(default_factory=set)
    first_ts: float = 0.0
    last_ts: float = 0.0


def parse_device_log_line(line: str) -> dict[str, Any] | None:
    """Parse firewall/router/switch syslog messages into structured network device log telemetry."""
    if m := _SYSLOG_FIREWALL_RE.search(line):
        return {
            "action": m.group("action").upper(),
            "protocol": m.group("proto").upper(),
            "source_ip": m.group("src_ip"),
            "source_port": int(m.group("src_port")) if m.group("src_port") else None,
            "destination_ip": m.group("dst_ip"),
            "destination_port": int(m.group("dst_port")) if m.group("dst_port") else None,
            "raw_message": line.strip(),
        }
    return None


class NetworkCollector(BaseAgent):
    """Collects network flow summaries, port scans, ARP spoofing, and device logs."""

    def __init__(
        self,
        agent_id: str,
        backend_url: str,
        private_key_path: Path | str,
        queue_db_path: Path | str,
        port_scan_threshold: int = 15,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            agent_id=agent_id,
            agent_type=AgentType.NETWORK_COLLECTOR,
            backend_url=backend_url,
            private_key_path=private_key_path,
            queue_db_path=queue_db_path,
            **kwargs,
        )
        self.port_scan_threshold = port_scan_threshold
        self._arp_table: dict[str, str] = {}

    def analyze_packets(self, packets: list[Packet]) -> list[TelemetryEvent]:
        """Inspect Scapy packets to emit flow summaries, port scan alerts, and ARP spoof alerts."""
        flows: dict[tuple[str, str], FlowRecord] = {}
        src_ports_scanned: dict[str, set[int]] = defaultdict(set)
        events: list[TelemetryEvent] = []

        for pkt in packets:
            pkt_time = float(getattr(pkt, "time", time.time()))
            if pkt.haslayer(ARP):
                arp = pkt[ARP]
                if int(getattr(arp, "op", 0)) in {1, 2}:
                    ip_addr = str(arp.psrc)
                    mac_addr = str(arp.hwsrc).lower()
                    if ip_addr and ip_addr != "0.0.0.0":
                        prev_mac = self._arp_table.get(ip_addr)
                        if prev_mac is not None and prev_mac != mac_addr:
                            events.append(
                                self.build_event(
                                    event_type="net_arp_spoof",
                                    severity_hint=Severity.CRITICAL,
                                    source_ip=ip_addr,
                                    payload={
                                        "target_ip": ip_addr,
                                        "old_mac": prev_mac,
                                        "new_mac": mac_addr,
                                    },
                                )
                            )
                        self._arp_table[ip_addr] = mac_addr

            if pkt.haslayer(IP):
                ip_layer = pkt[IP]
                src_ip = str(ip_layer.src)
                dst_ip = str(ip_layer.dst)
                key = (src_ip, dst_ip)
                rec = flows.get(key)
                if rec is None:
                    rec = FlowRecord(src_ip=src_ip, dst_ip=dst_ip, first_ts=pkt_time, last_ts=pkt_time)
                    flows[key] = rec
                rec.bytes_total += len(pkt)
                rec.packet_count += 1
                rec.first_ts = min(rec.first_ts, pkt_time)
                rec.last_ts = max(rec.last_ts, pkt_time)

                dst_port: int | None = None
                if pkt.haslayer(TCP):
                    dst_port = int(pkt[TCP].dport)
                elif pkt.haslayer(UDP):
                    dst_port = int(pkt[UDP].dport)
                if dst_port is not None:
                    rec.dst_ports.add(dst_port)
                    src_ports_scanned[src_ip].add(dst_port)

        for src_ip, ports in src_ports_scanned.items():
            if len(ports) >= self.port_scan_threshold:
                events.append(
                    self.build_event(
                        event_type="net_port_scan",
                        severity_hint=Severity.HIGH,
                        source_ip=src_ip,
                        payload={
                            "source_ip": src_ip,
                            "unique_dst_ports": len(ports),
                            "sample_ports": sorted(ports)[:20],
                        },
                    )
                )

        for rec in flows.values():
            duration = max(0.01, round(rec.last_ts - rec.first_ts, 3))
            events.append(
                self.build_event(
                    event_type="net_flow_summary",
                    severity_hint=Severity.LOW,
                    source_ip=rec.src_ip,
                    destination_ip=rec.dst_ip,
                    payload={
                        "source_ip": rec.src_ip,
                        "destination_ip": rec.dst_ip,
                        "bytes_total": rec.bytes_total,
                        "packet_count": rec.packet_count,
                        "unique_dst_ports": len(rec.dst_ports),
                        "duration_sec": duration,
                    },
                )
            )
        return events

    def analyze_pcap(self, pcap_path: Path | str) -> list[TelemetryEvent]:
        """Read a PCAP capture via Scapy and return normalized network telemetry events."""
        packets = list(rdpcap(str(pcap_path)))
        return self.analyze_packets(packets)

    def parse_tshark_tsv(self, tsv_output: str) -> list[TelemetryEvent]:
        """Parse TShark `-T fields` TSV lines into flow summaries, port scans, and ARP alerts."""
        flows: dict[tuple[str, str], FlowRecord] = {}
        ports_by_src: dict[str, set[int]] = defaultdict(set)
        events: list[TelemetryEvent] = []

        for line in tsv_output.splitlines():
            parts = line.split("\t")
            if len(parts) < 7:
                continue
            src_ip, dst_ip, tcp_p, udp_p, frame_len, arp_ip, arp_mac = [p.strip() for p in parts[:7]]
            if arp_ip and arp_mac:
                prev = self._arp_table.get(arp_ip)
                mac_l = arp_mac.lower()
                if prev and prev != mac_l:
                    events.append(
                        self.build_event(
                            event_type="net_arp_spoof",
                            severity_hint=Severity.CRITICAL,
                            source_ip=arp_ip,
                            payload={"target_ip": arp_ip, "old_mac": prev, "new_mac": mac_l},
                        )
                    )
                self._arp_table[arp_ip] = mac_l
            if src_ip and dst_ip:
                rec = flows.setdefault((src_ip, dst_ip), FlowRecord(src_ip=src_ip, dst_ip=dst_ip))
                rec.packet_count += 1
                rec.bytes_total += int(frame_len) if frame_len.isdigit() else 64
                for port_s in (tcp_p, udp_p):
                    if port_s.isdigit():
                        p = int(port_s)
                        rec.dst_ports.add(p)
                        ports_by_src[src_ip].add(p)

        for src_ip, ports in ports_by_src.items():
            if len(ports) >= self.port_scan_threshold:
                events.append(
                    self.build_event(
                        event_type="net_port_scan",
                        severity_hint=Severity.HIGH,
                        source_ip=src_ip,
                        payload={
                            "source_ip": src_ip,
                            "unique_dst_ports": len(ports),
                            "sample_ports": sorted(ports)[:20],
                        },
                    )
                )

        for rec in flows.values():
            events.append(
                self.build_event(
                    event_type="net_flow_summary",
                    source_ip=rec.src_ip,
                    destination_ip=rec.dst_ip,
                    payload={
                        "source_ip": rec.src_ip,
                        "destination_ip": rec.dst_ip,
                        "bytes_total": rec.bytes_total,
                        "packet_count": rec.packet_count,
                        "unique_dst_ports": len(rec.dst_ports),
                        "duration_sec": 1.0,
                    },
                )
            )
        return events

    def capture_with_tshark(
        self, interface: str | None = None, duration_sec: int = 5, pcap_path: Path | None = None
    ) -> list[TelemetryEvent]:
        """Run TShark on a mirror interface or PCAP file and parse flow summaries."""
        if not shutil.which("tshark"):
            return []
        cmd = ["tshark", "-T", "fields"]
        if pcap_path:
            cmd.extend(["-r", str(pcap_path)])
        elif interface:
            cmd.extend(["-i", interface, "-a", f"duration:{duration_sec}"])
        else:
            return []
        for field_name in (
            "ip.src",
            "ip.dst",
            "tcp.dstport",
            "udp.dstport",
            "frame.len",
            "arp.src.proto_ipv4",
            "arp.src.hw_mac",
        ):
            cmd.extend(["-e", field_name])
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=max(10, duration_sec + 10), check=False)
        if proc.returncode != 0:
            return []
        return self.parse_tshark_tsv(proc.stdout)

    def ingest_device_logs(self, lines: list[str]) -> list[TelemetryEvent]:
        events: list[TelemetryEvent] = []
        for line in lines:
            parsed = parse_device_log_line(line)
            if parsed:
                sev = Severity.MEDIUM if parsed["action"] in {"DENY", "DROP", "BLOCK"} else Severity.LOW
                events.append(
                    self.build_event(
                        event_type="net_device_log",
                        severity_hint=sev,
                        source_ip=parsed["source_ip"],
                        destination_ip=parsed["destination_ip"],
                        payload=parsed,
                    )
                )
        return events


def main() -> None:
    parser = argparse.ArgumentParser(description="DecentraEYES Network Collector")
    parser.add_argument("--agent-id", default=os.getenv("DECENTRAEYES_AGENT_ID", "net-collector-1"))
    parser.add_argument("--interface", default=os.getenv("DECENTRAEYES_NET_INTERFACE", "eth0"))
    parser.add_argument("--pcap", default="")
    parser.add_argument("--duration", type=int, default=5)
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--enroll-token", default=os.getenv("DECENTRAEYES_ENROLLMENT_TOKEN", ""))
    args = parser.parse_args()

    cfg = get_settings()
    key_path = Path(os.getenv("DECENTRAEYES_AGENT_PRIVATE_KEY_PATH", f"./keys/{args.agent_id}.pem"))
    collector = NetworkCollector(
        agent_id=args.agent_id,
        backend_url=cfg.backend_url,
        private_key_path=key_path,
        queue_db_path=cfg.agent_queue_db,
    )
    if args.enroll_token:
        collector.register(enrollment_token=args.enroll_token)

    try:
        while True:
            events = (
                collector.analyze_pcap(args.pcap)
                if args.pcap
                else collector.capture_with_tshark(interface=args.interface, duration_sec=args.duration)
            )
            for ev in events:
                collector.send_or_queue(ev)
            if args.once:
                break
            time.sleep(2.0)
    finally:
        collector.close()


if __name__ == "__main__":
    main()
